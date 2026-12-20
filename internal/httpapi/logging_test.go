package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/dispatcher"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/httpapi"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/registry"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/runner"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/service"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/storage/sqlite"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tool"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/epss"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/kev"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/osv"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/vuln"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type logFailingOSV struct{ err error }

func (f logFailingOSV) Query(context.Context, []vuln.Component) ([]vuln.Finding, error) {
	return nil, f.err
}

func newLoggedEnv(t *testing.T, osvClient osv.Client, apiKey string) (*httptest.Server, *syncBuffer, func()) {
	t.Helper()
	var buf syncBuffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))

	repo, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "logged.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	reg, err := registry.New(osv.New(osvClient), kev.New(fakeKEV{}), epss.New(fakeEPSS{}))
	if err != nil {
		t.Fatalf("registry.New: %v", err)
	}
	run := runner.New(repo, dispatcher.New(reg, logger), logger)
	ctx, cancel := context.WithCancel(context.Background())
	run.Start(ctx, 1)

	svc := service.New(repo, reg, run)
	api := httpapi.New(svc, repo, httpapi.Config{APIKey: apiKey, Logger: logger})
	srv := httptest.NewServer(api.Handler())

	cleanup := func() {
		srv.Close()
		cancel()
		run.Wait()
		_ = repo.Close()
	}
	return srv, &buf, cleanup
}

func parseJSONLogs(t *testing.T, raw string) []map[string]any {
	t.Helper()
	var entries []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("невалидный JSON в журнале %q: %v", line, err)
		}
		entries = append(entries, m)
	}
	return entries
}

func waitForTerminalHTTP(t *testing.T, url, apiKey, jobID, reqID string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodGet, url+"/jobs/"+jobID, nil)
		req.Header.Set("X-API-Key", apiKey)
		if reqID != "" {
			req.Header.Set("X-Request-ID", reqID)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET /jobs/%s: %v", jobID, err)
		}
		var body map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()
		status, _ := body["status"].(string)
		if status == "done" || status == "partial" || status == "failed" || status == "cancelled" {
			return body
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("job %s не завершился за 5s", jobID)
	return nil
}

// TestLogging_JobEvents_SuccessAndFailure проверяет п. 7.1: структурированные события старта и завершения Job.
func TestLogging_JobEvents_SuccessAndFailure(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		srv, buf, cleanup := newLoggedEnv(t, fakeOSV{}, testAPIKey)
		defer cleanup()

		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/jobs", strings.NewReader(validSBOMBody("log4j-core", "2.14.1")))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-API-Key", testAPIKey)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /jobs: %v", err)
		}
		var created map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&created)
		resp.Body.Close()
		jobID := created["id"].(string)

		final := waitForTerminalHTTP(t, srv.URL, testAPIKey, jobID, "")
		if final["status"] != "done" {
			t.Fatalf("ожидали done, получили %v", final["status"])
		}

		entries := parseJSONLogs(t, buf.String())
		var sawStart, sawFinish bool
		for _, e := range entries {
			if e["operation"] == "job.run" && e["job_id"] == jobID {
				if e["time"] == "" || e["level"] == "" {
					t.Errorf("в записи отсутствуют time или level: %v", e)
				}
				if e["msg"] == "job started" {
					sawStart = true
				}
				if e["msg"] == "job finished" && e["outcome"] == "done" {
					sawFinish = true
				}
			}
		}
		if !sawStart || !sawFinish {
			t.Fatalf("ожидали события старта и завершения job.run (start=%v, finish=%v)\nлоги:\n%s", sawStart, sawFinish, buf.String())
		}
	})

	t.Run("failure", func(t *testing.T) {
		srv, buf, cleanup := newLoggedEnv(t, logFailingOSV{err: errors.Join(tool.ErrSourceUnavailable, errors.New("osv down"))}, testAPIKey)
		defer cleanup()

		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/jobs", strings.NewReader(validSBOMBody("log4j-core", "2.14.1")))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-API-Key", testAPIKey)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /jobs: %v", err)
		}
		var created map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&created)
		resp.Body.Close()
		jobID := created["id"].(string)

		final := waitForTerminalHTTP(t, srv.URL, testAPIKey, jobID, "")
		if final["status"] != "failed" {
			t.Fatalf("ожидали failed, получили %v", final["status"])
		}

		entries := parseJSONLogs(t, buf.String())
		var sawStart, sawFail bool
		for _, e := range entries {
			if e["operation"] == "job.run" && e["job_id"] == jobID {
				if e["msg"] == "job started" {
					sawStart = true
				}
				if e["msg"] == "job finished" && e["outcome"] == "failed" && e["error_code"] == "source_unavailable" {
					sawFail = true
				}
			}
		}
		if !sawStart || !sawFail {
			t.Fatalf("ожидали старт и завершение с error_code=source_unavailable (start=%v, fail=%v)\nлоги:\n%s", sawStart, sawFail, buf.String())
		}
	})
}

// TestLogging_CorrelationID_LinksCreateBackgroundAndGet проверяет п. 7.2: связь событий по correlation ID и job_id.
func TestLogging_CorrelationID_LinksCreateBackgroundAndGet(t *testing.T) {
	srv, buf, cleanup := newLoggedEnv(t, fakeOSV{}, testAPIKey)
	defer cleanup()

	createReqID := "corr-create-1001"
	getReqID := "corr-get-2002"

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/jobs", strings.NewReader(validSBOMBody("log4j-core", "2.14.1")))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", testAPIKey)
	req.Header.Set("X-Request-ID", createReqID)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /jobs: %v", err)
	}
	if got := resp.Header.Get("X-Request-ID"); got != createReqID {
		t.Fatalf("X-Request-ID ответа=%q, ожидали %q", got, createReqID)
	}
	var created map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&created)
	resp.Body.Close()
	jobID := created["id"].(string)

	final := waitForTerminalHTTP(t, srv.URL, testAPIKey, jobID, getReqID)
	if final["status"] != "done" {
		t.Fatalf("ожидали done, получили %v", final["status"])
	}

	entries := parseJSONLogs(t, buf.String())
	var sawCreate, sawBg, sawGet bool
	for _, e := range entries {
		if e["job_id"] != jobID {
			continue
		}
		switch e["operation"] {
		case "job.create":
			if e["request_id"] == createReqID {
				sawCreate = true
			}
		case "job.run":
			if e["origin_request_id"] == createReqID {
				sawBg = true
			}
		case "job.get":
			if e["request_id"] == getReqID && e["request_id"] != createReqID {
				sawGet = true
			}
		}
	}
	if !sawCreate || !sawBg || !sawGet {
		t.Fatalf("связь событий нарушена (create=%v, bg=%v, get=%v)\nлоги:\n%s", sawCreate, sawBg, sawGet, buf.String())
	}
}

// TestLogging_NoSecretsOrUserDocumentInLogs проверяет п. 7.2: отсутствие секретов и содержимого SBOM в журнале.
func TestLogging_NoSecretsOrUserDocumentInLogs(t *testing.T) {
	const (
		validSecret = "SUPER-SECRET-API-KEY-987654"
		wrongSecret = "WRONG-SECRET-API-KEY-111222"
		sbomSecret  = "CONFIDENTIAL-INTERNAL-COMPONENT-XYZ"
	)

	srv, buf, cleanup := newLoggedEnv(t, fakeOSV{}, validSecret)
	defer cleanup()

	// 1. Запрос с неверным ключом (401).
	badReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/jobs", strings.NewReader(validSBOMBody(sbomSecret, "1.0.0")))
	badReq.Header.Set("Content-Type", "application/json")
	badReq.Header.Set("X-API-Key", wrongSecret)
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatalf("POST /jobs (401): %v", err)
	}
	badResp.Body.Close()

	// 2. Валидный запрос с секретным именем компонента в SBOM.
	okReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/jobs", strings.NewReader(validSBOMBody(sbomSecret, "1.0.0")))
	okReq.Header.Set("Content-Type", "application/json")
	okReq.Header.Set("X-API-Key", validSecret)
	okResp, err := http.DefaultClient.Do(okReq)
	if err != nil {
		t.Fatalf("POST /jobs (202): %v", err)
	}
	var created map[string]any
	_ = json.NewDecoder(okResp.Body).Decode(&created)
	okResp.Body.Close()
	jobID := created["id"].(string)

	_ = waitForTerminalHTTP(t, srv.URL, validSecret, jobID, "req-check-secrets")

	logs := buf.String()
	for _, forbidden := range []string{validSecret, wrongSecret, sbomSecret} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("секрет или содержимое SBOM %q попало в журнал:\n%s", forbidden, logs)
		}
	}
}
