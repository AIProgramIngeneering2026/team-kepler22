package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/advice"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/dispatcher"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/httpapi"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/job"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/registry"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/runner"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/service"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/storage/sqlite"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/advisor"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/epss"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/kev"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/osv"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/vuln"
)

const testAPIKey = "test-secret-team-key"

type fakeOSV struct {
	block chan struct{}
}

func (f fakeOSV) Query(ctx context.Context, comps []vuln.Component) ([]vuln.Finding, error) {
	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	cvss := 9.8
	return []vuln.Finding{{
		IDs:           []string{"GHSA-jfh8-c2jp-5v3q", "CVE-2021-44228"},
		CVEs:          []string{"CVE-2021-44228"},
		Package:       comps[0],
		CVSS:          &cvss,
		FixedVersions: []string{"2.17.1"},
	}}, nil
}

type fakeKEV struct{}

func (fakeKEV) Catalog(context.Context) (kev.Catalog, error) {
	d := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	return kev.Catalog{
		CVEs:     map[string]bool{"CVE-2021-44228": true},
		DataDate: &d,
	}, nil
}

type fakeEPSS struct{}

func (fakeEPSS) Scores(context.Context, []string) (map[string]float64, error) {
	return map[string]float64{"CVE-2021-44228": 0.94}, nil
}

type testEnv struct {
	dbPath string
	repo   *sqlite.Repository
	run    *runner.Runner
	api    *httpapi.Server
	srv    *httptest.Server
	stop   func()
}

func newTestEnv(t *testing.T, dbPath string, o fakeOSV, startWorkers bool) *testEnv {
	t.Helper()
	if dbPath == "" {
		dbPath = filepath.Join(t.TempDir(), "vulntriage.db")
	}
	repo, err := sqlite.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	reg, err := registry.New(osv.New(o), kev.New(fakeKEV{}), epss.New(fakeEPSS{}))
	if err != nil {
		t.Fatalf("registry.New: %v", err)
	}
	run := runner.New(repo, dispatcher.New(reg, nil), nil)
	runCtx, cancel := context.WithCancel(context.Background())
	if startWorkers {
		if err := run.RecoverInterrupted(runCtx); err != nil {
			t.Fatalf("RecoverInterrupted: %v", err)
		}
		run.Start(runCtx, 2)
	}

	svc := service.New(repo, reg, run)
	advSvc := advice.NewService(repo, repo, advisor.NewMock(), advice.Config{})
	api := httpapi.New(svc, repo, httpapi.Config{APIKey: testAPIKey, Advisor: advSvc})
	srv := httptest.NewServer(api.Handler())

	var once sync.Once
	stop := func() {
		once.Do(func() {
			srv.Close()
			cancel()
			run.Wait()
			_ = repo.Close()
		})
	}
	t.Cleanup(stop)

	return &testEnv{dbPath: dbPath, repo: repo, run: run, api: api, srv: srv, stop: stop}
}

func validSBOMBody(name, version string) string {
	return fmt.Sprintf(`{
		"sbom": {
			"bomFormat": "CycloneDX",
			"specVersion": "1.5",
			"serialNumber": "urn:uuid:11111111-1111-4111-8111-111111111111",
			"components": [
				{"name": %q, "version": %q, "purl": "pkg:maven/org.apache.logging.log4j/%s@%s"}
			]
		},
		"sources": ["osv", "kev", "epss"]
	}`, name, version, name, version)
}

type apiErrorResp struct {
	Error struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
		Details   *struct {
			Field string `json:"field"`
		} `json:"details"`
	} `json:"error"`
}

type apiJobResp struct {
	ID         string   `json:"id"`
	Status     string   `json:"status"`
	CreatedAt  string   `json:"created_at"`
	FinishedAt *string  `json:"finished_at"`
	Sources    []string `json:"sources"`
	Error      *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Source  string `json:"source"`
	} `json:"error"`
	Report *struct {
		Findings []struct {
			IDs    []string `json:"ids"`
			Level  string   `json:"level"`
			Reason string   `json:"reason"`
			InKEV  bool     `json:"in_kev"`
			EPSS   *float64 `json:"epss"`
		} `json:"findings"`
		Skipped        []any    `json:"skipped"`
		MissingSources []string `json:"missing_sources"`
		DataDates      *struct {
			KEV string `json:"kev"`
		} `json:"data_dates"`
	} `json:"report"`
}

func (e *testEnv) do(t *testing.T, method, path, body string, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, e.srv.URL+path, r)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-API-Key", testAPIKey)
	for k, v := range headers {
		if v == "" && k == "X-API-Key" {
			req.Header.Del("X-API-Key")
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	return resp, data
}

func (e *testEnv) waitDone(t *testing.T, id string) apiJobResp {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, data := e.do(t, http.MethodGet, "/jobs/"+id, "", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /jobs/%s: status=%d body=%s", id, resp.StatusCode, data)
		}
		var got apiJobResp
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatalf("unmarshal job: %v", err)
		}
		if got.Status == string(job.Done) {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("Job %s не завершился, статус %s", id, got.Status)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func assertUnifiedError(t *testing.T, resp *http.Response, body []byte, wantStatus int, wantCode string) apiErrorResp {
	t.Helper()
	if resp.StatusCode != wantStatus {
		t.Fatalf("status = %d, ожидали %d; body=%s", resp.StatusCode, wantStatus, body)
	}
	reqID := resp.Header.Get("X-Request-ID")
	if reqID == "" {
		t.Fatalf("в ответе нет заголовка X-Request-ID; body=%s", body)
	}
	var got apiErrorResp
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("ответ ошибки не JSON Error: %v; body=%s", err, body)
	}
	if got.Error.Code != wantCode {
		t.Fatalf("error.code = %q, ожидали %q; body=%s", got.Error.Code, wantCode, body)
	}
	if got.Error.Message == "" {
		t.Fatalf("error.message пуст; body=%s", body)
	}
	if got.Error.RequestID != reqID {
		t.Fatalf("error.request_id=%q != X-Request-ID=%q", got.Error.RequestID, reqID)
	}
	// Проверяем, что в ответе нет трасс, путей к файлам и SQL.
	lower := strings.ToLower(string(body))
	for _, leak := range []string{"goroutine ", ".go:", "select ", "insert ", "sqlite", "c:\\", "/internal/"} {
		if strings.Contains(lower, leak) {
			t.Fatalf("в ответе ошибки утекла внутренняя деталь %q: %s", leak, body)
		}
	}
	return got
}

func TestHappyPathThroughAPI(t *testing.T) {
	env := newTestEnv(t, "", fakeOSV{}, true)

	resp, data := env.do(t, http.MethodPost, "/jobs", validSBOMBody("log4j-core", "2.14.1"), nil)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /jobs: status=%d body=%s", resp.StatusCode, data)
	}
	if resp.Header.Get("X-Request-ID") == "" {
		t.Fatal("нет заголовка X-Request-ID в ответе POST /jobs")
	}

	var created apiJobResp
	if err := json.Unmarshal(data, &created); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if created.ID == "" || created.Status != "created" || created.Report != nil {
		t.Fatalf("неожиданный созданный Job: %+v", created)
	}

	done := env.waitDone(t, created.ID)
	if done.FinishedAt == nil || done.Report == nil || len(done.Report.Findings) != 1 {
		t.Fatalf("неполный итоговый Job: %+v", done)
	}
	f := done.Report.Findings[0]
	if f.Level != "urgent" || !f.InKEV || f.EPSS == nil || *f.EPSS != 0.94 || f.Reason == "" {
		t.Fatalf("находка не приоритизирована/не обогащена: %+v", f)
	}
	if done.Report.DataDates == nil || done.Report.DataDates.KEV != "2026-11-29" {
		t.Fatalf("не заполнена дата кэша KEV: %+v", done.Report.DataDates)
	}
}

func TestPersistsAcrossServiceRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "persist.db")

	env1 := newTestEnv(t, dbPath, fakeOSV{}, true)
	resp, data := env1.do(t, http.MethodPost, "/jobs", validSBOMBody("log4j-core", "2.14.1"), map[string]string{
		"Idempotency-Key": "restart-idem-key",
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /jobs: %d %s", resp.StatusCode, data)
	}
	var created apiJobResp
	_ = json.Unmarshal(data, &created)
	env1.waitDone(t, created.ID)
	env1.stop()

	// Новый процесс поверх той же SQLite-базы.
	env2 := newTestEnv(t, dbPath, fakeOSV{}, true)
	resp2, data2 := env2.do(t, http.MethodGet, "/jobs/"+created.ID, "", nil)
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("GET после перезапуска: %d %s", resp2.StatusCode, data2)
	}
	var afterRestart apiJobResp
	_ = json.Unmarshal(data2, &afterRestart)
	if afterRestart.Status != "done" || afterRestart.Report == nil || len(afterRestart.Report.Findings) != 1 {
		t.Fatalf("после перезапуска потерялись данные Job: %+v", afterRestart)
	}

	// Ключ идемпотентности тоже пережил перезапуск (хранится в БД, а не в памяти).
	resp3, data3 := env2.do(t, http.MethodPost, "/jobs", validSBOMBody("log4j-core", "2.14.1"), map[string]string{
		"Idempotency-Key": "restart-idem-key",
	})
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("повтор с ключом после перезапуска: %d %s", resp3.StatusCode, data3)
	}
	var reused apiJobResp
	_ = json.Unmarshal(data3, &reused)
	if reused.ID != created.ID {
		t.Fatalf("после перезапуска создан новый Job %s вместо %s", reused.ID, created.ID)
	}
}

func TestErrorsUnifiedFormat(t *testing.T) {
	env := newTestEnv(t, "", fakeOSV{}, true)

	t.Run("400 invalid_params (не CycloneDX)", func(t *testing.T) {
		resp, data := env.do(t, http.MethodPost, "/jobs", `{"sbom":{"bomFormat":"SPDX","specVersion":"2.3","components":[{"name":"a"}]}}`, nil)
		errResp := assertUnifiedError(t, resp, data, http.StatusBadRequest, httpapi.CodeInvalidParams)
		if errResp.Error.Details == nil || errResp.Error.Details.Field != "sbom.bomFormat" {
			t.Fatalf("неожиданные details: %+v", errResp.Error.Details)
		}
	})

	t.Run("400 unknown_tool", func(t *testing.T) {
		body := `{"sbom":{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"a","version":"1"}]},"sources":["osv","nvd"]}`
		resp, data := env.do(t, http.MethodPost, "/jobs", body, nil)
		errResp := assertUnifiedError(t, resp, data, http.StatusBadRequest, httpapi.CodeUnknownTool)
		if errResp.Error.Details == nil || errResp.Error.Details.Field != "sources[1]" {
			t.Fatalf("неожиданные details: %+v", errResp.Error.Details)
		}
	})

	t.Run("400 invalid_params (не UUID)", func(t *testing.T) {
		resp, data := env.do(t, http.MethodGet, "/jobs/not-a-uuid", "", nil)
		errResp := assertUnifiedError(t, resp, data, http.StatusBadRequest, httpapi.CodeInvalidParams)
		if errResp.Error.Details == nil || errResp.Error.Details.Field != "id" {
			t.Fatalf("неожиданные details: %+v", errResp.Error.Details)
		}
	})

	t.Run("401 unauthorized", func(t *testing.T) {
		resp, data := env.do(t, http.MethodGet, "/jobs/11111111-1111-4111-8111-111111111111", "", map[string]string{"X-API-Key": "wrong"})
		assertUnifiedError(t, resp, data, http.StatusUnauthorized, httpapi.CodeUnauthorized)
	})

	t.Run("404 job_not_found", func(t *testing.T) {
		resp, data := env.do(t, http.MethodGet, "/jobs/11111111-1111-4111-8111-111111111111", "", nil)
		assertUnifiedError(t, resp, data, http.StatusNotFound, httpapi.CodeJobNotFound)
	})

	t.Run("500 internal_error без SQL и трасс", func(t *testing.T) {
		broken := newTestEnv(t, "", fakeOSV{}, false)
		_ = broken.repo.Close()
		resp, data := broken.do(t, http.MethodGet, "/jobs/11111111-1111-4111-8111-111111111111", "", nil)
		assertUnifiedError(t, resp, data, http.StatusInternalServerError, httpapi.CodeInternalError)
	})
}

func TestHealthEndpoint(t *testing.T) {
	env := newTestEnv(t, "", fakeOSV{}, false)

	// /health доступен без X-API-Key.
	resp, data := env.do(t, http.MethodGet, "/health", "", map[string]string{"X-API-Key": ""})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), `"status":"ok"`) {
		t.Fatalf("GET /health: %d %s", resp.StatusCode, data)
	}

	_ = env.repo.Close()
	resp2, data2 := env.do(t, http.MethodGet, "/health", "", map[string]string{"X-API-Key": ""})
	if resp2.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(data2), `"db":"unavailable"`) {
		t.Fatalf("GET /health при недоступной БД: %d %s", resp2.StatusCode, data2)
	}
}
