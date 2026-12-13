package osv_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	osvadapter "github.com/AIProgramIngeneering2026/team-kepler22/internal/adapters/osv"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/adapters/osv/fakeosv"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/dispatcher"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/httpapi"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/job"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/registry"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/runner"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/service"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/storage/sqlite"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/epss"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/kev"
	osvtool "github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/osv"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/vuln"
)

type stubKEV struct{}

func (stubKEV) Catalog(context.Context) (kev.Catalog, error) {
	return kev.Catalog{CVEs: map[string]bool{"CVE-2021-44228": true}}, nil
}

type stubEPSS struct{}

func (stubEPSS) Scores(context.Context, []string) (map[string]float64, error) {
	return map[string]float64{"CVE-2021-44228": 0.94}, nil
}

type projectHarness struct {
	srv  *httptest.Server
	stop func()
}

func startProjectWithOSV(t *testing.T, client osvtool.Client) *projectHarness {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "p6.db")
	repo, err := sqlite.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	reg, err := registry.New(osvtool.New(client), kev.New(stubKEV{}), epss.New(stubEPSS{}))
	if err != nil {
		t.Fatalf("registry.New: %v", err)
	}
	run := runner.New(repo, dispatcher.New(reg, nil), nil)
	runCtx, cancel := context.WithCancel(context.Background())
	run.Start(runCtx, 2)

	svc := service.New(repo, reg, run)
	api := httpapi.New(svc, repo, httpapi.Config{APIKey: "p6-test-key"})
	srv := httptest.NewServer(api.Handler())

	stop := func() {
		srv.Close()
		cancel()
		run.Wait()
		_ = repo.Close()
	}
	t.Cleanup(stop)
	return &projectHarness{srv: srv, stop: stop}
}

type jobView struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Error  *struct {
		Code   string `json:"code"`
		Source string `json:"source"`
	} `json:"error"`
	Report *struct {
		Findings []struct {
			IDs           []string `json:"ids"`
			CVEs          []string `json:"cves"`
			Level         string   `json:"level"`
			InKEV         bool     `json:"in_kev"`
			FixedVersions []string `json:"fixed_versions"`
		} `json:"findings"`
	} `json:"report"`
}

func (h *projectHarness) submitAndWait(t *testing.T) jobView {
	t.Helper()
	body := `{
		"sbom": {
			"bomFormat": "CycloneDX",
			"specVersion": "1.5",
			"components": [
				{"name": "log4j-core", "version": "2.14.1", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}
			]
		},
		"sources": ["osv", "kev", "epss"]
	}`
	req, _ := http.NewRequest(http.MethodPost, h.srv.URL+"/jobs", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", "p6-test-key")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /jobs: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /jobs: status=%d", resp.StatusCode)
	}
	var created jobView
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatalf("decode POST /jobs: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		getReq, _ := http.NewRequest(http.MethodGet, h.srv.URL+"/jobs/"+created.ID, nil)
		getReq.Header.Set("X-API-Key", "p6-test-key")
		getResp, err := http.DefaultClient.Do(getReq)
		if err != nil {
			t.Fatalf("GET /jobs: %v", err)
		}
		var current jobView
		_ = json.NewDecoder(getResp.Body).Decode(&current)
		_ = getResp.Body.Close()
		if job.Status(current.Status).Terminal() {
			return current
		}
		if time.Now().After(deadline) {
			t.Fatalf("Job %s не завершился, статус %s", created.ID, current.Status)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// 6.1 и 6.6: успешный вызов внешнего сервиса OSV через адаптер и локальный fake-сервер
// подтверждает результат операции на уровне проекта (Job -> done, findings заполнены и обогащены).
func Test_OSVAdapter_Query_WhenFakeReturnsValidBatch_CompletesJobWithFindings(t *testing.T) {
	// Arrange
	fake := fakeosv.New()
	defer fake.Close()

	cvss := 9.8
	fake.SetResponse(http.StatusOK, "application/json; charset=utf-8", fakeosv.SuccessBatchBody([]map[string]any{
		{
			"vulns": []map[string]any{
				{
					"id":             "GHSA-jfh8-c2jp-5v3q",
					"aliases":        []string{"CVE-2021-44228"},
					"cvss":           cvss,
					"fixed_versions": []string{"2.17.1"},
				},
			},
		},
	}))

	client := osvadapter.New(osvadapter.Config{BaseURL: fake.URL()})
	h := startProjectWithOSV(t, client)

	// Act
	result := h.submitAndWait(t)

	// Assert
	if fake.Requests() != 1 {
		t.Fatalf("ожидали 1 запрос к fake OSV, получили %d", fake.Requests())
	}
	if result.Status != "done" || result.Report == nil || len(result.Report.Findings) != 1 {
		t.Fatalf("ожидали done с 1 находкой, получили %+v", result)
	}
	f := result.Report.Findings[0]
	if f.Level != "urgent" || !f.InKEV || len(f.CVEs) != 1 || f.CVEs[0] != "CVE-2021-44228" {
		t.Fatalf("находка не совпала с ожидаемой: %+v", f)
	}
	if len(f.FixedVersions) != 1 || f.FixedVersions[0] != "2.17.1" {
		t.Fatalf("fixed_versions = %v, ожидали [2.17.1]", f.FixedVersions)
	}
}

func Test_FakeOSV_Server_WhenConfiguredWithSteps_ReplaysResponsesAndCountsRequests(t *testing.T) {
	// Arrange
	fake := fakeosv.New()
	defer fake.Close()
	fake.SetSteps(
		fakeosv.Step{Status: http.StatusServiceUnavailable, ContentType: "text/plain", Body: "busy"},
		fakeosv.Step{Status: http.StatusOK, ContentType: "application/json", Body: `{"results":[]}`},
	)

	// Act
	r1, err := http.Post(fake.URL()+"/v1/querybatch", "application/json", strings.NewReader(`{"queries":[]}`))
	if err != nil {
		t.Fatalf("post 1: %v", err)
	}
	_ = r1.Body.Close()

	r2, err := http.Post(fake.URL()+"/v1/querybatch", "application/json", strings.NewReader(`{"queries":[{"version":"1.0"}]}`))
	if err != nil {
		t.Fatalf("post 2: %v", err)
	}
	_ = r2.Body.Close()

	// Assert
	if r1.StatusCode != http.StatusServiceUnavailable || r2.StatusCode != http.StatusOK {
		t.Fatalf("status r1=%d r2=%d", r1.StatusCode, r2.StatusCode)
	}
	if fake.Requests() != 2 || !strings.Contains(string(fake.LastBody()), `"version":"1.0"`) {
		t.Fatalf("requests=%d lastBody=%s", fake.Requests(), fake.LastBody())
	}
}

func Test_OSVAdapter_Query_WhenBatchIsCompact_EnrichesFromVulnEndpoint(t *testing.T) {
	// Arrange: имитируем реальный api.osv.dev, где /v1/querybatch отдаёт только id, а алиасы приходят из /v1/vulns/{id}.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/querybatch":
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-jfh8-c2jp-5v3q"}]}]}`))
		case "/v1/vulns/GHSA-jfh8-c2jp-5v3q":
			_, _ = w.Write([]byte(`{"aliases":["CVE-2021-44228"],"affected":[{"ranges":[{"events":[{"introduced":"2.0"},{"fixed":"2.17.1"}]}]}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := osvadapter.New(osvadapter.Config{BaseURL: srv.URL})

	// Act
	findings, err := client.Query(context.Background(), []vuln.Component{{Name: "log4j-core", Version: "2.14.1"}})

	// Assert
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
	if len(findings[0].CVEs) != 1 || findings[0].CVEs[0] != "CVE-2021-44228" {
		t.Fatalf("CVEs=%v, ожидали [CVE-2021-44228]", findings[0].CVEs)
	}
	if len(findings[0].FixedVersions) != 1 || findings[0].FixedVersions[0] != "2.17.1" {
		t.Fatalf("FixedVersions=%v, ожидали [2.17.1]", findings[0].FixedVersions)
	}
}
