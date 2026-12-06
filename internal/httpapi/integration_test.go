package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/dispatcher"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/httpapi"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/job"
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

type failingOSV struct{ err error }

func (f failingOSV) Query(context.Context, []vuln.Component) ([]vuln.Finding, error) {
	return nil, f.err
}

type failingKEV struct{ err error }

func (f failingKEV) Catalog(context.Context) (kev.Catalog, error) {
	return kev.Catalog{}, f.err
}

func newCustomEnv(t *testing.T, dbPath string, osvClient osv.Client, kevClient kev.Client, epssClient epss.Client) *testEnv {
	t.Helper()
	if dbPath == "" {
		dbPath = filepath.Join(t.TempDir(), "integration.db")
	}
	repo, err := sqlite.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	reg, err := registry.New(osv.New(osvClient), kev.New(kevClient), epss.New(epssClient))
	if err != nil {
		t.Fatalf("registry.New: %v", err)
	}
	run := runner.New(repo, dispatcher.New(reg, nil), nil)
	runCtx, cancel := context.WithCancel(context.Background())
	if err := run.RecoverInterrupted(runCtx); err != nil {
		t.Fatalf("RecoverInterrupted: %v", err)
	}
	run.Start(runCtx, 2)

	svc := service.New(repo, reg, run)
	api := httpapi.New(svc, repo, httpapi.Config{APIKey: testAPIKey})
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

func (e *testEnv) waitTerminal(t *testing.T, id string) apiJobResp {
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
		if job.Status(got.Status).Terminal() {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("Job %s не дошёл до конечного статуса, сейчас %s", id, got.Status)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Сквозной E2E-тест критического сценария:
// POST /jobs (с уязвимым и безверсионным компонентами) -> polling GET /jobs/{id} -> done с отчётом и skipped
// -> перезапуск сервиса на той же SQLite -> результат и ключ идемпотентности сохранены.
func Test_API_E2ECriticalLifecycle_WhenAllSourcesRespond_ReturnsReportAndSurvivesRestart(t *testing.T) {
	// Arrange
	dbPath := filepath.Join(t.TempDir(), "e2e.db")
	env1 := newCustomEnv(t, dbPath, fakeOSV{}, fakeKEV{}, fakeEPSS{})
	body := `{
		"sbom": {
			"bomFormat": "CycloneDX",
			"specVersion": "1.5",
			"components": [
				{"name": "log4j-core", "version": "2.14.1", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
				{"name": "internal-lib"}
			]
		},
		"sources": ["osv", "kev", "epss"]
	}`
	headers := map[string]string{"Idempotency-Key": "e2e-critical-key"}

	// Act: создаём Job и ждём завершения через реальный HTTP + SQLite + Runner.
	createResp, createData := env1.do(t, http.MethodPost, "/jobs", body, headers)
	if createResp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /jobs: status=%d body=%s", createResp.StatusCode, createData)
	}
	var created apiJobResp
	_ = json.Unmarshal(createData, &created)
	done := env1.waitTerminal(t, created.ID)

	// Перезапускаем сервис поверх той же базы.
	env1.stop()
	env2 := newCustomEnv(t, dbPath, fakeOSV{}, fakeKEV{}, fakeEPSS{})
	afterResp, afterData := env2.do(t, http.MethodGet, "/jobs/"+created.ID, "", nil)
	replayResp, replayData := env2.do(t, http.MethodPost, "/jobs", body, headers)

	// Assert
	if done.Status != "done" || done.FinishedAt == nil || done.Report == nil {
		t.Fatalf("ожидали done с report и finished_at, получили %+v", done)
	}
	if len(done.Report.Findings) != 1 || done.Report.Findings[0].Level != "urgent" || len(done.Report.Skipped) != 1 {
		t.Fatalf("ожидали 1 urgent finding и 1 skipped, получили %+v", done.Report)
	}
	if afterResp.StatusCode != http.StatusOK || replayResp.StatusCode != http.StatusOK {
		t.Fatalf("после перезапуска: GET=%d POST(replay)=%d", afterResp.StatusCode, replayResp.StatusCode)
	}
	var afterJob, replayJob apiJobResp
	_ = json.Unmarshal(afterData, &afterJob)
	_ = json.Unmarshal(replayData, &replayJob)
	if afterJob.Status != "done" || afterJob.Report == nil || replayJob.ID != created.ID {
		t.Fatalf("данные после перезапуска не совпали: after=%+v replay=%+v", afterJob, replayJob)
	}
}

func Test_API_LifecycleOutcomes_WhenSourcesDegradeOrFail_ReturnsPartialOrFailed(t *testing.T) {
	cases := []struct {
		name        string
		osvClient   osv.Client
		kevClient   kev.Client
		wantStatus  string
		wantErrCode string
		wantMissing string
	}{
		{
			name:        "enricher_kev_unavailable_returns_partial",
			osvClient:   fakeOSV{},
			kevClient:   failingKEV{err: tool.ErrSourceUnavailable},
			wantStatus:  "partial",
			wantMissing: "kev",
		},
		{
			name:        "finder_osv_unavailable_returns_failed",
			osvClient:   failingOSV{err: tool.ErrSourceUnavailable},
			kevClient:   fakeKEV{},
			wantStatus:  "failed",
			wantErrCode: "source_unavailable",
		},
		{
			name:        "finder_osv_bad_response_returns_failed",
			osvClient:   failingOSV{err: tool.ErrBadResponse},
			kevClient:   fakeKEV{},
			wantStatus:  "failed",
			wantErrCode: "bad_source_response",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange
			env := newCustomEnv(t, "", tc.osvClient, tc.kevClient, fakeEPSS{})

			// Act
			resp, data := env.do(t, http.MethodPost, "/jobs", validSBOMBody("log4j-core", "2.14.1"), nil)
			if resp.StatusCode != http.StatusAccepted {
				t.Fatalf("POST /jobs: %d %s", resp.StatusCode, data)
			}
			var created apiJobResp
			_ = json.Unmarshal(data, &created)
			final := env.waitTerminal(t, created.ID)

			// Assert
			if final.Status != tc.wantStatus {
				t.Fatalf("status=%s, ожидали %s (err=%+v)", final.Status, tc.wantStatus, final.Error)
			}
			if tc.wantMissing != "" {
				if final.Report == nil || len(final.Report.MissingSources) != 1 || final.Report.MissingSources[0] != tc.wantMissing {
					t.Fatalf("ожидали missing_sources=[%s], получили %+v", tc.wantMissing, final.Report)
				}
			}
			if tc.wantErrCode != "" {
				if final.Error == nil || final.Error.Code != tc.wantErrCode || final.Report != nil {
					t.Fatalf("ожидали error.code=%s и report=nil, получили err=%+v report=%+v", tc.wantErrCode, final.Error, final.Report)
				}
			}
		})
	}
}

func Test_API_Idempotency_WhenKeyReusedConflictedOrExpired_BehavesPerContract(t *testing.T) {
	// Arrange
	env := newTestEnv(t, "", fakeOSV{}, false)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	env.repo.SetClock(func() time.Time { return now })
	headers := map[string]string{"Idempotency-Key": "integration-idem-key"}
	bodyA := validSBOMBody("log4j-core", "2.14.1")
	bodyB := validSBOMBody("lodash", "4.17.11")

	// Act
	r1, b1 := env.do(t, http.MethodPost, "/jobs", bodyA, headers)
	r2, b2 := env.do(t, http.MethodPost, "/jobs", bodyA, headers)
	r3, b3 := env.do(t, http.MethodPost, "/jobs", bodyB, headers)

	// Сдвигаем часы на +25 часов — срок действия ключа (24ч) истёк.
	env.repo.SetClock(func() time.Time { return now.Add(25 * time.Hour) })
	r4, b4 := env.do(t, http.MethodPost, "/jobs", bodyB, headers)

	// Assert
	var j1, j2, j4 apiJobResp
	_ = json.Unmarshal(b1, &j1)
	_ = json.Unmarshal(b2, &j2)
	_ = json.Unmarshal(b4, &j4)

	if r1.StatusCode != http.StatusAccepted || r2.StatusCode != http.StatusOK || j1.ID != j2.ID {
		t.Fatalf("повтор с тем же телом: r1=%d(%s) r2=%d(%s)", r1.StatusCode, j1.ID, r2.StatusCode, j2.ID)
	}
	assertUnifiedError(t, r3, b3, http.StatusConflict, httpapi.CodeIdempotencyConflict)
	if r4.StatusCode != http.StatusAccepted || j4.ID == j1.ID {
		t.Fatalf("после истечения TTL ожидали новый Job (202), получили %d (%s)", r4.StatusCode, j4.ID)
	}
}

func Test_API_Errors_WhenInvalidRequestsSent_ReturnsUnifiedErrorFormat(t *testing.T) {
	// Arrange
	env := newTestEnv(t, "", fakeOSV{}, false)
	cases := []struct {
		name       string
		method     string
		path       string
		body       string
		headers    map[string]string
		wantStatus int
		wantCode   string
	}{
		{
			name:       "malformed_json_body",
			method:     http.MethodPost,
			path:       "/jobs",
			body:       "{not-json",
			wantStatus: http.StatusBadRequest,
			wantCode:   httpapi.CodeInvalidParams,
		},
		{
			name:       "unknown_source_tool",
			method:     http.MethodPost,
			path:       "/jobs",
			body:       `{"sbom":{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"a","version":"1"}]},"sources":["osv","trivy"]}`,
			wantStatus: http.StatusBadRequest,
			wantCode:   httpapi.CodeUnknownTool,
		},
		{
			name:       "missing_api_key",
			method:     http.MethodGet,
			path:       "/jobs/11111111-1111-4111-8111-111111111111",
			headers:    map[string]string{"X-API-Key": ""},
			wantStatus: http.StatusUnauthorized,
			wantCode:   httpapi.CodeUnauthorized,
		},
		{
			name:       "unknown_job_uuid",
			method:     http.MethodGet,
			path:       "/jobs/11111111-1111-4111-8111-111111111111",
			wantStatus: http.StatusNotFound,
			wantCode:   httpapi.CodeJobNotFound,
		},
		{
			name:       "invalid_uuid_on_cancel",
			method:     http.MethodPost,
			path:       "/jobs/not-uuid/cancel",
			wantStatus: http.StatusBadRequest,
			wantCode:   httpapi.CodeInvalidParams,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Act
			resp, data := env.do(t, tc.method, tc.path, tc.body, tc.headers)

			// Assert
			assertUnifiedError(t, resp, data, tc.wantStatus, tc.wantCode)
		})
	}
}

func Test_API_Migrations_WhenStartedOnEmptyDatabase_CreatesSchemaAndServesTraffic(t *testing.T) {
	// Arrange: абсолютно пустой файл SQLite до вызова миграций.
	dbPath := filepath.Join(t.TempDir(), "fresh-empty.db")
	rawDB, err := sqlite.OpenDB(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("OpenDB: %v", err)
	}
	if err := sqlite.Migrate(context.Background(), rawDB); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	_ = rawDB.Close()

	// Act: поднимаем API поверх промигрированной базы и прогоняем POST -> GET.
	env := newTestEnv(t, dbPath, fakeOSV{}, true)
	resp, data := env.do(t, http.MethodPost, "/jobs", validSBOMBody("log4j-core", "2.14.1"), nil)
	var created apiJobResp
	_ = json.Unmarshal(data, &created)
	done := env.waitDone(t, created.ID)

	// Assert
	if resp.StatusCode != http.StatusAccepted || done.Status != "done" {
		t.Fatalf("POST=%d, final status=%s", resp.StatusCode, done.Status)
	}
}
