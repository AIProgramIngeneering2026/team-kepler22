package httpapi_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	osvadapter "github.com/AIProgramIngeneering2026/team-kepler22/internal/adapters/osv"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/adapters/osv/fakeosv"
)

// TestIncident_OSVFailure_StructuredLogAnalysis воспроизводит отказ внешней зависимости OSV (п. 7.6)
// и печатает безопасный фрагмент структурированного журнала для разбора инцидента.
func TestIncident_OSVFailure_StructuredLogAnalysis(t *testing.T) {
	fake := fakeosv.New()
	fake.SetSteps(
		fakeosv.Step{Status: http.StatusServiceUnavailable, ContentType: "application/json", Body: `{"error":"upstream overloaded"}`},
		fakeosv.Step{Status: http.StatusServiceUnavailable, ContentType: "application/json", Body: `{"error":"upstream overloaded"}`},
		fakeosv.Step{Status: http.StatusServiceUnavailable, ContentType: "application/json", Body: `{"error":"upstream overloaded"}`},
	)
	defer fake.Close()

	osvClient := osvadapter.New(osvadapter.Config{
		BaseURL:        fake.URL(),
		AttemptTimeout: 300 * time.Millisecond,
		TotalTimeout:   1500 * time.Millisecond,
		MaxRetries:     2,
		Backoff:        []time.Duration{20 * time.Millisecond, 40 * time.Millisecond},
	})

	srv, buf, cleanup := newLoggedEnv(t, osvClient, testAPIKey)
	defer cleanup()

	createReqID := "inc-req-create-01"
	getReqID := "inc-req-get-02"

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/jobs", strings.NewReader(validSBOMBody("log4j-core", "2.14.1")))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", testAPIKey)
	req.Header.Set("X-Request-ID", createReqID)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /jobs: %v", err)
	}
	var created map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&created)
	resp.Body.Close()
	jobID := created["id"].(string)

	final := waitForTerminalHTTP(t, srv.URL, testAPIKey, jobID, getReqID)
	if final["status"] != "failed" {
		t.Fatalf("ожидали failed, получили %v", final["status"])
	}
	errObj, _ := final["error"].(map[string]any)
	if errObj["code"] != "source_unavailable" {
		t.Fatalf("ожидали error.code=source_unavailable, получили %v", errObj)
	}
	if got := fake.Requests(); got != 3 {
		t.Fatalf("ожидали 3 попытки (1 + 2 повтора) к fakeosv, получили %d", got)
	}

	t.Logf("job_id=%s status=%v error=%v\nlogs:\n%s", jobID, final["status"], errObj, buf.String())
}
