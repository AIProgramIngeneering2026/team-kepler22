package osv_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	osvadapter "github.com/AIProgramIngeneering2026/team-kepler22/internal/adapters/osv"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/adapters/osv/fakeosv"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tool"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/vuln"
)

// 6.4: зависший или слишком медленный ответ прерывается по таймауту попытки и общему пределу ожидания,
// а Job в проекте переходит в failed(source_unavailable).
func Test_OSVAdapter_Timeout_WhenServerHangs_FailsJobWithinTotalTimeout(t *testing.T) {
	// Arrange
	fake := fakeosv.New()
	defer fake.Close()
	fake.SetSteps(fakeosv.Step{
		Status:      http.StatusOK,
		ContentType: "application/json",
		Body:        `{"results":[{"vulns":[]}]}`,
		Delay:       500 * time.Millisecond,
	})

	client := osvadapter.New(osvadapter.Config{
		BaseURL:        fake.URL(),
		AttemptTimeout: 40 * time.Millisecond,
		TotalTimeout:   120 * time.Millisecond,
		MaxRetries:     3,
		Backoff:        []time.Duration{10 * time.Millisecond},
	})
	h := startProjectWithOSV(t, client)

	// Act
	started := time.Now()
	result := h.submitAndWait(t)
	elapsed := time.Since(started)

	// Assert
	if elapsed > 450*time.Millisecond {
		t.Fatalf("операция не уложилась в общий предел ожидания: %v", elapsed)
	}
	if result.Status != "failed" || result.Error == nil || result.Error.Code != "source_unavailable" || result.Report != nil {
		t.Fatalf("ожидали failed(source_unavailable) и report=nil, получили %+v", result)
	}
}

// 6.5 (случай 1): при временном сбое (503) адаптер делает разрешённые повторы и завершает Job успешно.
func Test_OSVAdapter_Retries_WhenTemporary503ThenSuccess_RetriesAndCompletesJob(t *testing.T) {
	// Arrange
	fake := fakeosv.New()
	defer fake.Close()

	successBody := fakeosv.SuccessBatchBody([]map[string]any{
		{
			"vulns": []map[string]any{
				{"id": "GHSA-jfh8-c2jp-5v3q", "aliases": []string{"CVE-2021-44228"}},
			},
		},
	})
	fake.SetSteps(
		fakeosv.Step{Status: http.StatusServiceUnavailable, ContentType: "application/json", Body: `{"error":"busy"}`},
		fakeosv.Step{Status: http.StatusServiceUnavailable, ContentType: "application/json", Body: `{"error":"busy"}`},
		fakeosv.Step{Status: http.StatusOK, ContentType: "application/json", Body: successBody},
	)

	client := osvadapter.New(osvadapter.Config{
		BaseURL:        fake.URL(),
		AttemptTimeout: time.Second,
		TotalTimeout:   3 * time.Second,
		MaxRetries:     3,
		Backoff:        []time.Duration{5 * time.Millisecond, 10 * time.Millisecond},
	})
	h := startProjectWithOSV(t, client)

	// Act
	result := h.submitAndWait(t)

	// Assert
	if fake.Requests() != 3 {
		t.Fatalf("ожидали 3 запроса (1 + 2 повтора), получили %d", fake.Requests())
	}
	if result.Status != "done" || result.Report == nil || len(result.Report.Findings) != 1 {
		t.Fatalf("ожидали done с 1 находкой после повтора, получили %+v", result)
	}
}

// 6.5 (случай 2): при отказе клиента (400 / 404) повторов быть не должно.
func Test_OSVAdapter_Retries_WhenNonRetryable4xx_DoesNotRetryAndFailsJob(t *testing.T) {
	cases := []struct {
		name   string
		status int
	}{
		{name: "400_bad_request_no_retry", status: http.StatusBadRequest},
		{name: "404_not_found_no_retry", status: http.StatusNotFound},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange
			fake := fakeosv.New()
			defer fake.Close()
			fake.SetResponse(tc.status, "application/json", `{"error":"bad request"}`)

			client := osvadapter.New(osvadapter.Config{
				BaseURL:        fake.URL(),
				AttemptTimeout: time.Second,
				TotalTimeout:   3 * time.Second,
				MaxRetries:     3,
				Backoff:        []time.Duration{5 * time.Millisecond},
			})
			h := startProjectWithOSV(t, client)

			// Act
			result := h.submitAndWait(t)

			// Assert
			if fake.Requests() != 1 {
				t.Fatalf("повторов быть не должно: ожидали 1 запрос, получили %d", fake.Requests())
			}
			if result.Status != "failed" || result.Error == nil || result.Error.Code != "bad_source_response" {
				t.Fatalf("ожидали failed(bad_source_response), получили %+v", result)
			}
		})
	}
}

// 6.5: предел повторов строго ограничен MaxRetries.
func Test_OSVAdapter_Retries_When503ExhaustsMaxRetries_StopsAtLimit(t *testing.T) {
	// Arrange
	fake := fakeosv.New()
	defer fake.Close()
	fake.SetResponse(http.StatusServiceUnavailable, "application/json", `{"error":"down"}`)

	client := osvadapter.New(osvadapter.Config{
		BaseURL:        fake.URL(),
		AttemptTimeout: time.Second,
		TotalTimeout:   3 * time.Second,
		MaxRetries:     2,
		Backoff:        []time.Duration{5 * time.Millisecond},
	})

	// Act
	_, err := client.Query(context.Background(), []vuln.Component{{Name: "log4j-core", Version: "2.14.1"}})

	// Assert
	if !errors.Is(err, tool.ErrSourceUnavailable) {
		t.Fatalf("ожидали ErrSourceUnavailable, получили %v", err)
	}
	if fake.Requests() != 3 {
		t.Fatalf("ожидали ровно 3 запроса (1 + MaxRetries=2), получили %d", fake.Requests())
	}
}
