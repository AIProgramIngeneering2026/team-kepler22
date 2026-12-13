package epss_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	epssadapter "github.com/AIProgramIngeneering2026/team-kepler22/internal/adapters/epss"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tool"
)

func Test_EPSSAdapter_Scores_WhenValidResponse_ParsesFloatScoresAndBatches(t *testing.T) {
	// Arrange: 105 CVE должны уйти в 2 батча (100 + 5).
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"cve":"CVE-2021-44228","epss":"0.94321"}]}`))
	}))
	defer srv.Close()

	cves := make([]string, 105)
	for i := range cves {
		cves[i] = fmt.Sprintf("CVE-2024-%05d", i)
	}
	client := epssadapter.New(epssadapter.Config{BaseURL: srv.URL})

	// Act
	scores, err := client.Scores(context.Background(), cves)

	// Assert
	if err != nil {
		t.Fatalf("неожиданная ошибка: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("ожидали 2 батч-запроса (по 100 CVE), получили %d", calls.Load())
	}
	if got := scores["CVE-2021-44228"]; got != 0.94321 {
		t.Fatalf("epss=%v, ожидали 0.94321", got)
	}
}

func Test_EPSSAdapter_Scores_WhenInvalidContentTypeOrBody_ReturnsBadResponse(t *testing.T) {
	cases := []struct {
		name        string
		contentType string
		body        string
	}{
		{name: "text_plain", contentType: "text/plain", body: `{"data":[]}`},
		{name: "missing_data_field", contentType: "application/json", body: `{"status":"ok"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			client := epssadapter.New(epssadapter.Config{BaseURL: srv.URL})

			// Act
			_, err := client.Scores(context.Background(), []string{"CVE-2021-44228"})

			// Assert
			if !errors.Is(err, tool.ErrBadResponse) {
				t.Fatalf("ожидали ErrBadResponse, получили %v", err)
			}
		})
	}
}

func Test_EPSSAdapter_Scores_WhenServer503_ReturnsSourceUnavailable(t *testing.T) {
	// Arrange
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	client := epssadapter.New(epssadapter.Config{BaseURL: srv.URL})

	// Act
	_, err := client.Scores(context.Background(), []string{"CVE-2021-44228"})

	// Assert
	if !errors.Is(err, tool.ErrSourceUnavailable) {
		t.Fatalf("ожидали ErrSourceUnavailable, получили %v", err)
	}
}
