package kev_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	kevadapter "github.com/AIProgramIngeneering2026/team-kepler22/internal/adapters/kev"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tool"
)

func Test_KEVAdapter_Catalog_WhenValidJSON_ParsesCVEsAndCaches(t *testing.T) {
	// Arrange
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2021-44228"},{"cveID":"CVE-2023-39325"}]}`))
	}))
	defer srv.Close()

	client := kevadapter.New(kevadapter.Config{URL: srv.URL})

	// Act
	cat1, err1 := client.Catalog(context.Background())
	cat2, err2 := client.Catalog(context.Background())

	// Assert
	if err1 != nil || err2 != nil {
		t.Fatalf("ошибки: err1=%v err2=%v", err1, err2)
	}
	if calls.Load() != 1 {
		t.Fatalf("ожидали 1 HTTP-запрос с последующим чтением из кэша, получили %d", calls.Load())
	}
	if !cat1.CVEs["CVE-2021-44228"] || !cat2.CVEs["CVE-2023-39325"] || cat1.DataDate == nil {
		t.Fatalf("неожиданный каталог KEV: %+v", cat1)
	}
}

func Test_KEVAdapter_Catalog_WhenInvalidContentTypeOrMissingField_ReturnsBadResponse(t *testing.T) {
	cases := []struct {
		name        string
		contentType string
		body        string
	}{
		{name: "text_plain", contentType: "text/plain", body: `{"vulnerabilities":[]}`},
		{name: "missing_vulnerabilities", contentType: "application/json", body: `{"items":[]}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.contentType != "" {
					w.Header().Set("Content-Type", tc.contentType)
				}
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			client := kevadapter.New(kevadapter.Config{URL: srv.URL})

			// Act
			_, err := client.Catalog(context.Background())

			// Assert
			if !errors.Is(err, tool.ErrBadResponse) {
				t.Fatalf("ожидали ErrBadResponse, получили %v", err)
			}
		})
	}
}

func Test_KEVAdapter_Catalog_WhenServerUnavailable_ReturnsSourceUnavailable(t *testing.T) {
	// Arrange
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	client := kevadapter.New(kevadapter.Config{URL: srv.URL})

	// Act
	_, err := client.Catalog(context.Background())

	// Assert
	if !errors.Is(err, tool.ErrSourceUnavailable) {
		t.Fatalf("ожидали ErrSourceUnavailable, получили %v", err)
	}
}
