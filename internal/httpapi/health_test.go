package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/httpapi"
)

type toggleHealthChecker struct {
	down atomic.Bool
}

func (c *toggleHealthChecker) Ping(context.Context) error {
	if c.down.Load() {
		return errors.New("connection refused")
	}
	return nil
}

// TestLivenessAndReadiness_TransitionsWithDB проверяет п. 7.3:
// liveness не зависит от БД, а readiness отражает потерю и восстановление БД без перезапуска.
func TestLivenessAndReadiness_TransitionsWithDB(t *testing.T) {
	checker := &toggleHealthChecker{}
	api := httpapi.New(nil, checker, httpapi.Config{APIKey: testAPIKey})
	srv := httptest.NewServer(api.Handler())
	defer srv.Close()

	getStatus := func(path string) (int, map[string]string) {
		t.Helper()
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		var body map[string]string
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
		return resp.StatusCode, body
	}

	// 1. БД доступна: livez=200, readyz=200.
	if code, body := getStatus("/livez"); code != http.StatusOK || body["status"] != "alive" {
		t.Fatalf("livez при доступной БД: %d %v", code, body)
	}
	if code, body := getStatus("/readyz"); code != http.StatusOK || body["status"] != "ready" || body["db"] != "ok" {
		t.Fatalf("readyz при доступной БД: %d %v", code, body)
	}

	// 2. БД остановлена: livez=200, readyz=503.
	checker.down.Store(true)
	if code, body := getStatus("/livez"); code != http.StatusOK || body["status"] != "alive" {
		t.Fatalf("livez не должен падать при недоступной БД: %d %v", code, body)
	}
	if code, body := getStatus("/readyz"); code != http.StatusServiceUnavailable || body["status"] != "not_ready" || body["db"] != "unavailable" {
		t.Fatalf("readyz при недоступной БД: %d %v", code, body)
	}

	// 3. БД восстановлена без перезапуска сервера: readyz снова 200.
	checker.down.Store(false)
	if code, body := getStatus("/readyz"); code != http.StatusOK || body["status"] != "ready" || body["db"] != "ok" {
		t.Fatalf("readyz после восстановления БД: %d %v", code, body)
	}
}
