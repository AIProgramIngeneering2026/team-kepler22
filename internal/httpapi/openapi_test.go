package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers/legacy"
)

// TestAPIMatchesOpenAPIContract проверяет, что реальные запросы и ответы HTTP API
// строго соответствуют машиночитаемому контракту docs/api/openapi.yaml.
func TestAPIMatchesOpenAPIContract(t *testing.T) {
	specPath := filepath.Join("..", "..", "docs", "api", "openapi.yaml")
	loader := openapi3.NewLoader()
	doc, err := loader.LoadFromFile(specPath)
	if err != nil {
		t.Fatalf("не удалось загрузить %s: %v", specPath, err)
	}
	if err := doc.Validate(context.Background()); err != nil {
		t.Fatalf("docs/api/openapi.yaml невалиден: %v", err)
	}
	// Сбрасываем servers, чтобы запросы к httptest.NewServer матчились по пути.
	doc.Servers = nil

	router, err := legacy.NewRouter(doc)
	if err != nil {
		t.Fatalf("legacy.NewRouter: %v", err)
	}

	validateCall := func(t *testing.T, env *testEnv, method, path, body string, headers map[string]string, wantStatus int) []byte {
		t.Helper()
		var reqBody io.Reader
		if body != "" {
			reqBody = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, env.srv.URL+path, reqBody)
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

		// Находим маршрут в OpenAPI-спецификации.
		route, pathParams, err := router.FindRoute(req)
		if err != nil {
			t.Fatalf("маршрут %s %s не найден в openapi.yaml: %v", method, path, err)
		}

		// Копия запроса для валидации ответа через kin-openapi.
		reqClone := req.Clone(context.Background())
		if body != "" {
			reqClone.Body = io.NopCloser(strings.NewReader(body))
		}
		reqInput := &openapi3filter.RequestValidationInput{
			Request:    reqClone,
			PathParams: pathParams,
			Route:      route,
			Options: &openapi3filter.Options{
				AuthenticationFunc: openapi3filter.NoopAuthenticationFunc,
			},
		}

		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("HTTP %s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		respBytes, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}

		if resp.StatusCode != wantStatus {
			t.Fatalf("%s %s: status=%d, ожидали %d; body=%s", method, path, resp.StatusCode, wantStatus, respBytes)
		}

		respInput := &openapi3filter.ResponseValidationInput{
			RequestValidationInput: reqInput,
			Status:                 resp.StatusCode,
			Header:                 resp.Header,
			Body:                   io.NopCloser(bytes.NewReader(respBytes)),
			Options: &openapi3filter.Options{
				IncludeResponseStatus: true,
			},
		}
		if err := openapi3filter.ValidateResponse(context.Background(), respInput); err != nil {
			t.Fatalf("ответ %s %s (%d) нарушает openapi.yaml: %v\nbody=%s", method, path, resp.StatusCode, err, respBytes)
		}
		return respBytes
	}

	env := newTestEnv(t, "", fakeOSV{}, true)

	// 1. GET /health, /livez, /readyz → 200
	validateCall(t, env, http.MethodGet, "/health", "", map[string]string{"X-API-Key": ""}, http.StatusOK)
	validateCall(t, env, http.MethodGet, "/livez", "", map[string]string{"X-API-Key": ""}, http.StatusOK)
	validateCall(t, env, http.MethodGet, "/readyz", "", map[string]string{"X-API-Key": ""}, http.StatusOK)

	// 2. POST /jobs → 202, затем повтор с тем же Idempotency-Key → 200, затем конфликт → 409
	bodyA := validSBOMBody("log4j-core", "2.14.1")
	hdr := map[string]string{"Idempotency-Key": "contract-key-1"}
	createdBytes := validateCall(t, env, http.MethodPost, "/jobs", bodyA, hdr, http.StatusAccepted)
	validateCall(t, env, http.MethodPost, "/jobs", bodyA, hdr, http.StatusOK)
	validateCall(t, env, http.MethodPost, "/jobs", validSBOMBody("lodash", "4.17.11"), hdr, http.StatusConflict)

	var created apiJobResp
	_ = json.Unmarshal(createdBytes, &created)
	env.waitDone(t, created.ID)

	// 3. GET /jobs/{id} → 200 (с готовым report), 400 (не UUID), 401 (без ключа), 404 (нет Job)
	validateCall(t, env, http.MethodGet, "/jobs/"+created.ID, "", nil, http.StatusOK)
	validateCall(t, env, http.MethodGet, "/jobs/bad-id", "", nil, http.StatusBadRequest)
	validateCall(t, env, http.MethodGet, "/jobs/"+created.ID, "", map[string]string{"X-API-Key": ""}, http.StatusUnauthorized)
	validateCall(t, env, http.MethodGet, "/jobs/11111111-1111-4111-8111-111111111111", "", nil, http.StatusNotFound)

	// 4. POST /jobs/{id}/cancel → 409 на завершённом, 200 на новом
	validateCall(t, env, http.MethodPost, "/jobs/"+created.ID+"/cancel", "", nil, http.StatusConflict)

	idleEnv := newTestEnv(t, "", fakeOSV{}, false)
	rawIdle := validateCall(t, idleEnv, http.MethodPost, "/jobs", bodyA, nil, http.StatusAccepted)
	var idleJob apiJobResp
	_ = json.Unmarshal(rawIdle, &idleJob)
	validateCall(t, idleEnv, http.MethodPost, "/jobs/"+idleJob.ID+"/cancel", "", nil, http.StatusOK)

	// 5. POST /jobs ошибки 400 (invalid_params и unknown_tool) и 401
	validateCall(t, env, http.MethodPost, "/jobs", `{"sbom":{"bomFormat":"SPDX","specVersion":"2.3","components":[{"name":"a"}]}}`, nil, http.StatusBadRequest)
	validateCall(t, env, http.MethodPost, "/jobs", `{"sbom":{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"a"}]},"sources":["osv","nvd"]}`, nil, http.StatusBadRequest)
	validateCall(t, env, http.MethodPost, "/jobs", bodyA, map[string]string{"X-API-Key": ""}, http.StatusUnauthorized)

	// 6. Агент-советник и решение оператора (практика 8): GET (null) → POST (201, 200) → decision (200, 409)
	validateCall(t, env, http.MethodGet, "/jobs/"+created.ID+"/advice", "", nil, http.StatusOK)
	advBytes := validateCall(t, env, http.MethodPost, "/jobs/"+created.ID+"/advice", "", nil, http.StatusCreated)
	validateCall(t, env, http.MethodPost, "/jobs/"+created.ID+"/advice", "", nil, http.StatusOK)
	var advObj struct {
		Proposal struct {
			ID string `json:"id"`
		} `json:"proposal"`
	}
	_ = json.Unmarshal(advBytes, &advObj)
	decURL := "/jobs/" + created.ID + "/advice/" + advObj.Proposal.ID + "/decision"
	validateCall(t, env, http.MethodPost, decURL, `{"decision":"accepted","comment":"Выпускаю патч"}`, nil, http.StatusOK)
	validateCall(t, env, http.MethodPost, decURL, `{"decision":"rejected","comment":"Передумал"}`, nil, http.StatusConflict)

	// 7. GET /health при недоступной БД → 503
	_ = idleEnv.repo.Close()
	validateCall(t, idleEnv, http.MethodGet, "/health", "", map[string]string{"X-API-Key": ""}, http.StatusServiceUnavailable)
}
