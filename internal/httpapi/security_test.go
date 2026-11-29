package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/httpapi"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/service"
)

// --- Тесты против нарушений контракта Н40–Н49 (для раздела отчёта p4.md) ---

// Н40: Чужой Job — без валидного ключа доступ закрыт (401), несуществующий UUID даёт 404.
func TestN40ForeignAndUnauthorizedJob(t *testing.T) {
	env := newTestEnv(t, "", fakeOSV{}, false)
	resp, data := env.do(t, http.MethodPost, "/jobs", validSBOMBody("log4j-core", "2.14.1"), nil)
	var created apiJobResp
	_ = json.Unmarshal(data, &created)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /jobs: %d %s", resp.StatusCode, data)
	}

	// Посторонний без ключа не может прочитать или отменить Job.
	r1, b1 := env.do(t, http.MethodGet, "/jobs/"+created.ID, "", map[string]string{"X-API-Key": ""})
	assertUnifiedError(t, r1, b1, http.StatusUnauthorized, httpapi.CodeUnauthorized)

	r2, b2 := env.do(t, http.MethodPost, "/jobs/"+created.ID+"/cancel", "", map[string]string{"X-API-Key": "attacker-key"})
	assertUnifiedError(t, r2, b2, http.StatusUnauthorized, httpapi.CodeUnauthorized)

	// Подбор несуществующего UUID даёт 404.
	r3, b3 := env.do(t, http.MethodGet, "/jobs/99999999-9999-4999-8999-999999999999", "", nil)
	assertUnifiedError(t, r3, b3, http.StatusNotFound, httpapi.CodeJobNotFound)
}

// Н41: Сам себе статус — нельзя передать status/report в POST /jobs и нет PATCH /jobs/{id}.
func TestN41CannotForgeStatusOrPatch(t *testing.T) {
	env := newTestEnv(t, "", fakeOSV{}, false)

	// Попытка подсунуть status в POST /jobs.
	forged := `{"sbom":{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"a","version":"1"}]},"status":"done"}`
	r1, b1 := env.do(t, http.MethodPost, "/jobs", forged, nil)
	errResp := assertUnifiedError(t, r1, b1, http.StatusBadRequest, httpapi.CodeInvalidParams)
	if errResp.Error.Details == nil || errResp.Error.Details.Field != "status" {
		t.Fatalf("ожидали details.field=status, получили %+v", errResp.Error.Details)
	}

	// Попытка изменить статус через PATCH /jobs/{id}.
	r2, b2 := env.do(t, http.MethodPatch, "/jobs/11111111-1111-4111-8111-111111111111", `{"status":"done"}`, nil)
	assertUnifiedError(t, r2, b2, http.StatusMethodNotAllowed, httpapi.CodeInvalidParams)
}

// Н43: Весь каталог разом / огромный вход — списка всех Job нет, вход ограничен 5 МБ и 10 000 компонентов.
func TestN43NoCatalogDumpAndSizeLimits(t *testing.T) {
	env := newTestEnv(t, "", fakeOSV{}, false)

	// Нет эндпоинта GET /jobs для выгрузки всех заданий.
	rList, bList := env.do(t, http.MethodGet, "/jobs", "", nil)
	assertUnifiedError(t, rList, bList, http.StatusMethodNotAllowed, httpapi.CodeInvalidParams)

	// Тело больше 5 МБ → 413 payload_too_large.
	huge := `{"sbom":{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"` + strings.Repeat("a", 5*1024*1024) + `"}]}}`
	rHuge, bHuge := env.do(t, http.MethodPost, "/jobs", huge, nil)
	assertUnifiedError(t, rHuge, bHuge, http.StatusRequestEntityTooLarge, httpapi.CodePayloadTooLarge)

	// Больше 10 000 компонентов (при размере тела < 5 МБ) → 400 invalid_params.
	var buf bytes.Buffer
	buf.WriteString(`{"sbom":{"bomFormat":"CycloneDX","specVersion":"1.5","components":[`)
	for i := 0; i <= service.MaxComponents; i++ {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.WriteString(`{"name":"x"}`)
	}
	buf.WriteString(`]}}`)
	rMany, bMany := env.do(t, http.MethodPost, "/jobs", buf.String(), nil)
	errResp := assertUnifiedError(t, rMany, bMany, http.StatusBadRequest, httpapi.CodeInvalidParams)
	if errResp.Error.Details == nil || errResp.Error.Details.Field != "sbom.components" {
		t.Fatalf("ожидали sbom.components, получили %+v", errResp.Error.Details)
	}
}

// Н44: Служебные операции — без ключа доступен только read-only /health, админских ручек нет.
func TestN44ServiceEndpointsProtected(t *testing.T) {
	env := newTestEnv(t, "", fakeOSV{}, false)

	rHealth, _ := env.do(t, http.MethodGet, "/health", "", map[string]string{"X-API-Key": ""})
	if rHealth.StatusCode != http.StatusOK {
		t.Fatalf("GET /health должен быть 200, получили %d", rHealth.StatusCode)
	}

	rAdmin, bAdmin := env.do(t, http.MethodPost, "/admin/reset", "", nil)
	assertUnifiedError(t, rAdmin, bAdmin, http.StatusNotFound, httpapi.CodeJobNotFound)

	rJobsNoKey, bJobsNoKey := env.do(t, http.MethodPost, "/jobs", validSBOMBody("a", "1"), map[string]string{"X-API-Key": ""})
	assertUnifiedError(t, rJobsNoKey, bJobsNoKey, http.StatusUnauthorized, httpapi.CodeUnauthorized)
}

// Н45: Минус товар / недопустимые значения — пустой SBOM, компонент без имени, дубликат источника,
// только Enricher без Finder и слишком длинный Idempotency-Key отклоняются с 400.
func TestN45InvalidContractValuesRejected(t *testing.T) {
	env := newTestEnv(t, "", fakeOSV{}, false)

	cases := []struct {
		name    string
		body    string
		headers map[string]string
		field   string
	}{
		{"пустой список компонентов", `{"sbom":{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}}`, nil, "sbom.components"},
		{"компонент без name", `{"sbom":{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"version":"1.0"}]}}`, nil, "sbom.components[0].name"},
		{"дубликат источника", `{"sbom":{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"a"}]},"sources":["osv","osv"]}`, nil, "sources[1]"},
		{"нет Finder", `{"sbom":{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"a"}]},"sources":["kev"]}`, nil, "sources"},
		{"пустой Idempotency-Key", validSBOMBody("a", "1"), map[string]string{"Idempotency-Key": ""}, "Idempotency-Key"},
		{"слишком длинный Idempotency-Key", validSBOMBody("a", "1"), map[string]string{"Idempotency-Key": strings.Repeat("k", 129)}, "Idempotency-Key"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp, data := env.do(t, http.MethodPost, "/jobs", c.body, c.headers)
			errResp := assertUnifiedError(t, resp, data, http.StatusBadRequest, httpapi.CodeInvalidParams)
			if errResp.Error.Details == nil || errResp.Error.Details.Field != c.field {
				t.Fatalf("details.field = %+v, ожидали %q", errResp.Error.Details, c.field)
			}
		})
	}
	n, _ := env.repo.CountJobs(context.Background())
	if n != 0 {
		t.Fatalf("после невалидных запросов создано %d Job вместо 0", n)
	}
}

// Н47: Двойной клик — повтор (в том числе параллельный) с тем же Idempotency-Key не создаёт второй Job.
func TestN47DoubleClickCreatesSingleJob(t *testing.T) {
	env := newTestEnv(t, "", fakeOSV{}, false)
	body := validSBOMBody("log4j-core", "2.14.1")
	hdr := map[string]string{"Idempotency-Key": "double-click-key"}

	const parallel = 8
	var wg sync.WaitGroup
	ids := make(chan string, parallel)
	statuses := make(chan int, parallel)
	for i := 0; i < parallel; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, data := env.do(t, http.MethodPost, "/jobs", body, hdr)
			statuses <- resp.StatusCode
			var j apiJobResp
			if err := json.Unmarshal(data, &j); err == nil {
				ids <- j.ID
			}
		}()
	}
	wg.Wait()
	close(ids)
	close(statuses)

	var firstID string
	createdCount := 0
	for st := range statuses {
		if st == http.StatusAccepted {
			createdCount++
		} else if st != http.StatusOK {
			t.Fatalf("неожиданный статус при двойном клике: %d", st)
		}
	}
	for id := range ids {
		if firstID == "" {
			firstID = id
		} else if id != firstID {
			t.Fatalf("двойной клик вернул разные id: %s и %s", firstID, id)
		}
	}
	if createdCount != 1 {
		t.Fatalf("ожидали ровно один ответ 202, получили %d", createdCount)
	}
	if n, _ := env.repo.CountJobs(context.Background()); n != 1 {
		t.Fatalf("в БД должно быть 1 задание, получили %d", n)
	}
}

// Н48: Двойное действие — повторная отмена и отмена завершённого Job дают 409 invalid_transition.
func TestN48DoubleCancelRejected(t *testing.T) {
	env := newTestEnv(t, "", fakeOSV{}, false)
	_, data := env.do(t, http.MethodPost, "/jobs", validSBOMBody("log4j-core", "2.14.1"), nil)
	var created apiJobResp
	_ = json.Unmarshal(data, &created)

	r1, b1 := env.do(t, http.MethodPost, "/jobs/"+created.ID+"/cancel", "", nil)
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("первая отмена: %d %s", r1.StatusCode, b1)
	}

	r2, b2 := env.do(t, http.MethodPost, "/jobs/"+created.ID+"/cancel", "", nil)
	assertUnifiedError(t, r2, b2, http.StatusConflict, httpapi.CodeInvalidTransition)
}

// Н49: Старый ключ, новое тело — повтор с тем же Idempotency-Key и другим телом даёт 409 idempotency_conflict.
func TestN49SameIdempotencyKeyDifferentBody(t *testing.T) {
	env := newTestEnv(t, "", fakeOSV{}, false)
	hdr := map[string]string{"Idempotency-Key": "reused-key-49"}

	r1, b1 := env.do(t, http.MethodPost, "/jobs", validSBOMBody("log4j-core", "2.14.1"), hdr)
	if r1.StatusCode != http.StatusAccepted {
		t.Fatalf("первый запрос: %d %s", r1.StatusCode, b1)
	}

	r2, b2 := env.do(t, http.MethodPost, "/jobs", validSBOMBody("lodash", "4.17.11"), hdr)
	assertUnifiedError(t, r2, b2, http.StatusConflict, httpapi.CodeIdempotencyConflict)

	if n, _ := env.repo.CountJobs(context.Background()); n != 1 {
		t.Fatalf("при конфликте идемпотентности не должен создаваться второй Job, а их %d", n)
	}
}
