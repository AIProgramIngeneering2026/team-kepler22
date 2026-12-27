# План изменения и контракт агента-советника (практика 8, п. 8.1 и 8.2)

## 1. Выбранный Job и польза для оператора

Выбранная операция - завершенная проверка SBOM (`Job` в конечном состоянии `done`, `partial`, `failed` или `cancelled`).

После завершения проверки дежурный разбирает отчет или причину сбоя и решает, что делать дальше. Агент-советник анализирует только безопасную сводку завершенного Job, предлагает один следующий шаг из закрытого списка и перечисляет проверяемые факты из сводки, на которых основан совет. Решение всегда принимает человек (даже при `confidence = 1.0`), а следующая смена видит и исходный Job, и совет, и итоговое решение с комментарием.

## 2. Границы агента

### Доступные агенту поля (белый список)

В `AdvisorInput` передается только агрегированная сводка завершенного Job:
- `job_id` - идентификатор Job
- `job_status` - итоговый статус (`done`, `partial`, `failed`, `cancelled`)
- `error_code` - код ошибки (если Job в `failed`)
- `error_source` - имя источника ошибки (если Job в `failed`)
- `missing_sources` - список не ответивших Enricher (если `partial`)
- `findings_total`, `urgent_count`, `soon_count`, `planned_count`, `later_count`, `no_data_count` - счетчики находок по уровням
- `top_cve` - первый CVE из самой опасной находки (если есть)
- `skipped_count` - число пропущенных компонентов

В контекст агента никогда не попадают `X-API-Key`, заголовки HTTP, сырой JSON SBOM, имена и PURL приватных пакетов, DSN БД и внутренние поля хранилища.

### Запрещенные действия агента

- Менять статус, отчет или ошибку Job.
- Перезапускать Job или вызывать внешние источники (`OSV`, `KEV`, `EPSS`).
- Выполнять рекомендованное действие.
- Записывать или подменять решение оператора (`decision`, `status`, `auto_approve` и любые неизвестные поля).
- Запускаться автоматически при обычном чтении `GET /jobs/{id}`.

## 3. Где код проверяет права, состояние и ответ Tool

- Права доступа - `internal/httpapi/middleware.go` (`requireAPIKey`, проверка `X-API-Key` до всех обработчиков `/jobs/{id}/advice*`).
- Валидность UUID и тела запроса - `internal/httpapi/advice.go` (`DisallowUnknownFields`, непустой `comment`, допустимый `decision`).
- Состояние Job - `internal/advice/service.go` (`RequestAdvice`): проверяет существование Job (`job_not_found`) и конечный статус (`created`/`running` дают `invalid_transition`) строго до вызова `AdvisorTool.Advise`.
- Ответ Tool - `internal/advice/validate.go` (`ValidateProposal`): строгий JSON-декодер (`DisallowUnknownFields`), проверка `action` по закрытому списку, непустой `reason`, диапазон `0 <= confidence <= 1`, непустой `evidence` и точное совпадение каждой пары `(field, value)` с переданным `AdvisorInput`.

## 4. Контракт предложения (Tool и HTTP API)

### Закрытый перечень допустимых действий (`action`)

- `escalate_urgent_patch` - срочно эскалировать и выпустить патч (есть находки уровня `urgent`)
- `schedule_remediation` - запланировать обновление зависимостей в ближайшем релизе (есть `soon`, `planned` или `later` без `urgent`)
- `verify_clean_result` - зафиксировать чистый результат и закрыть разбор (`done` с 0 находок)
- `check_external_source` - проверить доступность или контракт внешнего источника (`failed` с `source_unavailable`/`bad_source_response` или `partial` с `missing_sources`)
- `manual_triage` - провести ручной разбор (`failed` с `interrupted`/`internal_error`, `cancelled`, либо находки только `no_data`)

### Вход и выход `tool.AdvisorTool`

Вход (`AdvisorInput`):

```json
{
  "job_id": "a55f9316-1ffe-44c3-92a3-9ad71ed3f272",
  "job_status": "failed",
  "error_code": "source_unavailable",
  "error_source": "osv",
  "findings_total": 0,
  "urgent_count": 0,
  "soon_count": 0,
  "planned_count": 0,
  "later_count": 0,
  "no_data_count": 0,
  "skipped_count": 0
}
```

Пример корректного ответа агента для отказа OSV:

```json
{
  "action": "check_external_source",
  "reason": "Источник osv вернул source_unavailable. Перед повторным запуском стоит проверить доступность OSV и сетевой маршрут.",
  "evidence": [
    {"field": "job_status", "value": "failed"},
    {"field": "error_code", "value": "source_unavailable"},
    {"field": "error_source", "value": "osv"}
  ],
  "confidence": 0.85
}
```

Пример корректного ответа агента для успешного Job с `urgent`:

```json
{
  "action": "escalate_urgent_patch",
  "reason": "Найдены уязвимости уровня urgent (например CVE-2021-44228). Рекомендуется срочно выпустить обновление компонента.",
  "evidence": [
    {"field": "job_status", "value": "done"},
    {"field": "urgent_count", "value": "1"},
    {"field": "top_cve", "value": "CVE-2021-44228"}
  ],
  "confidence": 0.95
}
```

### Операции HTTP API (подробная схема в `docs/api/openapi.yaml`)

- `POST /jobs/{id}/advice` - запускает анализ завершенного Job через `AdvisorTool`, проверяет ответ и сохраняет одно предложение со статусом `pending_decision` (`201 Created`, повтор - `200 OK` с тем же предложением). При таймауте агента - `503` (`advisor_unavailable`), при невалидном ответе - `502` (`advisor_bad_response`).
- `GET /jobs/{id}/advice` - читает сохраненное предложение и решение оператора (`proposal: null, decision: null`, если анализ еще не запрашивали). Анализ не запускает.
- `POST /jobs/{id}/advice/{proposal_id}/decision` - записывает окончательное решение оператора (`decision`: `accepted` или `rejected`, обязательный непустой `comment`) с серверным временем `decided_at`. Повтор с тем же `decision` и `comment` возвращает `200 OK` с прежним `decided_at`. Изменение выбора или комментария возвращает `409 Conflict` (`decision_conflict`).

Существующий `GET /jobs/{id}` не меняется - старые клиенты продолжают получать прежний JSON.

## 5. Изменения в БД

Миграции добавляют две отдельные таблицы (ответ агента и решение оператора разделены), не затрагивая существующие `jobs`, `job_reports`, `job_transitions`, `idempotency_keys`:
- SQLite - `internal/storage/sqlite/migrations/0003_job_advice.sql`
- PostgreSQL - `internal/storage/postgres/migrations/0002_job_advice.sql`

Таблицы:
- `job_proposals` (`id` PK, `job_id` UNIQUE FK -> `jobs(id)`, `action`, `reason`, `evidence_json`, `confidence`, `status`, `created_at`) - гарантирует не более одного принятого системой предложения на завершенный Job.
- `job_decisions` (`proposal_id` PK FK -> `job_proposals(id)`, `job_id` UNIQUE FK -> `jobs(id)`, `decision`, `comment`, `decided_at`) - хранит решение оператора отдельно от предложения и защищает первое решение от перезаписи при гонке.

## 6. Риски, проверка и откат

Риски:
- Агент выдумывает факт, которого нет в Job, или возвращает действие вне списка - закрывается строгой проверкой `evidence` по белому списку полей и закрытым `action`.
- Попытка подмены решения оператора через дополнительные поля в ответе агента (prompt injection) - закрывается `DisallowUnknownFields` и отдельным хранением решения.
- Гонка двух одновременных запросов анализа или двух операторов - закрывается per-job координацией и `UNIQUE`/транзакциями в БД.
- Повторное срабатывание внешней операции (OSV/KEV/EPSS) при принятии совета - закрывается тем, что `advice.Service` не имеет доступа к `Runner`/`Dispatcher`/`Registry`.

Способы проверки:
- Юнит-тесты валидатора (`internal/advice/validate_test.go`).
- Интеграционные и конкурентные тесты HTTP API (`internal/httpapi/advice_test.go`, `openapi_test.go`, `internal/storage/postgres/advice_test.go`) на все сценарии п. 8.4-8.6.
- Проверка миграции на БД предыдущей версии с завершенным Job и перезапуском сервиса.

План отката:
- Отключить маршруты `/jobs/{id}/advice*` и убрать `advice.Service` из `cmd/vulntriage/main.go` (старые эндпоинты `/jobs*` не зависят от новых таблиц).
- При необходимости очистить схему: `DROP TABLE IF EXISTS job_decisions; DROP TABLE IF EXISTS job_proposals;` и удалить запись версии миграции из `schema_migrations`. Исходные данные в `jobs` и `job_reports` при откате не теряются.
