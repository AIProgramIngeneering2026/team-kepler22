# Разбор отказа внешней зависимости по журналу (практика 7, п. 7.6)

## Воспроизведение

Отказ внешнего сервиса OSV (`HTTP 503 Service Unavailable` на всех попытках) воспроизводится автотестом на локальном `fakeosv` без доступа в интернет:

```bash
go test -v ./internal/httpapi -run TestIncident_OSVFailure_StructuredLogAnalysis
```

Сценарий теста:
1. `fakeosv` настроен отвечать `503` на 3 подряд запроса (`1` исходная попытка + `2` повтора).
2. Клиент отправляет `POST /jobs` с заголовком `X-Request-ID: inc-req-create-01`.
3. Фоновый обработчик берет Job из хранилища и запускает `osv` через адаптер с таймаутами и повторами из практики 6.
4. После исчерпания повторов Job переходит в `failed` (`error.code = source_unavailable`, `error.source = osv`).
5. Клиент запрашивает состояние `GET /jobs/{id}` с новым заголовком `X-Request-ID: inc-req-get-02`.

## Безопасный фрагмент журнала одного запроса

Секреты (`X-API-Key`) и содержимое SBOM в журнал не пишутся. Все события одной задачи связываются по `job_id`, а фоновая обработка хранит `origin_request_id` исходного HTTP-запроса создания:

```json
{"time":"2026-12-20T19:18:34.4911089+05:00","level":"INFO","msg":"job created","operation":"job.create","request_id":"inc-req-create-01","job_id":"bf758024-d44e-4e75-8952-97e83811e9a2","status":"created","outcome":"created"}
{"time":"2026-12-20T19:18:34.4911089+05:00","level":"INFO","msg":"job started","operation":"job.run","job_id":"bf758024-d44e-4e75-8952-97e83811e9a2","origin_request_id":"inc-req-create-01","status":"running"}
{"time":"2026-12-20T19:18:34.4921091+05:00","level":"INFO","msg":"job fetched","operation":"job.get","request_id":"inc-req-get-02","job_id":"bf758024-d44e-4e75-8952-97e83811e9a2","status":"running","outcome":"ok"}
{"time":"2026-12-20T19:18:34.5538296+05:00","level":"WARN","msg":"job finished","operation":"job.run","job_id":"bf758024-d44e-4e75-8952-97e83811e9a2","origin_request_id":"inc-req-create-01","outcome":"failed","error_code":"source_unavailable","error_source":"osv"}
{"time":"2026-12-20T19:18:34.5549221+05:00","level":"INFO","msg":"job fetched","operation":"job.get","request_id":"inc-req-get-02","job_id":"bf758024-d44e-4e75-8952-97e83811e9a2","status":"failed","outcome":"ok"}
```

Итог Job в ответе `GET /jobs/bf758024-d44e-4e75-8952-97e83811e9a2`:
- `status` - `failed`
- `error.code` - `source_unavailable`
- `error.source` - `osv`
- `report` - `null`

## Факты, подтвержденные журналом

- Запрос создания `request_id = inc-req-create-01` успешно создал Job `bf758024-d44e-4e75-8952-97e83811e9a2` в состоянии `created`.
- Фоновый обработчик (`operation = job.run`) взял ту же задачу в работу (`status = running`) с сохраненным `origin_request_id = inc-req-create-01`.
- Через ~62 мс выполнение завершилось с `outcome = failed`, `error_code = source_unavailable` и `error_source = osv`.
- Запрос чтения `request_id = inc-req-get-02` имеет собственный correlation ID, отличный от `inc-req-create-01`, и увидел переход `running` -> `failed` для того же `job_id`.

## Гипотезы

- Внешний API OSV перегружен или временно недоступен со стороны провайдера (возвращает `503` или рвет соединения).
- Ошибка вызвана промежуточным балансировщиком, прокси или ограничением сети на пути до `api.osv.dev`.

## Чего нельзя установить по журналу и какие данные нужны

- По одному журналу нашего сервиса нельзя установить первопричину на стороне OSV (перегрузка бэкенда, деплой, лимит прокси или сетевая проблема).
- Если бы сбой произошел по таймауту чтения, сам факт таймаута не доказывает, что запрос не дошел до внешнего сервера и не был там обработан.
- Для проверки гипотез нужны: логи и метрики провайдера (или статус-страница OSV), метрики исходящих запросов и HTTP-кодов по попыткам, а также диагностика сети/прокси (DNS, TLS, ответы балансировщика).
