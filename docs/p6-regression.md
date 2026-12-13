# Регрессия содержимого ответа OSV (практика 6, п. 6.3)

## Описание проблемы

Внешний сервис OSV может вернуть HTTP 200 OK с заголовком `Content-Type: application/json` и синтаксически корректным JSON, в котором нарушена структура полезной нагрузки: отсутствует поле `results`, массив `results` короче числа отправленных компонентов или найдена запись без идентификатора `id`. Без проверки содержимого адаптер возвращал пустой список находок, и Job ошибочно завершался статусом `done` как безопасный.

## Сценарий Gherkin

```gherkin
Feature: Проверка содержимого ответа OSV.dev

  Scenario Outline: Повреждённое содержимое при статусе 200 и application/json переводит Job в failed
    Given внешний сервис OSV возвращает HTTP 200 OK и Content-Type application/json
    And тело ответа содержит "<невалидное_содержимое>"
    When клиент отправляет SBOM с одним компонентом через POST /jobs
    Then Job завершается в состоянии failed с кодом ошибки bad_source_response
    And поле report в ответе GET /jobs/{id} равно null

    Examples:
      | невалидное_содержимое                  |
      | {"status":"maintenance"}               |
      | {"results":[]}                         |
      | {"results":[{"vulns":[{"id":""}]}]}    |
```

## Падение на версии без проверки содержимого

Команда запуска: `go test -v ./internal/adapters/osv -run Test_OSVAdapter_ContentRegression`

```text
=== RUN   Test_OSVAdapter_ContentRegression_WhenResultsMissingOrTruncated_FailsJobInsteadOfDone
=== RUN   Test_OSVAdapter_ContentRegression_WhenResultsMissingOrTruncated_FailsJobInsteadOfDone/missing_results_field
    contract_test.go:113: ожидали failed(bad_source_response) и report=nil, получили status=done err=<nil> report=&{Findings:[]}
=== RUN   Test_OSVAdapter_ContentRegression_WhenResultsMissingOrTruncated_FailsJobInsteadOfDone/truncated_empty_results_array
    contract_test.go:113: ожидали failed(bad_source_response) и report=nil, получили status=done err=<nil> report=&{Findings:[]}
=== RUN   Test_OSVAdapter_ContentRegression_WhenResultsMissingOrTruncated_FailsJobInsteadOfDone/vuln_with_empty_id
    contract_test.go:113: ожидали failed(bad_source_response) и report=nil, получили status=done err=<nil> report=&{Findings:[{IDs:[] CVEs:[] Level:no_data InKEV:false FixedVersions:[]}]}
--- FAIL: Test_OSVAdapter_ContentRegression_WhenResultsMissingOrTruncated_FailsJobInsteadOfDone (0.14s)
    --- FAIL: Test_OSVAdapter_ContentRegression_WhenResultsMissingOrTruncated_FailsJobInsteadOfDone/missing_results_field (0.07s)
    --- FAIL: Test_OSVAdapter_ContentRegression_WhenResultsMissingOrTruncated_FailsJobInsteadOfDone/truncated_empty_results_array (0.04s)
    --- FAIL: Test_OSVAdapter_ContentRegression_WhenResultsMissingOrTruncated_FailsJobInsteadOfDone/vuln_with_empty_id (0.04s)
FAIL
FAIL	github.com/AIProgramIngeneering2026/team-kepler22/internal/adapters/osv	2.226s
FAIL
```

## Прохождение после добавления проверки

```text
=== RUN   Test_OSVAdapter_ContentRegression_WhenResultsMissingOrTruncated_FailsJobInsteadOfDone
=== RUN   Test_OSVAdapter_ContentRegression_WhenResultsMissingOrTruncated_FailsJobInsteadOfDone/missing_results_field
=== RUN   Test_OSVAdapter_ContentRegression_WhenResultsMissingOrTruncated_FailsJobInsteadOfDone/truncated_empty_results_array
=== RUN   Test_OSVAdapter_ContentRegression_WhenResultsMissingOrTruncated_FailsJobInsteadOfDone/vuln_with_empty_id
--- PASS: Test_OSVAdapter_ContentRegression_WhenResultsMissingOrTruncated_FailsJobInsteadOfDone (0.10s)
    --- PASS: Test_OSVAdapter_ContentRegression_WhenResultsMissingOrTruncated_FailsJobInsteadOfDone/missing_results_field (0.06s)
    --- PASS: Test_OSVAdapter_ContentRegression_WhenResultsMissingOrTruncated_FailsJobInsteadOfDone/truncated_empty_results_array (0.02s)
    --- PASS: Test_OSVAdapter_ContentRegression_WhenResultsMissingOrTruncated_FailsJobInsteadOfDone/vuln_with_empty_id (0.02s)
PASS
ok  	github.com/AIProgramIngeneering2026/team-kepler22/internal/adapters/osv	0.817s
```
