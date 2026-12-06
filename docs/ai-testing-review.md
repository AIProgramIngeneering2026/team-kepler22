# Что предложил ИИ (практика 5, п. 5.6)

## Промпт

```text
Вот доменное ядро Go-сервиса VulnTriage (internal/job, internal/registry, internal/dispatcher,
internal/prioritizer, internal/runner, internal/service, internal/tools/{osv,kev,epss}) и список
уже покрытых сценариев (переходы Job, злодейства З1–З6, базовая валидация, отмена, E2E через SQLite
и Н40–Н49).

Найди 6–8 пропущенных крайних случаев: повторы, гонки, граничные значения, отказы хранилища/внешнего
сервиса. Для каждого случая укажи место в коде, что может пойти не так и какой тест стоит добавить.
```

## Разбор находок

| # | Находка ИИ | Решение | Где проверено или почему неприменимо |
|---|---|---|---|
| 1 | Точные границы порогов в `Prioritizer`: в тестах проверялись значения внутри диапазонов, но не границы `EPSS == 0.10`, `CVSS == 9.0` при `EPSS == 0.01` и `0.009` (должно быть `planned`, а не `soon`), `CVSS == 7.0`, комбинация `InKEV && Malicious` | Добавили тест | `Test_Prioritizer_Classify_WhenAtThresholdBoundaries_AssignsExpectedLevel` в [prioritizer_unit_test.go](../internal/prioritizer/prioritizer_unit_test.go) |
| 2 | Граничные оценки `EPSS` (`0.0`, `1.0`, `<0`, `>1`) и несколько CVE у одной находки: оценки `0.0` и `1.0` валидны, а `-0.01` и `1.01` должны игнорироваться | Добавили тест | `Test_ToolEPSS_Run_WhenScoresAtBoundariesOrMultipleCVEs_AppliesValidMax` в [epss_unit_test.go](../internal/tools/epss/epss_unit_test.go) |
| 3 | `OSV` при SBOM, где у всех компонентов нет версии: `osv.Client.Query` не должен вызываться, все компоненты уходят в `Skipped` | Добавили тест | `Test_ToolOSV_Run_WhenAllComponentsLackVersion_SkipsAllWithoutCallingClient` в [osv_unit_test.go](../internal/tools/osv/osv_unit_test.go) |
| 4 | Регистрозависимость имён источников (`"OSV"` вместо `"osv"`): должен возвращаться `unknown_tool` с полем `sources[i]` без приведения регистра | Добавили тест | `Test_Service_Submit_WhenSourceNameHasWrongCase_ReturnsUnknownTool` в [edge_cases_test.go](../internal/service/edge_cases_test.go) |
| 5 | Отказ хранилища при `Submit` и исчерпание `cancelAttempts` при постоянном `ErrConflict` в `Service.Cancel`: ошибка должна пробрасываться без паники и без пробуждения планировщика | Добавили тест | `Test_Service_Submit_WhenRepositoryFails_ReturnsErrorAndDoesNotNotify`, `Test_Service_Cancel_WhenConflictPersists_ExhaustsRetriesAndReturnsErrConflict` в [edge_cases_test.go](../internal/service/edge_cases_test.go) |
| 6 | Конкурентный `Cancel` одного Job из нескольких горутин: ровно один вызов завершает переход в `cancelled`, остальные получают `ErrInvalidTransition` | Добавили тест | `Test_Service_Cancel_WhenCalledConcurrently_LeavesConsistentCancelledState` в [edge_cases_test.go](../internal/service/edge_cases_test.go) |
| 7 | `Runner.RecoverInterrupted` при смешанной очереди (`running`, `created`, `done`): после перезапуска только `running` становятся `failed (interrupted)`, а `created` остаются в очереди | Добавили тест | `Test_Runner_RecoverInterrupted_WhenMixedQueueExists_FailsOnlyRunningAndKeepsCreated` в [edge_cases_test.go](../internal/service/edge_cases_test.go) |
| 8 | Сбой `job.Restore`, если у активного Job (`created` или `running`) заполнено `FinishedAt` | Добавили тест | `Test_Job_Restore_WhenSnapshotInconsistent_ReturnsErrInvalidJob` в [job_unit_test.go](../internal/job/job_unit_test.go) |
| 9 | Переполнение стека при циклическом дереве `dependencies` в CycloneDX SBOM | Неприменимо | По контракту (`docs/api/openapi.yaml`, схема `CycloneDXSbom`) парсер читает только плоский массив `components` (до 10 000 элементов) и игнорирует `dependencies`, рекурсивного обхода в коде нет |
| 10 | Откат транзакции при частичном сбое внешнего HTTP-запроса к OSV/KEV/EPSS | Неприменимо | Внешние запросы выполняются вне транзакции БД (в `Dispatcher`), а транзакция открывается только на короткую запись итогового статуса и отчёта в `sqlite.Update` |
