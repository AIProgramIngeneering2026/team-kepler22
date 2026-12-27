// Package advisor содержит mock-реализацию tool.AdvisorTool для локальной работы и тестов без LLM.
package advisor

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/advice"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tool"
)

// Mock реализует tool.AdvisorTool с детерминированными правилами поверх безопасной сводки Job.
type Mock struct{}

var _ tool.AdvisorTool = (*Mock)(nil)

func NewMock() *Mock { return &Mock{} }

func (*Mock) Name() string { return "mock-advisor" }

func (*Mock) Description() string {
	return "Локальный mock-агент, предлагающий следующий операционный шаг по завершённому Job"
}

type mockPayload struct {
	Action     advice.Action     `json:"action"`
	Reason     string            `json:"reason"`
	Evidence   []advice.Evidence `json:"evidence"`
	Confidence float64           `json:"confidence"`
}

func (*Mock) Advise(ctx context.Context, in tool.AdvisorInput) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var out mockPayload
	switch {
	case in.JobStatus == "failed" && (in.ErrorCode == "source_unavailable" || in.ErrorCode == "bad_source_response"):
		ev := []advice.Evidence{
			{Field: "job_status", Value: in.JobStatus},
			{Field: "error_code", Value: in.ErrorCode},
		}
		reason := fmt.Sprintf("Проверка завершилась ошибкой %s. Перед повторным запуском проверьте доступность внешнего источника.", in.ErrorCode)
		if in.ErrorSource != "" {
			ev = append(ev, advice.Evidence{Field: "error_source", Value: in.ErrorSource})
			reason = fmt.Sprintf("Источник %s вернул %s. Перед повторным запуском проверьте доступность источника и сетевой маршрут.", in.ErrorSource, in.ErrorCode)
		}
		out = mockPayload{
			Action:     advice.ActionCheckExternalSource,
			Reason:     reason,
			Evidence:   ev,
			Confidence: 0.85,
		}

	case in.JobStatus == "failed" || in.JobStatus == "cancelled":
		ev := []advice.Evidence{{Field: "job_status", Value: in.JobStatus}}
		if in.ErrorCode != "" {
			ev = append(ev, advice.Evidence{Field: "error_code", Value: in.ErrorCode})
		}
		out = mockPayload{
			Action:     advice.ActionManualTriage,
			Reason:     "Задание завершилось без отчёта. Разберите причину прерывания или отмены перед решением о новом запуске.",
			Evidence:   ev,
			Confidence: 0.75,
		}

	case in.UrgentCount > 0:
		ev := []advice.Evidence{
			{Field: "job_status", Value: in.JobStatus},
			{Field: "urgent_count", Value: strconv.Itoa(in.UrgentCount)},
		}
		reason := fmt.Sprintf("Найдено уязвимостей уровня urgent: %d. Рекомендуется срочно эскалировать выпуск патча.", in.UrgentCount)
		if in.TopCVE != "" {
			ev = append(ev, advice.Evidence{Field: "top_cve", Value: in.TopCVE})
			reason = fmt.Sprintf("Найдены уязвимости уровня urgent (например %s). Рекомендуется срочно обновить затронутый компонент.", in.TopCVE)
		}
		out = mockPayload{
			Action:     advice.ActionEscalateUrgentPatch,
			Reason:     reason,
			Evidence:   ev,
			Confidence: 0.95,
		}

	case in.JobStatus == "partial" && len(in.MissingSources) > 0:
		out = mockPayload{
			Action: advice.ActionCheckExternalSource,
			Reason: fmt.Sprintf("Отчёт неполный: не ответили источники %s. Сверьте их доступность перед закрытием разбора.", strings.Join(in.MissingSources, ", ")),
			Evidence: []advice.Evidence{
				{Field: "job_status", Value: in.JobStatus},
				{Field: "missing_sources", Value: strings.Join(in.MissingSources, ",")},
			},
			Confidence: 0.80,
		}

	case in.SoonCount > 0 || in.PlannedCount > 0 || in.LaterCount > 0:
		out = mockPayload{
			Action: advice.ActionScheduleRemediation,
			Reason: fmt.Sprintf("Критичных находок уровня urgent нет, всего найдено %d уязвимостей. Рекомендуется запланировать обновление зависимостей.", in.FindingsTotal),
			Evidence: []advice.Evidence{
				{Field: "job_status", Value: in.JobStatus},
				{Field: "findings_total", Value: strconv.Itoa(in.FindingsTotal)},
			},
			Confidence: 0.85,
		}

	case in.NoDataCount > 0:
		out = mockPayload{
			Action: advice.ActionManualTriage,
			Reason: fmt.Sprintf("Найдены уязвимости без оценок CVSS и EPSS (%d). Требуется ручная оценка применимости.", in.NoDataCount),
			Evidence: []advice.Evidence{
				{Field: "job_status", Value: in.JobStatus},
				{Field: "no_data_count", Value: strconv.Itoa(in.NoDataCount)},
			},
			Confidence: 0.70,
		}

	default:
		out = mockPayload{
			Action: advice.ActionVerifyCleanResult,
			Reason: "Известных уязвимостей по проверенным источникам не найдено. Можно зафиксировать чистый результат.",
			Evidence: []advice.Evidence{
				{Field: "job_status", Value: in.JobStatus},
				{Field: "findings_total", Value: strconv.Itoa(in.FindingsTotal)},
			},
			Confidence: 0.90,
		}
	}

	b, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(b), nil
}
