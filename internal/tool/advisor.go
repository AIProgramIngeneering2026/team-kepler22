package tool

import (
	"context"
	"encoding/json"
	"errors"
)

var (
	// ErrAdvisorUnavailable: агент-советник не ответил вовремя или недоступен.
	ErrAdvisorUnavailable = errors.New("advisor_unavailable")
	// ErrAdvisorBadResponse: ответ агента нарушает схему, список действий или факты.
	ErrAdvisorBadResponse = errors.New("advisor_bad_response")
)

// AdvisorInput содержит только разрешённые поля сводки завершённого Job.
// Секреты, сырой SBOM и внутренние данные БД в этот контекст не попадают.
type AdvisorInput struct {
	JobID          string   `json:"job_id"`
	JobStatus      string   `json:"job_status"`
	ErrorCode      string   `json:"error_code,omitempty"`
	ErrorSource    string   `json:"error_source,omitempty"`
	MissingSources []string `json:"missing_sources,omitempty"`
	FindingsTotal  int      `json:"findings_total"`
	UrgentCount    int      `json:"urgent_count"`
	SoonCount      int      `json:"soon_count"`
	PlannedCount   int      `json:"planned_count"`
	LaterCount     int      `json:"later_count"`
	NoDataCount    int      `json:"no_data_count"`
	TopCVE         string   `json:"top_cve,omitempty"`
	SkippedCount   int      `json:"skipped_count"`
}

// AdvisorTool задаёт контракт агента-советника (практика 8, п. 8.2-8.3).
// Реализация возвращает сырой JSON, который ядро строго проверяет перед сохранением.
type AdvisorTool interface {
	Name() string
	Description() string
	Advise(ctx context.Context, in AdvisorInput) (json.RawMessage, error)
}
