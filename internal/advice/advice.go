// Package advice реализует сценарий «агент предлагает, оператор решает» (практика 8).
package advice

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/job"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tool"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/vuln"
)

// Action задаёт закрытый перечень допустимых рекомендаций агента.
type Action string

const (
	ActionEscalateUrgentPatch Action = "escalate_urgent_patch"
	ActionScheduleRemediation Action = "schedule_remediation"
	ActionVerifyCleanResult   Action = "verify_clean_result"
	ActionCheckExternalSource Action = "check_external_source"
	ActionManualTriage        Action = "manual_triage"
)

func (a Action) Valid() bool {
	switch a {
	case ActionEscalateUrgentPatch,
		ActionScheduleRemediation,
		ActionVerifyCleanResult,
		ActionCheckExternalSource,
		ActionManualTriage:
		return true
	}
	return false
}

// ProposalStatus отражает состояние предложения агента.
type ProposalStatus string

const (
	StatusPendingDecision ProposalStatus = "pending_decision"
	StatusAccepted        ProposalStatus = "accepted"
	StatusRejected        ProposalStatus = "rejected"
)

// DecisionKind задаёт выбор оператора.
type DecisionKind string

const (
	DecisionAccepted DecisionKind = "accepted"
	DecisionRejected DecisionKind = "rejected"
)

func (d DecisionKind) Valid() bool {
	return d == DecisionAccepted || d == DecisionRejected
}

// Evidence связывает утверждение агента с конкретным полем и значением из AdvisorInput.
type Evidence struct {
	Field string `json:"field"`
	Value string `json:"value"`
}

// Proposal это проверенное предложение агента для одного завершённого Job.
type Proposal struct {
	ID         string
	JobID      string
	Status     ProposalStatus
	Action     Action
	Reason     string
	Evidence   []Evidence
	Confidence float64
	CreatedAt  time.Time
}

func (p Proposal) Clone() Proposal {
	c := p
	c.Evidence = append([]Evidence(nil), p.Evidence...)
	return c
}

// Decision это окончательное решение оператора, хранящееся отдельно от ответа агента.
type Decision struct {
	ProposalID string
	JobID      string
	Decision   DecisionKind
	Comment    string
	DecidedAt  time.Time
}

// Record объединяет предложение и решение (если принято) для одного Job.
type Record struct {
	JobID    string
	Proposal *Proposal
	Decision *Decision
}

var (
	ErrAdviceNotFound   = errors.New("advice_not_found")
	ErrDecisionConflict = errors.New("decision_conflict")
	ErrInvalidDecision  = errors.New("invalid_decision")
)

// DecisionInputError указывает, какое поле запроса решения оператора неверно.
type DecisionInputError struct {
	Field   string
	Message string
}

func (e *DecisionInputError) Error() string {
	return fmt.Sprintf("%s: %s", e.Field, e.Message)
}

func (e *DecisionInputError) Unwrap() error { return ErrInvalidDecision }

// Repository хранит предложения и решения операторов отдельно от таблицы jobs.
type Repository interface {
	// GetAdvice возвращает предложение и решение для jobID (Proposal == nil, если анализа ещё не было).
	GetAdvice(ctx context.Context, jobID string) (Record, error)
	// SaveProposal атомарно сохраняет предложение для jobID. Если предложение для jobID уже есть,
	// возвращает существующую запись и created = false.
	SaveProposal(ctx context.Context, p Proposal) (rec Record, created bool, err error)
	// SaveDecision атомарно фиксирует решение оператора по proposalID.
	// - Если предложение не найдено (или не принадлежит jobID) -> ErrAdviceNotFound.
	// - Если решения ещё нет -> сохраняет решение и обновляет статус предложения, возвращает запись.
	// - Если решение уже есть с тем же выбором и комментарием -> возвращает прежнюю запись (идемпотентно).
	// - Если решение уже есть с другим выбором или комментарием -> ErrDecisionConflict.
	SaveDecision(ctx context.Context, d Decision) (Record, error)
}

// BuildInput собирает белый список полей для агента из снимка завершённого Job.
// Секреты, сырой SBOM и имена пакетов в контекст не передаются.
func BuildInput(snap job.Snapshot) tool.AdvisorInput {
	in := tool.AdvisorInput{
		JobID:     snap.ID,
		JobStatus: string(snap.Status),
	}
	if snap.Error != nil {
		in.ErrorCode = string(snap.Error.Code)
		in.ErrorSource = snap.Error.Source
	}
	if snap.Report != nil {
		in.MissingSources = append([]string(nil), snap.Report.MissingSources...)
		in.FindingsTotal = len(snap.Report.Findings)
		in.SkippedCount = len(snap.Report.Skipped)
		for _, f := range snap.Report.Findings {
			switch f.Level {
			case vuln.LevelUrgent:
				in.UrgentCount++
			case vuln.LevelSoon:
				in.SoonCount++
			case vuln.LevelPlanned:
				in.PlannedCount++
			case vuln.LevelLater:
				in.LaterCount++
			case vuln.LevelNoData:
				in.NoDataCount++
			}
			if in.TopCVE == "" && len(f.CVEs) > 0 {
				in.TopCVE = f.CVEs[0]
			}
		}
	}
	return in
}
