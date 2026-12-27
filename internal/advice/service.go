package advice

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/job"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tool"
)

const DefaultAdvisorTimeout = 5 * time.Second

// Service управляет получением совета агента и записью решения оператора.
// Не имеет доступа к Runner/Dispatcher/Registry и не может изменять или перезапускать Job.
type Service struct {
	jobs    job.Repository
	repo    Repository
	advisor tool.AdvisorTool
	timeout time.Duration
	log     *slog.Logger
	now     func() time.Time
	newID   func() string

	locksMu  sync.Mutex
	jobLocks map[string]*sync.Mutex
}

// Config настраивает сервис рекомендаций.
type Config struct {
	Timeout time.Duration
	Logger  *slog.Logger
}

func NewService(jobs job.Repository, repo Repository, advisor tool.AdvisorTool, cfg Config) *Service {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultAdvisorTimeout
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Service{
		jobs:     jobs,
		repo:     repo,
		advisor:  advisor,
		timeout:  timeout,
		log:      logger,
		now:      func() time.Time { return time.Now().UTC() },
		newID:    randomUUID,
		jobLocks: make(map[string]*sync.Mutex),
	}
}

func (s *Service) SetClock(fn func() time.Time) { s.now = fn }

func (s *Service) lockJob(jobID string) *sync.Mutex {
	s.locksMu.Lock()
	defer s.locksMu.Unlock()
	m, ok := s.jobLocks[jobID]
	if !ok {
		m = &sync.Mutex{}
		s.jobLocks[jobID] = m
	}
	return m
}

// RequestAdvice запрашивает анализ завершённого Job у агента, проверяет ответ и сохраняет одно
// предложение со статусом pending_decision. При повторном или конкурентном вызове возвращает
// уже сохранённое предложение (created = false).
func (s *Service) RequestAdvice(ctx context.Context, jobID, reqID string) (Record, bool, error) {
	j, err := s.jobs.Get(ctx, jobID)
	if err != nil {
		return Record{}, false, err
	}
	snap := j.Snapshot()
	if !snap.Status.Terminal() {
		s.log.Warn("advice rejected because job is not terminal",
			"operation", "advice.request",
			"request_id", reqID,
			"job_id", jobID,
			"job_status", string(snap.Status),
			"outcome", "rejected",
			"reason", "job_not_finished",
		)
		return Record{}, false, &job.TransitionError{ID: jobID, From: snap.Status, To: snap.Status}
	}

	mu := s.lockJob(jobID)
	mu.Lock()
	defer mu.Unlock()

	existing, err := s.repo.GetAdvice(ctx, jobID)
	if err != nil {
		return Record{}, false, err
	}
	if existing.Proposal != nil {
		s.log.Info("advice reused",
			"operation", "advice.request",
			"request_id", reqID,
			"job_id", jobID,
			"proposal_id", existing.Proposal.ID,
			"outcome", "reused",
		)
		return existing, false, nil
	}

	if s.advisor == nil {
		return Record{}, false, fmt.Errorf("%w: advisor tool is not configured", tool.ErrAdvisorUnavailable)
	}

	input := BuildInput(snap)
	advCtx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	raw, err := s.advisor.Advise(advCtx, input)
	if err != nil {
		reason := "advisor_error"
		if errors.Is(err, context.DeadlineExceeded) || advCtx.Err() == context.DeadlineExceeded {
			reason = "timeout"
		}
		s.log.Warn("advisor call failed",
			"operation", "advice.request",
			"request_id", reqID,
			"job_id", jobID,
			"advisor", s.advisor.Name(),
			"outcome", "failed",
			"reason", reason,
		)
		if errors.Is(err, tool.ErrAdvisorBadResponse) {
			return Record{}, false, err
		}
		return Record{}, false, fmt.Errorf("%w: %s", tool.ErrAdvisorUnavailable, reason)
	}

	action, reasonText, evidence, conf, err := ValidateProposal(raw, input)
	if err != nil {
		valReason := "validation_failed"
		var ve *ValidationError
		if errors.As(err, &ve) {
			valReason = ve.Reason
		}
		s.log.Warn("advisor proposal rejected",
			"operation", "advice.validate",
			"request_id", reqID,
			"job_id", jobID,
			"advisor", s.advisor.Name(),
			"outcome", "rejected",
			"reason", valReason,
		)
		return Record{}, false, err
	}

	prop := Proposal{
		ID:         s.newID(),
		JobID:      jobID,
		Status:     StatusPendingDecision,
		Action:     action,
		Reason:     reasonText,
		Evidence:   evidence,
		Confidence: conf,
		CreatedAt:  s.now().UTC(),
	}

	stored, created, err := s.repo.SaveProposal(ctx, prop)
	if err != nil {
		return Record{}, false, err
	}

	outcome := "created"
	if !created {
		outcome = "reused"
	}
	s.log.Info("advice proposal saved",
		"operation", "advice.request",
		"request_id", reqID,
		"job_id", jobID,
		"proposal_id", stored.Proposal.ID,
		"action", string(stored.Proposal.Action),
		"outcome", outcome,
	)
	return stored, created, nil
}

// GetAdvice возвращает сохранённое предложение и решение по jobID без запуска анализа.
func (s *Service) GetAdvice(ctx context.Context, jobID, reqID string) (Record, error) {
	if _, err := s.jobs.Get(ctx, jobID); err != nil {
		return Record{}, err
	}
	rec, err := s.repo.GetAdvice(ctx, jobID)
	if err != nil {
		return Record{}, err
	}
	var propID string
	if rec.Proposal != nil {
		propID = rec.Proposal.ID
	}
	s.log.Info("advice fetched",
		"operation", "advice.get",
		"request_id", reqID,
		"job_id", jobID,
		"proposal_id", propID,
		"outcome", "ok",
	)
	return rec, nil
}

// Decide фиксирует окончательное решение оператора с обязательным непустым комментарием.
// Не меняет исход Job и не запускает внешние источники.
func (s *Service) Decide(ctx context.Context, jobID, proposalID string, kind DecisionKind, comment, reqID string) (Record, error) {
	if !kind.Valid() {
		return Record{}, &DecisionInputError{Field: "decision", Message: "decision must be accepted or rejected"}
	}
	trimmedComment := strings.TrimSpace(comment)
	if trimmedComment == "" {
		return Record{}, &DecisionInputError{Field: "comment", Message: "comment must not be empty"}
	}
	if _, err := s.jobs.Get(ctx, jobID); err != nil {
		return Record{}, err
	}

	dec := Decision{
		ProposalID: proposalID,
		JobID:      jobID,
		Decision:   kind,
		Comment:    trimmedComment,
		DecidedAt:  s.now().UTC(),
	}
	rec, err := s.repo.SaveDecision(ctx, dec)
	if err != nil {
		outcome := "error"
		if errors.Is(err, ErrDecisionConflict) {
			outcome = "conflict"
		} else if errors.Is(err, ErrAdviceNotFound) {
			outcome = "not_found"
		}
		s.log.Warn("advice decision failed",
			"operation", "advice.decide",
			"request_id", reqID,
			"job_id", jobID,
			"proposal_id", proposalID,
			"outcome", outcome,
		)
		return Record{}, err
	}

	s.log.Info("advice decision saved",
		"operation", "advice.decide",
		"request_id", reqID,
		"job_id", jobID,
		"proposal_id", proposalID,
		"decision", string(rec.Decision.Decision),
		"outcome", "decided",
	)
	return rec, nil
}

func randomUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
