package advice_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/advice"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/job"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/storage/memory"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/advisor"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/vuln"
)

func TestService_BasicLifecycleAndValidation(t *testing.T) {
	ctx := context.Background()
	jobRepo := memory.New()
	advRepo := memory.NewAdvice(jobRepo)
	svc := advice.NewService(jobRepo, advRepo, advisor.NewMock(), advice.Config{})

	const jobID = "11111111-1111-4111-8111-111111111111"
	j, _ := job.New(jobID, []string{"osv"}, []vuln.Component{{Name: "log4j-core", Version: "2.14.1"}})
	_ = j.Start()
	_ = j.Fail(job.Error{Code: job.SourceUnavailable, Source: "osv", Message: "down"})
	if err := jobRepo.Create(ctx, j); err != nil {
		t.Fatalf("Create: %v", err)
	}

	empty, err := svc.GetAdvice(ctx, jobID, "req-get-1")
	if err != nil || empty.Proposal != nil {
		t.Fatalf("GetAdvice до создания: rec=%+v err=%v", empty, err)
	}

	t0 := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	svc.SetClock(func() time.Time { return t0 })

	rec, created, err := svc.RequestAdvice(ctx, jobID, "req-adv-1")
	if err != nil || !created || rec.Proposal == nil || rec.Proposal.Status != advice.StatusPendingDecision {
		t.Fatalf("RequestAdvice #1: rec=%+v created=%v err=%v", rec, created, err)
	}

	rec2, created2, err := svc.RequestAdvice(ctx, jobID, "req-adv-2")
	if err != nil || created2 || rec2.Proposal.ID != rec.Proposal.ID {
		t.Fatalf("RequestAdvice #2 должен вернуть прежний proposal: rec=%+v created=%v err=%v", rec2, created2, err)
	}

	if _, err := svc.Decide(ctx, jobID, rec.Proposal.ID, "invalid", "ok", "req-bad"); !errors.Is(err, advice.ErrInvalidDecision) {
		t.Fatalf("невалидный decision: ожидали ErrInvalidDecision, получили %v", err)
	}
	if _, err := svc.Decide(ctx, jobID, rec.Proposal.ID, advice.DecisionAccepted, "  ", "req-empty"); !errors.Is(err, advice.ErrInvalidDecision) {
		t.Fatalf("пустой comment: ожидали ErrInvalidDecision, получили %v", err)
	}

	decided, err := svc.Decide(ctx, jobID, rec.Proposal.ID, advice.DecisionRejected, "Откладываем до окна работ", "req-dec-1")
	if err != nil || decided.Decision == nil || decided.Proposal.Status != advice.StatusRejected {
		t.Fatalf("Decide: rec=%+v err=%v", decided, err)
	}
}
