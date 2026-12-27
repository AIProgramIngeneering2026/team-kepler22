package memory_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/advice"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/storage/memory"
)

func TestAdviceRepository_LifecycleAndIdempotency(t *testing.T) {
	ctx := context.Background()
	repo := memory.New()
	advRepo := memory.NewAdvice(repo)

	const jobID = "11111111-1111-4111-8111-111111111111"
	const propID = "22222222-2222-4222-8222-222222222222"

	empty, err := advRepo.GetAdvice(ctx, jobID)
	if err != nil || empty.Proposal != nil || empty.Decision != nil {
		t.Fatalf("ожидали пустую запись: %+v err=%v", empty, err)
	}

	if _, err := advRepo.SaveDecision(ctx, advice.Decision{
		ProposalID: propID,
		JobID:      jobID,
		Decision:   advice.DecisionAccepted,
		Comment:    "до предложения",
		DecidedAt:  time.Now().UTC(),
	}); !errors.Is(err, advice.ErrAdviceNotFound) {
		t.Fatalf("ожидали ErrAdviceNotFound, получили %v", err)
	}

	t0 := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	prop := advice.Proposal{
		ID:         propID,
		JobID:      jobID,
		Status:     advice.StatusPendingDecision,
		Action:     advice.ActionCheckExternalSource,
		Reason:     "Проверьте OSV",
		Evidence:   []advice.Evidence{{Field: "error_code", Value: "source_unavailable"}},
		Confidence: 0.85,
		CreatedAt:  t0,
	}

	rec1, created, err := advRepo.SaveProposal(ctx, prop)
	if err != nil || !created || rec1.Proposal == nil || rec1.Proposal.ID != propID {
		t.Fatalf("SaveProposal #1: rec=%+v created=%v err=%v", rec1, created, err)
	}

	propDup := prop
	propDup.ID = "33333333-3333-4333-8333-333333333333"
	rec2, created2, err := advRepo.SaveProposal(ctx, propDup)
	if err != nil || created2 || rec2.Proposal.ID != propID {
		t.Fatalf("SaveProposal #2 должен вернуть исходный id: rec=%+v created=%v err=%v", rec2, created2, err)
	}

	dec := advice.Decision{
		ProposalID: propID,
		JobID:      jobID,
		Decision:   advice.DecisionAccepted,
		Comment:    "Принял",
		DecidedAt:  t0,
	}
	saved, err := advRepo.SaveDecision(ctx, dec)
	if err != nil || saved.Decision == nil || saved.Proposal.Status != advice.StatusAccepted {
		t.Fatalf("SaveDecision #1: rec=%+v err=%v", saved, err)
	}

	// Идемпотентный повтор.
	decReplay := dec
	decReplay.DecidedAt = t0.Add(5 * time.Minute)
	replayed, err := advRepo.SaveDecision(ctx, decReplay)
	if err != nil || !replayed.Decision.DecidedAt.Equal(t0) {
		t.Fatalf("SaveDecision replay: rec=%+v err=%v", replayed, err)
	}

	// Конфликт при изменении решения.
	decConflict := dec
	decConflict.Decision = advice.DecisionRejected
	if _, err := advRepo.SaveDecision(ctx, decConflict); !errors.Is(err, advice.ErrDecisionConflict) {
		t.Fatalf("ожидали ErrDecisionConflict, получили %v", err)
	}
}
