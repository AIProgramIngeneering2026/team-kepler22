package postgres_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/advice"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/job"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/storage/postgres"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/vuln"
)

func TestPostgres_AdviceMigrationsListed(t *testing.T) {
	versions, err := postgres.ListMigrations()
	if err != nil {
		t.Fatalf("ListMigrations: %v", err)
	}
	found := false
	for _, v := range versions {
		if v == "0002_job_advice.sql" {
			found = true
		}
	}
	if !found {
		t.Fatalf("миграция 0002_job_advice.sql не найдена в %v", versions)
	}
}

func TestPostgres_AdviceProposalAndConcurrentDecisions(t *testing.T) {
	repo := openTestPG(t)
	ctx := context.Background()

	jobID := "44444444-4444-4444-8444-444444444444"
	j, _ := job.New(jobID, []string{"osv"}, []vuln.Component{{Name: "log4j-core", Version: "2.14.1"}})
	_ = j.Start()
	_ = j.Fail(job.Error{Code: job.SourceUnavailable, Source: "osv", Message: "timeout"})
	if err := repo.Create(ctx, j); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// До предложения запись пустая, решение принять нельзя.
	empty, err := repo.GetAdvice(ctx, jobID)
	if err != nil || empty.Proposal != nil || empty.Decision != nil {
		t.Fatalf("ожидали пустую рекомендацию: rec=%+v err=%v", empty, err)
	}
	if _, err := repo.SaveDecision(ctx, advice.Decision{
		ProposalID: "55555555-5555-4555-8555-555555555555",
		JobID:      jobID,
		Decision:   advice.DecisionAccepted,
		Comment:    "раньше предложения",
		DecidedAt:  time.Now().UTC(),
	}); !errors.Is(err, advice.ErrAdviceNotFound) {
		t.Fatalf("ожидали ErrAdviceNotFound, получили %v", err)
	}

	// Две конкурентные попытки сохранить предложение -> побеждает одна.
	p1 := advice.Proposal{
		ID:         "55555555-5555-4555-8555-555555555551",
		JobID:      jobID,
		Status:     advice.StatusPendingDecision,
		Action:     advice.ActionCheckExternalSource,
		Reason:     "Проверьте OSV",
		Evidence:   []advice.Evidence{{Field: "error_code", Value: "source_unavailable"}},
		Confidence: 0.85,
		CreatedAt:  time.Now().UTC(),
	}
	p2 := p1
	p2.ID = "55555555-5555-4555-8555-555555555552"

	var (
		wg      sync.WaitGroup
		recs    [2]advice.Record
		created [2]bool
		errs    [2]error
	)
	props := [2]advice.Proposal{p1, p2}
	start := make(chan struct{})
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			recs[idx], created[idx], errs[idx] = repo.SaveProposal(ctx, props[idx])
		}(i)
	}
	close(start)
	wg.Wait()

	if errs[0] != nil || errs[1] != nil {
		t.Fatalf("ошибки SaveProposal: %v", errs)
	}
	if recs[0].Proposal.ID != recs[1].Proposal.ID || created[0] == created[1] {
		t.Fatalf("ожидали один proposal и ровно один created=true: ids=%s/%s created=%v", recs[0].Proposal.ID, recs[1].Proposal.ID, created)
	}
	winPropID := recs[0].Proposal.ID

	// Два конкурентных противоположных решения -> одно побеждает, второе получает ErrDecisionConflict.
	t0 := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	decs := [2]advice.Decision{
		{ProposalID: winPropID, JobID: jobID, Decision: advice.DecisionAccepted, Comment: "Принял", DecidedAt: t0},
		{ProposalID: winPropID, JobID: jobID, Decision: advice.DecisionRejected, Comment: "Отклонил", DecidedAt: t0.Add(time.Minute)},
	}
	var (
		dRecs [2]advice.Record
		dErrs [2]error
	)
	start2 := make(chan struct{})
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start2
			dRecs[idx], dErrs[idx] = repo.SaveDecision(ctx, decs[idx])
		}(i)
	}
	close(start2)
	wg.Wait()

	okIdx := -1
	conflicts := 0
	for i := 0; i < 2; i++ {
		if dErrs[i] == nil {
			okIdx = i
		} else if errors.Is(dErrs[i], advice.ErrDecisionConflict) {
			conflicts++
		}
	}
	if okIdx == -1 || conflicts != 1 {
		t.Fatalf("ожидали одного победителя и один ErrDecisionConflict, получили errs=%v", dErrs)
	}

	// Идемпотентный повтор победившего решения сохраняет исходное время.
	replayDec := decs[okIdx]
	replayDec.DecidedAt = replayDec.DecidedAt.Add(5 * time.Minute)
	replayed, err := repo.SaveDecision(ctx, replayDec)
	if err != nil {
		t.Fatalf("идемпотентный повтор SaveDecision: %v", err)
	}
	if !replayed.Decision.DecidedAt.Equal(dRecs[okIdx].Decision.DecidedAt) {
		t.Fatalf("повтор изменил время: было %s, стало %s", dRecs[okIdx].Decision.DecidedAt, replayed.Decision.DecidedAt)
	}
}
