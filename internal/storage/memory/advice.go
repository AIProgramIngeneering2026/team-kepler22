package memory

import (
	"context"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/advice"
)

// AdviceRepository хранит предложения агента и решения операторов в памяти процесса.
type AdviceRepository struct {
	repo      *Repository
	proposals map[string]advice.Proposal // key = jobID
	decisions map[string]advice.Decision // key = proposalID
}

var _ advice.Repository = (*AdviceRepository)(nil)

func NewAdvice(repo *Repository) *AdviceRepository {
	return &AdviceRepository{
		repo:      repo,
		proposals: make(map[string]advice.Proposal),
		decisions: make(map[string]advice.Decision),
	}
}

func (a *AdviceRepository) GetAdvice(_ context.Context, jobID string) (advice.Record, error) {
	a.repo.mu.Lock()
	defer a.repo.mu.Unlock()
	return a.recordLocked(jobID), nil
}

func (a *AdviceRepository) SaveProposal(_ context.Context, p advice.Proposal) (advice.Record, bool, error) {
	a.repo.mu.Lock()
	defer a.repo.mu.Unlock()
	if _, exists := a.proposals[p.JobID]; exists {
		return a.recordLocked(p.JobID), false, nil
	}
	a.proposals[p.JobID] = p.Clone()
	return a.recordLocked(p.JobID), true, nil
}

func (a *AdviceRepository) SaveDecision(_ context.Context, d advice.Decision) (advice.Record, error) {
	a.repo.mu.Lock()
	defer a.repo.mu.Unlock()

	p, ok := a.proposals[d.JobID]
	if !ok || p.ID != d.ProposalID {
		return advice.Record{}, advice.ErrAdviceNotFound
	}
	if existing, exists := a.decisions[d.ProposalID]; exists {
		if existing.Decision == d.Decision && existing.Comment == d.Comment {
			return a.recordLocked(d.JobID), nil
		}
		return advice.Record{}, advice.ErrDecisionConflict
	}
	a.decisions[d.ProposalID] = d
	if d.Decision == advice.DecisionAccepted {
		p.Status = advice.StatusAccepted
	} else {
		p.Status = advice.StatusRejected
	}
	a.proposals[d.JobID] = p
	return a.recordLocked(d.JobID), nil
}

func (a *AdviceRepository) recordLocked(jobID string) advice.Record {
	rec := advice.Record{JobID: jobID}
	if p, ok := a.proposals[jobID]; ok {
		cp := p.Clone()
		rec.Proposal = &cp
		if d, ok := a.decisions[p.ID]; ok {
			cd := d
			rec.Decision = &cd
		}
	}
	return rec
}
