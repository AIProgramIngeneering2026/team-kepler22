package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/advice"
)

var _ advice.Repository = (*Repository)(nil)

// GetAdvice возвращает сохранённое предложение агента и решение оператора (если есть).
func (r *Repository) GetAdvice(ctx context.Context, jobID string) (advice.Record, error) {
	return getAdviceQuery(ctx, r.db, jobID)
}

// SaveProposal в одной транзакции сохраняет предложение для jobID.
// При конкурентной вставке ON CONFLICT DO NOTHING гарантирует сохранение ровно одного предложения.
func (r *Repository) SaveProposal(ctx context.Context, p advice.Proposal) (advice.Record, bool, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return advice.Record{}, false, err
	}
	defer tx.Rollback()

	evJSON, err := json.Marshal(p.Evidence)
	if err != nil {
		return advice.Record{}, false, fmt.Errorf("marshal evidence: %w", err)
	}
	res, err := tx.ExecContext(ctx, `
INSERT INTO job_proposals (id, job_id, action, reason, evidence_json, confidence, status, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (job_id) DO NOTHING`,
		p.ID, p.JobID, string(p.Action), p.Reason, string(evJSON), p.Confidence, string(p.Status),
		p.CreatedAt.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return advice.Record{}, false, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return advice.Record{}, false, err
	}

	rec, err := getAdviceQuery(ctx, tx, p.JobID)
	if err != nil {
		return advice.Record{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return advice.Record{}, false, err
	}
	return rec, affected > 0, nil
}

// SaveDecision в одной транзакции (с FOR UPDATE по предложению) фиксирует решение оператора.
// Первое решение побеждает; повтор с тем же выбором и комментарием возвращает его;
// иное решение или комментарий дают ErrDecisionConflict.
func (r *Repository) SaveDecision(ctx context.Context, d advice.Decision) (advice.Record, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return advice.Record{}, err
	}
	defer tx.Rollback()

	var foundJobID string
	err = tx.QueryRowContext(ctx, `SELECT job_id FROM job_proposals WHERE id = $1 FOR UPDATE`, d.ProposalID).Scan(&foundJobID)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && foundJobID != d.JobID) {
		return advice.Record{}, advice.ErrAdviceNotFound
	}
	if err != nil {
		return advice.Record{}, err
	}

	rec, err := getAdviceQuery(ctx, tx, d.JobID)
	if err != nil {
		return advice.Record{}, err
	}
	if rec.Decision != nil {
		if rec.Decision.Decision == d.Decision && rec.Decision.Comment == d.Comment {
			if err := tx.Commit(); err != nil {
				return advice.Record{}, err
			}
			return rec, nil
		}
		return advice.Record{}, advice.ErrDecisionConflict
	}

	newStatus := advice.StatusRejected
	if d.Decision == advice.DecisionAccepted {
		newStatus = advice.StatusAccepted
	}

	if _, err := tx.ExecContext(ctx, `
INSERT INTO job_decisions (proposal_id, job_id, decision, comment, decided_at)
VALUES ($1, $2, $3, $4, $5)`,
		d.ProposalID, d.JobID, string(d.Decision), d.Comment, d.DecidedAt.UTC().Format(time.RFC3339Nano),
	); err != nil {
		if isUniqueConstraint(err) {
			return advice.Record{}, advice.ErrDecisionConflict
		}
		return advice.Record{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE job_proposals SET status = $1 WHERE id = $2`, string(newStatus), d.ProposalID); err != nil {
		return advice.Record{}, err
	}

	updated, err := getAdviceQuery(ctx, tx, d.JobID)
	if err != nil {
		return advice.Record{}, err
	}
	if err := tx.Commit(); err != nil {
		return advice.Record{}, err
	}
	return updated, nil
}

func getAdviceQuery(ctx context.Context, q rowQuerier, jobID string) (advice.Record, error) {
	rec := advice.Record{JobID: jobID}

	var (
		pID, pJobID, pAction, pReason, pEvJSON, pStatus, pCreatedRaw string
		pConf                                                        float64
		dPropID, dJobID, dKind, dComment, dDecidedRaw                sql.NullString
	)
	err := q.QueryRowContext(ctx, `
SELECT p.id, p.job_id, p.action, p.reason, p.evidence_json, p.confidence, p.status, p.created_at,
       d.proposal_id, d.job_id, d.decision, d.comment, d.decided_at
FROM job_proposals p
LEFT JOIN job_decisions d ON d.proposal_id = p.id
WHERE p.job_id = $1`, jobID).Scan(
		&pID, &pJobID, &pAction, &pReason, &pEvJSON, &pConf, &pStatus, &pCreatedRaw,
		&dPropID, &dJobID, &dKind, &dComment, &dDecidedRaw,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return rec, nil
	}
	if err != nil {
		return advice.Record{}, err
	}

	var ev []advice.Evidence
	if err := json.Unmarshal([]byte(pEvJSON), &ev); err != nil {
		return advice.Record{}, fmt.Errorf("unmarshal evidence: %w", err)
	}
	createdAt, err := time.Parse(time.RFC3339Nano, pCreatedRaw)
	if err != nil {
		return advice.Record{}, fmt.Errorf("parse proposal created_at: %w", err)
	}
	rec.Proposal = &advice.Proposal{
		ID:         pID,
		JobID:      pJobID,
		Status:     advice.ProposalStatus(pStatus),
		Action:     advice.Action(pAction),
		Reason:     pReason,
		Evidence:   ev,
		Confidence: pConf,
		CreatedAt:  createdAt,
	}

	if dPropID.Valid {
		decidedAt, err := time.Parse(time.RFC3339Nano, dDecidedRaw.String)
		if err != nil {
			return advice.Record{}, fmt.Errorf("parse decision decided_at: %w", err)
		}
		rec.Decision = &advice.Decision{
			ProposalID: dPropID.String,
			JobID:      dJobID.String,
			Decision:   advice.DecisionKind(dKind.String),
			Comment:    dComment.String,
			DecidedAt:  decidedAt,
		}
	}
	return rec, nil
}
