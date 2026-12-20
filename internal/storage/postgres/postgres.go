// Package postgres хранит Job, отчёты, историю переходов и ключи идемпотентности в PostgreSQL.
package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/job"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/service"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/vuln"
)

// Transition описывает одну запись истории переходов состояния Job.
type Transition struct {
	From      job.Status
	To        job.Status
	ChangedAt time.Time
}

// Repository реализует job.Repository и service.IdempotencyRepository поверх PostgreSQL.
type Repository struct {
	db  *sql.DB
	now func() time.Time
}

var (
	_ job.Repository                = (*Repository)(nil)
	_ service.IdempotencyRepository = (*Repository)(nil)
)

// Open открывает подключение к PostgreSQL, проверяет связь и применяет миграции.
func Open(ctx context.Context, dsn string) (*Repository, error) {
	db, err := OpenDB(ctx, dsn)
	if err != nil {
		return nil, err
	}
	if err := Migrate(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return New(db), nil
}

// OpenDB открывает *sql.DB через драйвер pgx без запуска миграций.
func OpenDB(ctx context.Context, dsn string) (*sql.DB, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("open postgres: %w", err)
	}
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(5 * time.Minute)

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return db, nil
}

// New оборачивает уже открытый и промигрированный *sql.DB.
func New(db *sql.DB) *Repository {
	return &Repository{db: db, now: func() time.Time { return time.Now().UTC() }}
}

func (r *Repository) DB() *sql.DB                     { return r.db }
func (r *Repository) Close() error                    { return r.db.Close() }
func (r *Repository) Ping(ctx context.Context) error  { return r.db.PingContext(ctx) }
func (r *Repository) SetClock(fn func() time.Time)    { r.now = fn }

// Create сохраняет новый Job и первую запись истории в одной транзакции.
func (r *Repository) Create(ctx context.Context, j *job.Job) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if err := insertJob(ctx, tx, j.Snapshot()); err != nil {
		return err
	}
	return tx.Commit()
}

// CreateWithIdempotencyKey в одной транзакции проверяет ключ идемпотентности и при необходимости
// создаёт новый Job вместе с записью в idempotency_keys и job_transitions.
func (r *Repository) CreateWithIdempotencyKey(ctx context.Context, key, reqHash string, ttl time.Duration, j *job.Job) (*job.Job, bool, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()

	now := r.now().UTC()
	var (
		storedHash string
		storedID   string
		expiresRaw string
	)
	err = tx.QueryRowContext(ctx,
		`SELECT request_hash, job_id, expires_at FROM idempotency_keys WHERE key = $1 FOR UPDATE`,
		key,
	).Scan(&storedHash, &storedID, &expiresRaw)

	switch {
	case err == nil:
		expiresAt, parseErr := time.Parse(time.RFC3339Nano, expiresRaw)
		if parseErr != nil {
			return nil, false, fmt.Errorf("parse expires_at: %w", parseErr)
		}
		if now.Before(expiresAt) {
			if storedHash != reqHash {
				return nil, false, service.ErrIdempotencyConflict
			}
			existing, getErr := getJobQuery(ctx, tx, storedID)
			if getErr != nil {
				return nil, false, getErr
			}
			if err := tx.Commit(); err != nil {
				return nil, false, err
			}
			return existing, true, nil
		}
		if _, delErr := tx.ExecContext(ctx, `DELETE FROM idempotency_keys WHERE key = $1`, key); delErr != nil {
			return nil, false, delErr
		}
	case errors.Is(err, sql.ErrNoRows):
	default:
		return nil, false, err
	}

	snap := j.Snapshot()
	if err := insertJob(ctx, tx, snap); err != nil {
		return nil, false, err
	}
	expiresAt := now.Add(ttl)
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO idempotency_keys (key, request_hash, job_id, created_at, expires_at) VALUES ($1, $2, $3, $4, $5)`,
		key, reqHash, snap.ID, now.Format(time.RFC3339Nano), expiresAt.Format(time.RFC3339Nano),
	); err != nil {
		if isUniqueConstraint(err) {
			return nil, false, service.ErrIdempotencyConflict
		}
		return nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return j, false, nil
}

// Update обновляет состояние Job, отчёт и историю переходов в одной транзакции.
func (r *Repository) Update(ctx context.Context, j *job.Job, from job.Status) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	snap := j.Snapshot()
	var finishedAt sql.NullString
	if snap.FinishedAt != nil {
		finishedAt = sql.NullString{String: snap.FinishedAt.UTC().Format(time.RFC3339Nano), Valid: true}
	}
	var errJSON sql.NullString
	if snap.Error != nil {
		b, err := json.Marshal(snap.Error)
		if err != nil {
			return fmt.Errorf("marshal error: %w", err)
		}
		errJSON = sql.NullString{String: string(b), Valid: true}
	}

	res, err := tx.ExecContext(ctx, `
UPDATE jobs
SET status = $1, updated_at = $2, finished_at = $3, error_json = $4
WHERE id = $5 AND status = $6`,
		string(snap.Status),
		snap.UpdatedAt.UTC().Format(time.RFC3339Nano),
		finishedAt,
		errJSON,
		snap.ID,
		string(from),
	)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		var exists int
		if qErr := tx.QueryRowContext(ctx, `SELECT 1 FROM jobs WHERE id = $1`, snap.ID).Scan(&exists); errors.Is(qErr, sql.ErrNoRows) {
			return job.ErrNotFound
		}
		return job.ErrConflict
	}

	if snap.Report != nil {
		if err := upsertReport(ctx, tx, snap.ID, snap.Report); err != nil {
			return err
		}
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO job_transitions (job_id, from_status, to_status, changed_at) VALUES ($1, $2, $3, $4)`,
		snap.ID, string(from), string(snap.Status), snap.UpdatedAt.UTC().Format(time.RFC3339Nano),
	); err != nil {
		return err
	}

	return tx.Commit()
}

func (r *Repository) Get(ctx context.Context, id string) (*job.Job, error) {
	return getJobQuery(ctx, r.db, id)
}

func (r *Repository) ListByStatus(ctx context.Context, status job.Status) ([]*job.Job, error) {
	rows, err := r.db.QueryContext(ctx, `
SELECT j.id, j.origin_request_id, j.status, j.sources_json, j.components_json, j.created_at, j.updated_at, j.finished_at, j.error_json,
       r.findings_json, r.skipped_json, r.missing_sources_json, r.data_date
FROM jobs j
LEFT JOIN job_reports r ON r.job_id = j.id
WHERE j.status = $1
ORDER BY j.id ASC`, string(status))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*job.Job
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// ClaimNext атомарно берёт самый старый Job в состоянии created (FOR UPDATE SKIP LOCKED)
// и переводит его в running с записью перехода в одной транзакции.
func (r *Repository) ClaimNext(ctx context.Context) (*job.Job, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	row := tx.QueryRowContext(ctx, `
SELECT j.id, j.origin_request_id, j.status, j.sources_json, j.components_json, j.created_at, j.updated_at, j.finished_at, j.error_json,
       r.findings_json, r.skipped_json, r.missing_sources_json, r.data_date
FROM jobs j
LEFT JOIN job_reports r ON r.job_id = j.id
WHERE j.status = $1
ORDER BY j.seq ASC
LIMIT 1
FOR UPDATE OF j SKIP LOCKED`, string(job.Created))

	j, err := scanJob(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, job.ErrNoPendingJob
	}
	if err != nil {
		return nil, err
	}
	if err := j.Start(); err != nil {
		return nil, err
	}

	snap := j.Snapshot()
	res, err := tx.ExecContext(ctx,
		`UPDATE jobs SET status = $1, updated_at = $2 WHERE id = $3 AND status = $4`,
		string(snap.Status), snap.UpdatedAt.UTC().Format(time.RFC3339Nano), snap.ID, string(job.Created),
	)
	if err != nil {
		return nil, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if affected == 0 {
		return nil, job.ErrNoPendingJob
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO job_transitions (job_id, from_status, to_status, changed_at) VALUES ($1, $2, $3, $4)`,
		snap.ID, string(job.Created), string(snap.Status), snap.UpdatedAt.UTC().Format(time.RFC3339Nano),
	); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return j, nil
}

func (r *Repository) Transitions(ctx context.Context, jobID string) ([]Transition, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT from_status, to_status, changed_at FROM job_transitions WHERE job_id = $1 ORDER BY id ASC`,
		jobID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Transition
	for rows.Next() {
		var from, to, ts string
		if err := rows.Scan(&from, &to, &ts); err != nil {
			return nil, err
		}
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			return nil, err
		}
		out = append(out, Transition{From: job.Status(from), To: job.Status(to), ChangedAt: t})
	}
	return out, rows.Err()
}

func insertJob(ctx context.Context, tx *sql.Tx, snap job.Snapshot) error {
	sourcesJSON, err := json.Marshal(snap.Sources)
	if err != nil {
		return fmt.Errorf("marshal sources: %w", err)
	}
	componentsJSON, err := json.Marshal(snap.Components)
	if err != nil {
		return fmt.Errorf("marshal components: %w", err)
	}
	var finishedAt sql.NullString
	if snap.FinishedAt != nil {
		finishedAt = sql.NullString{String: snap.FinishedAt.UTC().Format(time.RFC3339Nano), Valid: true}
	}
	var errJSON sql.NullString
	if snap.Error != nil {
		b, err := json.Marshal(snap.Error)
		if err != nil {
			return fmt.Errorf("marshal error: %w", err)
		}
		errJSON = sql.NullString{String: string(b), Valid: true}
	}

	_, err = tx.ExecContext(ctx, `
INSERT INTO jobs (id, origin_request_id, status, sources_json, components_json, created_at, updated_at, finished_at, error_json)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		snap.ID,
		snap.OriginRequestID,
		string(snap.Status),
		string(sourcesJSON),
		string(componentsJSON),
		snap.CreatedAt.UTC().Format(time.RFC3339Nano),
		snap.UpdatedAt.UTC().Format(time.RFC3339Nano),
		finishedAt,
		errJSON,
	)
	if err != nil {
		if isUniqueConstraint(err) {
			return job.ErrConflict
		}
		return err
	}

	if snap.Report != nil {
		if err := upsertReport(ctx, tx, snap.ID, snap.Report); err != nil {
			return err
		}
	}

	_, err = tx.ExecContext(ctx,
		`INSERT INTO job_transitions (job_id, from_status, to_status, changed_at) VALUES ($1, $2, $3, $4)`,
		snap.ID, "", string(snap.Status), snap.CreatedAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

func upsertReport(ctx context.Context, tx *sql.Tx, jobID string, rep *job.Report) error {
	findings := rep.Findings
	if findings == nil {
		findings = []vuln.Finding{}
	}
	skipped := rep.Skipped
	if skipped == nil {
		skipped = []vuln.Skipped{}
	}
	missing := rep.MissingSources
	if missing == nil {
		missing = []string{}
	}

	findingsJSON, err := json.Marshal(findings)
	if err != nil {
		return fmt.Errorf("marshal findings: %w", err)
	}
	skippedJSON, err := json.Marshal(skipped)
	if err != nil {
		return fmt.Errorf("marshal skipped: %w", err)
	}
	missingJSON, err := json.Marshal(missing)
	if err != nil {
		return fmt.Errorf("marshal missing_sources: %w", err)
	}
	var dataDate sql.NullString
	if rep.DataDate != nil {
		dataDate = sql.NullString{String: rep.DataDate.UTC().Format(time.RFC3339Nano), Valid: true}
	}

	_, err = tx.ExecContext(ctx, `
INSERT INTO job_reports (job_id, findings_json, skipped_json, missing_sources_json, data_date)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (job_id) DO UPDATE SET
    findings_json = EXCLUDED.findings_json,
    skipped_json = EXCLUDED.skipped_json,
    missing_sources_json = EXCLUDED.missing_sources_json,
    data_date = EXCLUDED.data_date`,
		jobID, string(findingsJSON), string(skippedJSON), string(missingJSON), dataDate,
	)
	return err
}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func getJobQuery(ctx context.Context, q rowQuerier, id string) (*job.Job, error) {
	row := q.QueryRowContext(ctx, `
SELECT j.id, j.origin_request_id, j.status, j.sources_json, j.components_json, j.created_at, j.updated_at, j.finished_at, j.error_json,
       r.findings_json, r.skipped_json, r.missing_sources_json, r.data_date
FROM jobs j
LEFT JOIN job_reports r ON r.job_id = j.id
WHERE j.id = $1`, id)

	j, err := scanJob(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, job.ErrNotFound
	}
	return j, err
}

type scanner interface {
	Scan(dest ...any) error
}

func scanJob(s scanner) (*job.Job, error) {
	var (
		id              string
		originRequestID string
		status          string
		sourcesJSON     string
		componentsJSON  string
		createdRaw      string
		updatedRaw      string
		finishedRaw     sql.NullString
		errJSON         sql.NullString
		findingsJSON    sql.NullString
		skippedJSON     sql.NullString
		missingJSON     sql.NullString
		dataDateRaw     sql.NullString
	)
	if err := s.Scan(
		&id, &originRequestID, &status, &sourcesJSON, &componentsJSON,
		&createdRaw, &updatedRaw, &finishedRaw, &errJSON,
		&findingsJSON, &skippedJSON, &missingJSON, &dataDateRaw,
	); err != nil {
		return nil, err
	}

	var sources []string
	if err := json.Unmarshal([]byte(sourcesJSON), &sources); err != nil {
		return nil, fmt.Errorf("unmarshal sources: %w", err)
	}
	var components []vuln.Component
	if err := json.Unmarshal([]byte(componentsJSON), &components); err != nil {
		return nil, fmt.Errorf("unmarshal components: %w", err)
	}
	createdAt, err := time.Parse(time.RFC3339Nano, createdRaw)
	if err != nil {
		return nil, fmt.Errorf("parse created_at: %w", err)
	}
	updatedAt, err := time.Parse(time.RFC3339Nano, updatedRaw)
	if err != nil {
		return nil, fmt.Errorf("parse updated_at: %w", err)
	}

	snap := job.Snapshot{
		ID:              id,
		OriginRequestID: originRequestID,
		Sources:         sources,
		Components:      components,
		Status:          job.Status(status),
		CreatedAt:       createdAt,
		UpdatedAt:       updatedAt,
	}

	if finishedRaw.Valid {
		t, err := time.Parse(time.RFC3339Nano, finishedRaw.String)
		if err != nil {
			return nil, fmt.Errorf("parse finished_at: %w", err)
		}
		snap.FinishedAt = &t
	}
	if errJSON.Valid {
		var je job.Error
		if err := json.Unmarshal([]byte(errJSON.String), &je); err != nil {
			return nil, fmt.Errorf("unmarshal error: %w", err)
		}
		snap.Error = &je
	}
	if findingsJSON.Valid {
		var rep job.Report
		if err := json.Unmarshal([]byte(findingsJSON.String), &rep.Findings); err != nil {
			return nil, fmt.Errorf("unmarshal findings: %w", err)
		}
		if skippedJSON.Valid {
			if err := json.Unmarshal([]byte(skippedJSON.String), &rep.Skipped); err != nil {
				return nil, fmt.Errorf("unmarshal skipped: %w", err)
			}
		}
		if missingJSON.Valid {
			if err := json.Unmarshal([]byte(missingJSON.String), &rep.MissingSources); err != nil {
				return nil, fmt.Errorf("unmarshal missing_sources: %w", err)
			}
		}
		if dataDateRaw.Valid {
			d, err := time.Parse(time.RFC3339Nano, dataDateRaw.String)
			if err != nil {
				return nil, fmt.Errorf("parse data_date: %w", err)
			}
			rep.DataDate = &d
		}
		snap.Report = &rep
	}

	return job.Restore(snap)
}

func isUniqueConstraint(err error) bool {
	if err == nil {
		return false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return true
	}
	return strings.Contains(err.Error(), "23505") || strings.Contains(err.Error(), "duplicate key")
}
