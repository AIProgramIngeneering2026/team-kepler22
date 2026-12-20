// Команда migrate-sqlite-to-pg переносит существующие Job, отчёты, историю переходов
// и ключи идемпотентности из SQLite в PostgreSQL (практика 7, п. 7.4).
package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/storage/postgres"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/storage/sqlite"
)

func main() {
	sqlitePath := flag.String("sqlite", os.Getenv("VULNTRIAGE_DB_PATH"), "путь к файлу SQLite")
	pgDSN := flag.String("pg", os.Getenv("VULNTRIAGE_DATABASE_URL"), "DSN подключения к PostgreSQL")
	flag.Parse()

	if *sqlitePath == "" || *pgDSN == "" {
		log.Fatal("укажите -sqlite <path> и -pg <dsn> (или переменные VULNTRIAGE_DB_PATH и VULNTRIAGE_DATABASE_URL)")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	src, err := sqlite.Open(ctx, *sqlitePath)
	if err != nil {
		log.Fatalf("открытие SQLite: %v", err)
	}
	defer src.Close()

	dst, err := postgres.Open(ctx, *pgDSN)
	if err != nil {
		log.Fatalf("открытие PostgreSQL: %v", err)
	}
	defer dst.Close()

	jobsCount, reportsCount, transCount, keysCount, err := copyAll(ctx, src.DB(), dst.DB())
	if err != nil {
		log.Fatalf("перенос данных: %v", err)
	}
	fmt.Printf("Перенос завершён: jobs=%d, job_reports=%d, job_transitions=%d, idempotency_keys=%d\n",
		jobsCount, reportsCount, transCount, keysCount)
}

func copyAll(ctx context.Context, src, dst *sql.DB) (int, int, int, int, error) {
	tx, err := dst.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	defer tx.Rollback()

	jobsCount, err := copyJobs(ctx, src, tx)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	reportsCount, err := copyReports(ctx, src, tx)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	transCount, err := copyTransitions(ctx, src, tx)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	keysCount, err := copyKeys(ctx, src, tx)
	if err != nil {
		return 0, 0, 0, 0, err
	}

	if err := tx.Commit(); err != nil {
		return 0, 0, 0, 0, err
	}
	return jobsCount, reportsCount, transCount, keysCount, nil
}

func copyJobs(ctx context.Context, src *sql.DB, tx *sql.Tx) (int, error) {
	rows, err := src.QueryContext(ctx, `
SELECT id, origin_request_id, status, sources_json, components_json, created_at, updated_at, finished_at, error_json
FROM jobs ORDER BY seq ASC`)
	if err != nil {
		return 0, fmt.Errorf("select sqlite jobs: %w", err)
	}
	defer rows.Close()

	n := 0
	for rows.Next() {
		var (
			id, originReqID, status, sources, comps, createdAt, updatedAt string
			finishedAt, errJSON                                           sql.NullString
		)
		if err := rows.Scan(&id, &originReqID, &status, &sources, &comps, &createdAt, &updatedAt, &finishedAt, &errJSON); err != nil {
			return 0, err
		}
		res, err := tx.ExecContext(ctx, `
INSERT INTO jobs (id, origin_request_id, status, sources_json, components_json, created_at, updated_at, finished_at, error_json)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
ON CONFLICT (id) DO NOTHING`,
			id, originReqID, status, sources, comps, createdAt, updatedAt, finishedAt, errJSON,
		)
		if err != nil {
			return 0, fmt.Errorf("insert pg job %s: %w", id, err)
		}
		if aff, _ := res.RowsAffected(); aff > 0 {
			n++
		}
	}
	return n, rows.Err()
}

func copyReports(ctx context.Context, src *sql.DB, tx *sql.Tx) (int, error) {
	rows, err := src.QueryContext(ctx, `
SELECT job_id, findings_json, skipped_json, missing_sources_json, data_date FROM job_reports`)
	if err != nil {
		return 0, fmt.Errorf("select sqlite job_reports: %w", err)
	}
	defer rows.Close()

	n := 0
	for rows.Next() {
		var (
			jobID, findings, skipped, missing string
			dataDate                          sql.NullString
		)
		if err := rows.Scan(&jobID, &findings, &skipped, &missing, &dataDate); err != nil {
			return 0, err
		}
		res, err := tx.ExecContext(ctx, `
INSERT INTO job_reports (job_id, findings_json, skipped_json, missing_sources_json, data_date)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (job_id) DO NOTHING`,
			jobID, findings, skipped, missing, dataDate,
		)
		if err != nil {
			return 0, fmt.Errorf("insert pg report %s: %w", jobID, err)
		}
		if aff, _ := res.RowsAffected(); aff > 0 {
			n++
		}
	}
	return n, rows.Err()
}

func copyTransitions(ctx context.Context, src *sql.DB, tx *sql.Tx) (int, error) {
	rows, err := src.QueryContext(ctx, `
SELECT job_id, from_status, to_status, changed_at FROM job_transitions ORDER BY id ASC`)
	if err != nil {
		return 0, fmt.Errorf("select sqlite job_transitions: %w", err)
	}
	defer rows.Close()

	n := 0
	for rows.Next() {
		var jobID, fromSt, toSt, changedAt string
		if err := rows.Scan(&jobID, &fromSt, &toSt, &changedAt); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO job_transitions (job_id, from_status, to_status, changed_at)
VALUES ($1, $2, $3, $4)`,
			jobID, fromSt, toSt, changedAt,
		); err != nil {
			return 0, fmt.Errorf("insert pg transition %s: %w", jobID, err)
		}
		n++
	}
	return n, rows.Err()
}

func copyKeys(ctx context.Context, src *sql.DB, tx *sql.Tx) (int, error) {
	rows, err := src.QueryContext(ctx, `
SELECT key, request_hash, job_id, created_at, expires_at FROM idempotency_keys`)
	if err != nil {
		return 0, fmt.Errorf("select sqlite idempotency_keys: %w", err)
	}
	defer rows.Close()

	n := 0
	for rows.Next() {
		var key, reqHash, jobID, createdAt, expiresAt string
		if err := rows.Scan(&key, &reqHash, &jobID, &createdAt, &expiresAt); err != nil {
			return 0, err
		}
		res, err := tx.ExecContext(ctx, `
INSERT INTO idempotency_keys (key, request_hash, job_id, created_at, expires_at)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (key) DO NOTHING`,
			key, reqHash, jobID, createdAt, expiresAt,
		)
		if err != nil {
			return 0, fmt.Errorf("insert pg key %s: %w", key, err)
		}
		if aff, _ := res.RowsAffected(); aff > 0 {
			n++
		}
	}
	return n, rows.Err()
}
