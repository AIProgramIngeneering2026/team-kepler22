package postgres_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/job"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/service"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/storage/postgres"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/vuln"
)

func TestListMigrations_ContainsInitialSchema(t *testing.T) {
	versions, err := postgres.ListMigrations()
	if err != nil {
		t.Fatalf("ListMigrations: %v", err)
	}
	if len(versions) == 0 || versions[0] != "0001_init.sql" {
		t.Fatalf("ожидали 0001_init.sql первой миграцией, получили %v", versions)
	}
}

func openTestPG(t *testing.T) *postgres.Repository {
	t.Helper()
	dsn := os.Getenv("VULNTRIAGE_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("VULNTRIAGE_TEST_PG_DSN не задан — пропуск интеграционных тестов PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	repo, err := postgres.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("postgres.Open: %v", err)
	}
	t.Cleanup(func() { _ = repo.Close() })

	// Очищаем таблицы между тестами, не трогая schema_migrations.
	if _, err := repo.DB().ExecContext(ctx, `TRUNCATE TABLE idempotency_keys, job_transitions, job_reports, jobs RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("truncate tables: %v", err)
	}
	return repo
}

func TestPostgres_MigrationsAreIdempotent(t *testing.T) {
	repo := openTestPG(t)
	if err := postgres.Migrate(context.Background(), repo.DB()); err != nil {
		t.Fatalf("повторный Migrate: %v", err)
	}
	if err := repo.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
}

func TestPostgres_FullLifecycleAndTransaction(t *testing.T) {
	repo := openTestPG(t)
	ctx := context.Background()

	j, err := job.New("11111111-1111-4111-8111-111111111111", []string{"osv", "kev"}, []vuln.Component{
		{Name: "log4j-core", Version: "2.14.1", Ecosystem: "Maven"},
	})
	if err != nil {
		t.Fatalf("job.New: %v", err)
	}
	j.SetOriginRequestID("pg-req-1")

	if err := repo.Create(ctx, j); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := repo.Create(ctx, j); !errors.Is(err, job.ErrConflict) {
		t.Fatalf("дубликат Create: ожидали ErrConflict, получили %v", err)
	}

	claimed, err := repo.ClaimNext(ctx)
	if err != nil {
		t.Fatalf("ClaimNext: %v", err)
	}
	if claimed.Status() != job.Running || claimed.OriginRequestID() != "pg-req-1" {
		t.Fatalf("неожиданное состояние после ClaimNext: status=%s origin=%q", claimed.Status(), claimed.OriginRequestID())
	}

	if _, err := repo.ClaimNext(ctx); !errors.Is(err, job.ErrNoPendingJob) {
		t.Fatalf("повторный ClaimNext на пустой очереди: ожидали ErrNoPendingJob, получили %v", err)
	}

	running, err := repo.ListByStatus(ctx, job.Running)
	if err != nil || len(running) != 1 {
		t.Fatalf("ListByStatus(running): len=%d err=%v", len(running), err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	if err := claimed.Finish(job.Report{
		Findings: []vuln.Finding{{IDs: []string{"CVE-2021-44228"}, Level: vuln.LevelUrgent}},
		DataDate: &now,
	}); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if err := repo.Update(ctx, claimed, job.Running); err != nil {
		t.Fatalf("Update: %v", err)
	}

	loaded, err := repo.Get(ctx, claimed.ID())
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	snap := loaded.Snapshot()
	if snap.Status != job.Done || snap.Report == nil || len(snap.Report.Findings) != 1 {
		t.Fatalf("некорректный сохранённый отчёт: %+v", snap)
	}

	trans, err := repo.Transitions(ctx, claimed.ID())
	if err != nil {
		t.Fatalf("Transitions: %v", err)
	}
	if len(trans) != 3 || trans[0].To != job.Created || trans[1].To != job.Running || trans[2].To != job.Done {
		t.Fatalf("неожиданная история переходов: %+v", trans)
	}
}

func TestPostgres_IdempotencyKey(t *testing.T) {
	repo := openTestPG(t)
	ctx := context.Background()

	j1, _ := job.New("22222222-2222-4222-8222-222222222222", []string{"osv"}, []vuln.Component{{Name: "lodash", Version: "4.17.11"}})
	stored, reused, err := repo.CreateWithIdempotencyKey(ctx, "pg-key-1", "hash-A", time.Hour, j1)
	if err != nil || reused || stored.ID() != j1.ID() {
		t.Fatalf("первое создание: stored=%v reused=%v err=%v", stored, reused, err)
	}

	j2, _ := job.New("33333333-3333-4333-8333-333333333333", []string{"osv"}, []vuln.Component{{Name: "lodash", Version: "4.17.11"}})
	stored2, reused2, err := repo.CreateWithIdempotencyKey(ctx, "pg-key-1", "hash-A", time.Hour, j2)
	if err != nil || !reused2 || stored2.ID() != j1.ID() {
		t.Fatalf("повтор с тем же телом: stored=%v reused=%v err=%v", stored2, reused2, err)
	}

	if _, _, err := repo.CreateWithIdempotencyKey(ctx, "pg-key-1", "hash-B", time.Hour, j2); !errors.Is(err, service.ErrIdempotencyConflict) {
		t.Fatalf("повтор с другим телом: ожидали ErrIdempotencyConflict, получили %v", err)
	}
}
