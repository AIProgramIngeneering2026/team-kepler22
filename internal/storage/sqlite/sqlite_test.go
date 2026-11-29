package sqlite_test

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/job"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/service"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/storage/sqlite"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/vuln"
)

var (
	ctx   = context.Background()
	comps = []vuln.Component{{Name: "lodash", Version: "4.17.11", Ecosystem: "npm", PURL: "pkg:npm/lodash@4.17.11"}}
)

func openTempRepo(t *testing.T) (*sqlite.Repository, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulntriage.db")
	repo, err := sqlite.Open(ctx, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	return repo, path
}

func TestMigrationsApplyToEmptyDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.db")
	db, err := sqlite.OpenDB(ctx, path)
	if err != nil {
		t.Fatalf("OpenDB: %v", err)
	}
	defer db.Close()

	if err := sqlite.Migrate(ctx, db); err != nil {
		t.Fatalf("первый Migrate: %v", err)
	}
	// Повторный вызов на уже промигрированной базе не должен падать.
	if err := sqlite.Migrate(ctx, db); err != nil {
		t.Fatalf("повторный Migrate: %v", err)
	}

	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&count); err != nil {
		t.Fatalf("schema_migrations: %v", err)
	}
	if count == 0 {
		t.Fatal("таблица schema_migrations пуста после миграций")
	}

	for _, table := range []string{"jobs", "job_reports", "job_transitions", "idempotency_keys"} {
		var name string
		err := db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name)
		if err != nil || name != table {
			t.Fatalf("таблица %s не создана: %v", table, err)
		}
	}
}

func TestPersistsAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "restart.db")

	repo1, err := sqlite.Open(ctx, path)
	if err != nil {
		t.Fatalf("Open #1: %v", err)
	}
	j, err := job.New("11111111-1111-4111-8111-111111111111", []string{"osv", "kev"}, comps)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo1.Create(ctx, j); err != nil {
		t.Fatalf("Create: %v", err)
	}
	claimed, err := repo1.ClaimNext(ctx)
	if err != nil {
		t.Fatalf("ClaimNext: %v", err)
	}
	cvss := 9.8
	epss := 0.94
	kevDate := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	if err := claimed.Finish(job.Report{
		Findings: []vuln.Finding{{
			IDs:     []string{"CVE-2021-44228"},
			CVEs:    []string{"CVE-2021-44228"},
			Package: comps[0],
			Level:   vuln.LevelUrgent,
			Reason:  "есть в KEV",
			CVSS:    &cvss,
			EPSS:    &epss,
			InKEV:   true,
		}},
		DataDate: &kevDate,
	}); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if err := repo1.Update(ctx, claimed, job.Running); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if err := repo1.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Открываем ту же базу заново — имитация перезапуска процесса.
	repo2, err := sqlite.Open(ctx, path)
	if err != nil {
		t.Fatalf("Open #2: %v", err)
	}
	defer repo2.Close()

	got, err := repo2.Get(ctx, j.ID())
	if err != nil {
		t.Fatalf("Get после перезапуска: %v", err)
	}
	snap := got.Snapshot()
	if snap.Status != job.Done || snap.FinishedAt == nil || snap.Report == nil || len(snap.Report.Findings) != 1 {
		t.Fatalf("после перезапуска получили неверный Job: %+v", snap)
	}
	if snap.Report.Findings[0].Level != vuln.LevelUrgent || !snap.Report.Findings[0].InKEV {
		t.Fatalf("отчёт искажён после перезапуска: %+v", snap.Report.Findings[0])
	}
	history, err := repo2.Transitions(ctx, j.ID())
	if err != nil {
		t.Fatalf("Transitions: %v", err)
	}
	if len(history) != 3 || history[2].From != job.Running || history[2].To != job.Done {
		t.Fatalf("неожиданная история переходов: %+v", history)
	}
}

// Проверяет требование «Одна транзакция»: если запись в job_reports падает,
// смена состояния в jobs тоже откатывается.
func TestUpdateStatusAndReportSingleTransaction(t *testing.T) {
	repo, _ := openTempRepo(t)

	j, _ := job.New("22222222-2222-4222-8222-222222222222", []string{"osv"}, comps)
	if err := repo.Create(ctx, j); err != nil {
		t.Fatal(err)
	}
	claimed, err := repo.ClaimNext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := claimed.Finish(job.Report{Findings: []vuln.Finding{{IDs: []string{"CVE-1"}, Level: vuln.LevelLater, Reason: "test"}}}); err != nil {
		t.Fatal(err)
	}

	// Триггер заставляет упасть вставку в job_reports внутри транзакции Update.
	_, err = repo.DB().ExecContext(ctx, `
CREATE TRIGGER fail_report_insert
BEFORE INSERT ON job_reports
BEGIN
    SELECT RAISE(ABORT, 'simulated report write failure');
END;`)
	if err != nil {
		t.Fatalf("create trigger: %v", err)
	}

	if err := repo.Update(ctx, claimed, job.Running); err == nil {
		t.Fatal("ожидали ошибку Update из-за падения записи отчёта")
	}

	// Статус в jobs должен остаться running, а не done без отчёта.
	stored, err := repo.Get(ctx, j.ID())
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if stored.Status() != job.Running || stored.Snapshot().Report != nil {
		t.Fatalf("транзакция не откатилась: status=%s report=%v", stored.Status(), stored.Snapshot().Report)
	}
	history, err := repo.Transitions(ctx, j.ID())
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 2 {
		t.Fatalf("ожидали 2 перехода (created, running), получили %d: %+v", len(history), history)
	}
}

func TestUpdateChecksExpectedStatus(t *testing.T) {
	repo, _ := openTempRepo(t)

	j, _ := job.New("33333333-3333-4333-8333-333333333333", []string{"osv"}, comps)
	_ = repo.Create(ctx, j)
	workerCopy, _ := repo.ClaimNext(ctx)

	cancellerCopy, _ := repo.Get(ctx, j.ID())
	_ = cancellerCopy.Cancel()
	if err := repo.Update(ctx, cancellerCopy, job.Running); err != nil {
		t.Fatalf("Cancel Update: %v", err)
	}

	_ = workerCopy.Finish(job.Report{})
	if err := repo.Update(ctx, workerCopy, job.Running); !errors.Is(err, job.ErrConflict) {
		t.Fatalf("ожидали ErrConflict, получили %v", err)
	}
}

func TestClaimNextConcurrent(t *testing.T) {
	repo, _ := openTempRepo(t)

	j, _ := job.New("44444444-4444-4444-8444-444444444444", []string{"osv"}, comps)
	if err := repo.Create(ctx, j); err != nil {
		t.Fatal(err)
	}

	const workers = 12
	var wg sync.WaitGroup
	got := make(chan string, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			claimed, err := repo.ClaimNext(ctx)
			if err == nil {
				got <- claimed.ID()
			} else if !errors.Is(err, job.ErrNoPendingJob) {
				t.Errorf("неожиданная ошибка ClaimNext: %v", err)
			}
		}()
	}
	wg.Wait()
	close(got)

	if len(got) != 1 {
		t.Fatalf("один Job должен достаться ровно одному обработчику, достался %d", len(got))
	}
}

func TestIdempotencyKeyStoredInDB(t *testing.T) {
	repo, _ := openTempRepo(t)

	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	repo.SetClock(func() time.Time { return now })

	j1, _ := job.New("55555555-5555-4555-8555-555555555555", []string{"osv"}, comps)
	got1, reused, err := repo.CreateWithIdempotencyKey(ctx, "key-1", "hash-A", 24*time.Hour, j1)
	if err != nil || reused || got1.ID() != j1.ID() {
		t.Fatalf("первый вызов: id=%v reused=%v err=%v", got1, reused, err)
	}

	// Повтор с тем же ключом и тем же хешем возвращает прежний Job.
	j2, _ := job.New("66666666-6666-4666-8666-666666666666", []string{"osv"}, comps)
	got2, reused, err := repo.CreateWithIdempotencyKey(ctx, "key-1", "hash-A", 24*time.Hour, j2)
	if err != nil || !reused || got2.ID() != j1.ID() {
		t.Fatalf("повтор: id=%v reused=%v err=%v", got2, reused, err)
	}

	// Тот же ключ с другим хешем — конфликт.
	j3, _ := job.New("77777777-7777-4777-8777-777777777777", []string{"osv"}, comps)
	if _, _, err := repo.CreateWithIdempotencyKey(ctx, "key-1", "hash-B", 24*time.Hour, j3); !errors.Is(err, service.ErrIdempotencyConflict) {
		t.Fatalf("ожидали ErrIdempotencyConflict, получили %v", err)
	}

	n, _ := repo.CountJobs(ctx)
	if n != 1 {
		t.Fatalf("в базе должен быть ровно 1 Job, а их %d", n)
	}

	// Через 25 часов ключ истекает и позволяет создать новый Job.
	repo.SetClock(func() time.Time { return now.Add(25 * time.Hour) })
	j4, _ := job.New("88888888-8888-4888-8888-888888888888", []string{"osv"}, comps)
	got4, reused, err := repo.CreateWithIdempotencyKey(ctx, "key-1", "hash-B", 24*time.Hour, j4)
	if err != nil || reused || got4.ID() != j4.ID() {
		t.Fatalf("после TTL: id=%v reused=%v err=%v", got4, reused, err)
	}
}
