package service_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/dispatcher"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/job"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/registry"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/runner"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/service"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/storage/memory"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/epss"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/kev"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/osv"
)

// spyScheduler фиксирует, был ли вызван Notify.
type spyScheduler struct {
	notified int
}

func (s *spyScheduler) Notify() { s.notified++ }
func (s *spyScheduler) CancelRunning(context.Context, string) (*job.Job, bool, error) {
	return nil, false, nil
}

// failingRepo имитирует сбой БД на Create или постоянный ErrConflict на Update.
type failingRepo struct {
	*memory.Repository
	createErr error
	updateErr error
}

func (r *failingRepo) Create(ctx context.Context, j *job.Job) error {
	if r.createErr != nil {
		return r.createErr
	}
	return r.Repository.Create(ctx, j)
}

func (r *failingRepo) Update(ctx context.Context, j *job.Job, from job.Status) error {
	if r.updateErr != nil {
		return r.updateErr
	}
	return r.Repository.Update(ctx, j, from)
}

// П. 5.6 (находка ИИ): неверный регистр имени источника ("OSV" вместо "osv") -> unknown_tool.
func Test_Service_Submit_WhenSourceNameHasWrongCase_ReturnsUnknownTool(t *testing.T) {
	// Arrange
	a := newApp(t, osvFake{})

	// Act
	_, err := a.svc.Submit(ctx, service.Request{Components: sbom, Sources: []string{"OSV"}})

	// Assert
	expectProblem(t, err, registry.ErrUnknownTool, service.UnknownSource, "sources[0]")
}

// П. 5.6 (находка ИИ): ошибка хранилища при Submit пробрасывается наружу и не будит планировщик.
func Test_Service_Submit_WhenRepositoryFails_ReturnsErrorAndDoesNotNotify(t *testing.T) {
	// Arrange
	dbErr := errors.New("disk full")
	repo := &failingRepo{Repository: memory.New(), createErr: dbErr}
	reg, _ := registry.New(osv.New(osvFake{}))
	sched := &spyScheduler{}
	svc := service.New(repo, reg, sched)

	// Act
	_, err := svc.Submit(ctx, service.Request{Components: sbom})

	// Assert
	if !errors.Is(err, dbErr) {
		t.Fatalf("ожидали %v, получили %v", dbErr, err)
	}
	if sched.notified != 0 {
		t.Fatalf("Notify не должен вызываться при ошибке Create, вызовов: %d", sched.notified)
	}
}

// П. 5.6 (находка ИИ): при постоянном ErrConflict во время Cancel попытки исчерпываются и возвращается ErrConflict.
func Test_Service_Cancel_WhenConflictPersists_ExhaustsRetriesAndReturnsErrConflict(t *testing.T) {
	// Arrange
	repo := &failingRepo{Repository: memory.New(), updateErr: job.ErrConflict}
	reg, _ := registry.New(osv.New(osvFake{}))
	sched := &spyScheduler{}
	svc := service.New(repo, reg, sched)
	j, err := svc.Submit(ctx, service.Request{Components: sbom})
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}

	// Act
	_, err = svc.Cancel(ctx, j.ID())

	// Assert
	if !errors.Is(err, job.ErrConflict) {
		t.Fatalf("ожидали job.ErrConflict, получили %v", err)
	}
}

// П. 5.6 (находка ИИ): конкурентный Cancel одного Job из 10 горутин — ровно одна отмена успешна.
func Test_Service_Cancel_WhenCalledConcurrently_LeavesConsistentCancelledState(t *testing.T) {
	// Arrange
	a := newApp(t, osvFake{})
	id := a.submit(t)

	const callers = 10
	var wg sync.WaitGroup
	errs := make(chan error, callers)

	// Act
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := a.svc.Cancel(ctx, id)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)

	// Assert
	succeeded := 0
	for err := range errs {
		if err == nil {
			succeeded++
		} else if !errors.Is(err, job.ErrInvalidTransition) && !errors.Is(err, job.ErrConflict) {
			t.Fatalf("неожиданная ошибка при конкурентной отмене: %v", err)
		}
	}
	if succeeded != 1 {
		t.Fatalf("успешных отмен = %d, ожидали ровно 1", succeeded)
	}
	if got := a.stored(t, id).Status; got != job.Cancelled {
		t.Fatalf("итоговый статус = %s, ожидали cancelled", got)
	}
}

// П. 5.6 (находка ИИ): RecoverInterrupted при смешанной очереди переводит в failed только running,
// оставляя created нетронутыми для последующей обработки.
func Test_Runner_RecoverInterrupted_WhenMixedQueueExists_FailsOnlyRunningAndKeepsCreated(t *testing.T) {
	// Arrange
	repo := memory.New()
	reg, _ := registry.New(osv.New(osvFake{}), kev.New(kevFake{}), epss.New(epssFake{}))
	run := runner.New(repo, dispatcher.New(reg, nil), nil)
	svc := service.New(repo, reg, run)

	jRunning, _ := svc.Submit(ctx, service.Request{Components: sbom})
	jCreated, _ := svc.Submit(ctx, service.Request{Components: sbom})
	if _, err := repo.ClaimNext(ctx); err != nil {
		t.Fatalf("ClaimNext: %v", err)
	}

	// Act
	if err := run.RecoverInterrupted(ctx); err != nil {
		t.Fatalf("RecoverInterrupted: %v", err)
	}

	// Assert: running стал failed(interrupted), created остался created и выполняется после Start.
	gotRunning, _ := svc.Get(ctx, jRunning.ID())
	if s := gotRunning.Snapshot(); s.Status != job.Failed || s.Error == nil || s.Error.Code != job.Interrupted {
		t.Fatalf("running Job должен стать failed(interrupted), получили %+v", s)
	}
	gotCreated, _ := svc.Get(ctx, jCreated.ID())
	if gotCreated.Status() != job.Created {
		t.Fatalf("created Job не должен затрагиваться RecoverInterrupted, статус=%s", gotCreated.Status())
	}

	runCtx, cancel := context.WithCancel(ctx)
	run.Start(runCtx, 1)
	defer func() { cancel(); run.Wait() }()

	a := app{repo: repo, run: run, svc: svc}
	if s := a.waitStatus(t, jCreated.ID(), job.Done); s.Report == nil || len(s.Report.Findings) != 1 {
		t.Fatalf("оставшийся created Job должен выполниться до done: %+v", s)
	}
}
