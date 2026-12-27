// Команда vulntriage запускает HTTP-сервис VulnTriage с хранилищем PostgreSQL (или SQLite),
// фоновыми обработчиками и HTTP-адаптерами к OSV.dev, CISA KEV и FIRST EPSS.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	epssadapter "github.com/AIProgramIngeneering2026/team-kepler22/internal/adapters/epss"
	kevadapter "github.com/AIProgramIngeneering2026/team-kepler22/internal/adapters/kev"
	osvadapter "github.com/AIProgramIngeneering2026/team-kepler22/internal/adapters/osv"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/advice"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/dispatcher"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/httpapi"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/job"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/registry"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/runner"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/service"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/storage/postgres"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/storage/sqlite"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/advisor"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/epss"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/kev"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/osv"
)

type storageBackend interface {
	job.Repository
	service.IdempotencyRepository
	advice.Repository
	httpapi.HealthChecker
	Close() error
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	apiKey := os.Getenv("VULNTRIAGE_API_KEY")
	if apiKey == "" {
		log.Error("missing required environment variable VULNTRIAGE_API_KEY")
		os.Exit(1)
	}
	pgDSN := os.Getenv("VULNTRIAGE_DATABASE_URL")
	dbPath := envOr("VULNTRIAGE_DB_PATH", "vulntriage.db")
	addr := envOr("VULNTRIAGE_ADDR", ":8080")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	repo, dbKind, err := openStorage(ctx, log, pgDSN, dbPath)
	if err != nil {
		log.Error("failed to open storage", "db_kind", dbKind, "err", err)
		os.Exit(1)
	}
	defer repo.Close()

	osvClient := osvadapter.New(osvadapter.Config{BaseURL: envOr("VULNTRIAGE_OSV_URL", osvadapter.DefaultBaseURL)})
	kevClient := kevadapter.New(kevadapter.Config{URL: envOr("VULNTRIAGE_KEV_URL", kevadapter.DefaultURL)})
	epssClient := epssadapter.New(epssadapter.Config{BaseURL: envOr("VULNTRIAGE_EPSS_URL", epssadapter.DefaultBaseURL)})

	reg, err := registry.New(
		osv.New(osvClient),
		kev.New(kevClient),
		epss.New(epssClient),
	)
	if err != nil {
		log.Error("failed to build registry", "err", err)
		os.Exit(1)
	}

	run := runner.New(repo, dispatcher.New(reg, log), log)
	if err := run.RecoverInterrupted(ctx); err != nil {
		log.Error("failed to recover interrupted jobs", "err", err)
		os.Exit(1)
	}
	run.Start(ctx, 2)

	svc := service.New(repo, reg, run)
	adviceSvc := advice.NewService(repo, repo, advisor.NewMock(), advice.Config{
		Logger: log,
	})
	api := httpapi.New(svc, repo, httpapi.Config{
		APIKey:  apiKey,
		Logger:  log,
		Advisor: adviceSvc,
	})

	srv := &http.Server{
		Addr:              addr,
		Handler:           api.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Info("service started", "addr", addr, "db_kind", dbKind)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("http server error", "err", err)
			stop()
		}
	}()

	<-ctx.Done()
	log.Info("service stopping")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	run.Wait()
}

func openStorage(ctx context.Context, log *slog.Logger, pgDSN, dbPath string) (storageBackend, string, error) {
	if pgDSN != "" {
		var lastErr error
		for attempt := 1; attempt <= 15; attempt++ {
			repo, err := postgres.Open(ctx, pgDSN)
			if err == nil {
				return repo, "postgres", nil
			}
			lastErr = err
			log.Warn("waiting for postgres", "attempt", attempt, "err", err)
			select {
			case <-ctx.Done():
				return nil, "postgres", ctx.Err()
			case <-time.After(time.Second):
			}
		}
		return nil, "postgres", lastErr
	}
	repo, err := sqlite.Open(ctx, dbPath)
	return repo, "sqlite", err
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
