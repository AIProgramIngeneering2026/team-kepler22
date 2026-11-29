// Команда vulntriage запускает HTTP-сервис VulnTriage с хранилищем SQLite и фоновыми обработчиками.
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

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/dispatcher"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/httpapi"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/registry"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/runner"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/service"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/storage/sqlite"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/epss"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/kev"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/osv"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/vuln"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	apiKey := os.Getenv("VULNTRIAGE_API_KEY")
	if apiKey == "" {
		log.Error("не задана переменная окружения VULNTRIAGE_API_KEY")
		os.Exit(1)
	}
	dbPath := envOr("VULNTRIAGE_DB_PATH", "vulntriage.db")
	addr := envOr("VULNTRIAGE_ADDR", ":8080")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	repo, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		log.Error("не удалось открыть базу SQLite", "path", dbPath, "err", err)
		os.Exit(1)
	}
	defer repo.Close()

	reg, err := registry.New(
		osv.New(stubOSVClient{}),
		kev.New(stubKEVClient{}),
		epss.New(stubEPSSClient{}),
	)
	if err != nil {
		log.Error("не удалось собрать Registry", "err", err)
		os.Exit(1)
	}

	run := runner.New(repo, dispatcher.New(reg, log), log)
	if err := run.RecoverInterrupted(ctx); err != nil {
		log.Error("не удалось восстановить прерванные Job", "err", err)
		os.Exit(1)
	}
	run.Start(ctx, 2)

	svc := service.New(repo, reg, run)
	api := httpapi.New(svc, repo, httpapi.Config{
		APIKey: apiKey,
		Logger: log,
	})

	srv := &http.Server{
		Addr:              addr,
		Handler:           api.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Info("сервис VulnTriage запущен", "addr", addr, "db", dbPath)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("ошибка HTTP-сервера", "err", err)
			stop()
		}
	}()

	<-ctx.Done()
	log.Info("остановка сервиса VulnTriage")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	run.Wait()
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// Заглушки внешних клиентов (настоящие HTTP-адаптеры к OSV/KEV/EPSS появятся на следующих практиках).
type stubOSVClient struct{}

func (stubOSVClient) Query(_ context.Context, _ []vuln.Component) ([]vuln.Finding, error) {
	return nil, nil
}

type stubKEVClient struct{}

func (stubKEVClient) Catalog(_ context.Context) (kev.Catalog, error) {
	return kev.Catalog{CVEs: map[string]bool{}}, nil
}

type stubEPSSClient struct{}

func (stubEPSSClient) Scores(_ context.Context, _ []string) (map[string]float64, error) {
	return map[string]float64{}, nil
}
