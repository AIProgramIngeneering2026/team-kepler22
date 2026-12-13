// Команда vulntriage запускает HTTP-сервис VulnTriage с хранилищем SQLite, фоновыми обработчиками
// и HTTP-адаптерами к OSV.dev, CISA KEV и FIRST EPSS.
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
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/dispatcher"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/httpapi"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/registry"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/runner"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/service"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/storage/sqlite"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/epss"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/kev"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/osv"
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

	osvClient := osvadapter.New(osvadapter.Config{BaseURL: envOr("VULNTRIAGE_OSV_URL", osvadapter.DefaultBaseURL)})
	kevClient := kevadapter.New(kevadapter.Config{URL: envOr("VULNTRIAGE_KEV_URL", kevadapter.DefaultURL)})
	epssClient := epssadapter.New(epssadapter.Config{BaseURL: envOr("VULNTRIAGE_EPSS_URL", epssadapter.DefaultBaseURL)})

	reg, err := registry.New(
		osv.New(osvClient),
		kev.New(kevClient),
		epss.New(epssClient),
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
