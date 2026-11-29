// Package httpapi реализует тонкий HTTP-слой поверх доменного ядра VulnTriage (docs/api/openapi.yaml).
package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/service"
)

const (
	// MaxBodyBytes ограничивает тело запроса POST /jobs значением 5 МБ (openapi.yaml).
	MaxBodyBytes = 5 * 1024 * 1024
	// MaxIdempotencyKeyLen ограничивает длину Idempotency-Key (ADR-0002).
	MaxIdempotencyKeyLen = 128
	// IdempotencyTTL задаёт срок хранения ключа идемпотентности (ADR-0002).
	IdempotencyTTL = 24 * time.Hour
)

// HealthChecker проверяет доступность хранилища для GET /health.
type HealthChecker interface {
	Ping(ctx context.Context) error
}

// Config задаёт параметры HTTP-адаптера.
type Config struct {
	APIKey         string
	MaxBodyBytes   int64
	IdempotencyTTL time.Duration
	Logger         *slog.Logger
}

// Server это HTTP-адаптер VulnTriage API.
type Server struct {
	svc    *service.Service
	health HealthChecker
	apiKey string
	maxLen int64
	ttl    time.Duration
	log    *slog.Logger
	mux    *http.ServeMux
}

// New создаёт HTTP-сервер поверх Job Service и хранилища.
func New(svc *service.Service, health HealthChecker, cfg Config) *Server {
	maxLen := cfg.MaxBodyBytes
	if maxLen <= 0 {
		maxLen = MaxBodyBytes
	}
	ttl := cfg.IdempotencyTTL
	if ttl <= 0 {
		ttl = IdempotencyTTL
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	s := &Server{
		svc:    svc,
		health: health,
		apiKey: cfg.APIKey,
		maxLen: maxLen,
		ttl:    ttl,
		log:    logger,
		mux:    http.NewServeMux(),
	}

	s.mux.HandleFunc("/jobs", s.routeJobs)
	s.mux.HandleFunc("/jobs/{id}", s.routeJobByID)
	s.mux.HandleFunc("/jobs/{id}/cancel", s.routeJobCancel)
	s.mux.HandleFunc("/health", s.routeHealth)
	// Все остальные пути и неподдерживаемые методы получают единый JSON-формат ошибки.
	s.mux.HandleFunc("/", s.handleFallback)

	return s
}

func (s *Server) routeJobs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, r, http.StatusMethodNotAllowed, CodeInvalidParams, "method not allowed", "")
		return
	}
	s.requireAPIKey(s.handleCreateJob)(w, r)
}

func (s *Server) routeJobByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, r, http.StatusMethodNotAllowed, CodeInvalidParams, "method not allowed", "")
		return
	}
	s.requireAPIKey(s.handleGetJob)(w, r)
}

func (s *Server) routeJobCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, r, http.StatusMethodNotAllowed, CodeInvalidParams, "method not allowed", "")
		return
	}
	s.requireAPIKey(s.handleCancelJob)(w, r)
}

func (s *Server) routeHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, r, http.StatusMethodNotAllowed, CodeInvalidParams, "method not allowed", "")
		return
	}
	s.handleHealth(w, r)
}

// Handler возвращает готовый http.Handler со всеми middleware.
func (s *Server) Handler() http.Handler {
	return s.withRequestID(s.withRecover(s.mux))
}

func (s *Server) handleCreateJob(w http.ResponseWriter, r *http.Request) {
	var idemKey string
	if vals, hasHeader := r.Header["Idempotency-Key"]; hasHeader {
		if len(vals) != 1 || len(vals[0]) == 0 || len(vals[0]) > MaxIdempotencyKeyLen {
			writeError(w, r, http.StatusBadRequest, CodeInvalidParams,
				"Idempotency-Key must be between 1 and 128 characters", "Idempotency-Key")
			return
		}
		idemKey = vals[0]
	}

	r.Body = http.MaxBytesReader(w, r.Body, s.maxLen)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, r, http.StatusRequestEntityTooLarge, CodePayloadTooLarge,
				"request body exceeds 5 MB limit", "")
			return
		}
		writeError(w, r, http.StatusBadRequest, CodeInvalidParams, "failed to read request body", "body")
		return
	}

	req, parseErr := parseCreateJobRequest(rawBody)
	if parseErr != nil {
		writeError(w, r, http.StatusBadRequest, CodeInvalidParams, parseErr.message, parseErr.field)
		return
	}

	if idemKey == "" {
		j, err := s.svc.Submit(r.Context(), req)
		if err != nil {
			s.writeCoreError(w, r, err)
			return
		}
		writeJSON(w, http.StatusAccepted, toJobResponse(j))
		return
	}

	sum := sha256.Sum256(rawBody)
	reqHash := hex.EncodeToString(sum[:])

	j, reused, err := s.svc.SubmitIdempotent(r.Context(), req, idemKey, reqHash, s.ttl)
	if err != nil {
		s.writeCoreError(w, r, err)
		return
	}
	status := http.StatusAccepted
	if reused {
		status = http.StatusOK
	}
	writeJSON(w, status, toJobResponse(j))
}

func (s *Server) handleGetJob(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !isValidUUID(id) {
		writeError(w, r, http.StatusBadRequest, CodeInvalidParams, "job id must be a valid UUID", "id")
		return
	}

	j, err := s.svc.Get(r.Context(), id)
	if err != nil {
		s.writeCoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toJobResponse(j))
}

func (s *Server) handleCancelJob(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !isValidUUID(id) {
		writeError(w, r, http.StatusBadRequest, CodeInvalidParams, "job id must be a valid UUID", "id")
		return
	}

	j, err := s.svc.Cancel(r.Context(), id)
	if err != nil {
		s.writeCoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toJobResponse(j))
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if s.health != nil {
		if err := s.health.Ping(r.Context()); err != nil {
			s.log.Warn("проверка базы данных не пройдена", "err", err)
			writeJSON(w, http.StatusServiceUnavailable, healthResponse{Status: "degraded", DB: "unavailable"})
			return
		}
	}
	writeJSON(w, http.StatusOK, healthResponse{Status: "ok", DB: "ok"})
}

func (s *Server) handleFallback(w http.ResponseWriter, r *http.Request) {
	writeError(w, r, http.StatusNotFound, CodeJobNotFound, "endpoint not found", "")
}
