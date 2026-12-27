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

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/advice"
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
	Advisor        *advice.Service
}

// Server это HTTP-адаптер VulnTriage API.
type Server struct {
	svc     *service.Service
	advisor *advice.Service
	health  HealthChecker
	apiKey  string
	maxLen  int64
	ttl     time.Duration
	log     *slog.Logger
	mux     *http.ServeMux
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
		svc:     svc,
		advisor: cfg.Advisor,
		health:  health,
		apiKey:  cfg.APIKey,
		maxLen:  maxLen,
		ttl:     ttl,
		log:     logger,
		mux:     http.NewServeMux(),
	}

	s.mux.HandleFunc("/jobs", s.routeJobs)
	s.mux.HandleFunc("/jobs/{id}", s.routeJobByID)
	s.mux.HandleFunc("/jobs/{id}/cancel", s.routeJobCancel)
	s.mux.HandleFunc("/jobs/{id}/advice", s.routeJobAdvice)
	s.mux.HandleFunc("/jobs/{id}/advice/{proposal_id}/decision", s.routeJobAdviceDecision)
	s.mux.HandleFunc("/health", s.routeHealth)
	s.mux.HandleFunc("/livez", s.routeLivez)
	s.mux.HandleFunc("/readyz", s.routeReadyz)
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

func (s *Server) routeLivez(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, r, http.StatusMethodNotAllowed, CodeInvalidParams, "method not allowed", "")
		return
	}
	s.handleLivez(w, r)
}

func (s *Server) routeReadyz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, r, http.StatusMethodNotAllowed, CodeInvalidParams, "method not allowed", "")
		return
	}
	s.handleReadyz(w, r)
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
		s.log.Warn("job create rejected",
			"operation", "job.create",
			"request_id", RequestIDFromContext(r.Context()),
			"outcome", "invalid_params",
			"field", parseErr.field,
		)
		writeError(w, r, http.StatusBadRequest, CodeInvalidParams, parseErr.message, parseErr.field)
		return
	}
	reqID := RequestIDFromContext(r.Context())
	req.RequestID = reqID

	if idemKey == "" {
		j, err := s.svc.Submit(r.Context(), req)
		if err != nil {
			s.log.Warn("job create failed",
				"operation", "job.create",
				"request_id", reqID,
				"outcome", "error",
			)
			s.writeCoreError(w, r, err)
			return
		}
		s.log.Info("job created",
			"operation", "job.create",
			"request_id", reqID,
			"job_id", j.ID(),
			"status", string(j.Status()),
			"outcome", "created",
		)
		writeJSON(w, http.StatusAccepted, toJobResponse(j))
		return
	}

	sum := sha256.Sum256(rawBody)
	reqHash := hex.EncodeToString(sum[:])

	j, reused, err := s.svc.SubmitIdempotent(r.Context(), req, idemKey, reqHash, s.ttl)
	if err != nil {
		s.log.Warn("job create idempotent failed",
			"operation", "job.create",
			"request_id", reqID,
			"outcome", "error",
		)
		s.writeCoreError(w, r, err)
		return
	}
	status := http.StatusAccepted
	outcome := "created"
	if reused {
		status = http.StatusOK
		outcome = "reused"
	}
	s.log.Info("job created",
		"operation", "job.create",
		"request_id", reqID,
		"job_id", j.ID(),
		"status", string(j.Status()),
		"outcome", outcome,
	)
	writeJSON(w, status, toJobResponse(j))
}

func (s *Server) handleGetJob(w http.ResponseWriter, r *http.Request) {
	reqID := RequestIDFromContext(r.Context())
	id := r.PathValue("id")
	if !isValidUUID(id) {
		s.log.Warn("job get invalid id",
			"operation", "job.get",
			"request_id", reqID,
			"outcome", "invalid_params",
		)
		writeError(w, r, http.StatusBadRequest, CodeInvalidParams, "job id must be a valid UUID", "id")
		return
	}

	j, err := s.svc.Get(r.Context(), id)
	if err != nil {
		s.log.Warn("job get failed",
			"operation", "job.get",
			"request_id", reqID,
			"job_id", id,
			"outcome", "error",
		)
		s.writeCoreError(w, r, err)
		return
	}
	s.log.Info("job fetched",
		"operation", "job.get",
		"request_id", reqID,
		"job_id", j.ID(),
		"status", string(j.Status()),
		"outcome", "ok",
	)
	writeJSON(w, http.StatusOK, toJobResponse(j))
}

func (s *Server) handleCancelJob(w http.ResponseWriter, r *http.Request) {
	reqID := RequestIDFromContext(r.Context())
	id := r.PathValue("id")
	if !isValidUUID(id) {
		writeError(w, r, http.StatusBadRequest, CodeInvalidParams, "job id must be a valid UUID", "id")
		return
	}

	j, err := s.svc.Cancel(r.Context(), id)
	if err != nil {
		s.log.Warn("job cancel failed",
			"operation", "job.cancel",
			"request_id", reqID,
			"job_id", id,
			"outcome", "error",
		)
		s.writeCoreError(w, r, err)
		return
	}
	s.log.Info("job cancelled",
		"operation", "job.cancel",
		"request_id", reqID,
		"job_id", j.ID(),
		"status", string(j.Status()),
		"outcome", "cancelled",
	)
	writeJSON(w, http.StatusOK, toJobResponse(j))
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if s.health != nil {
		pingCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := s.health.Ping(pingCtx); err != nil {
			s.log.Warn("health check failed",
				"operation", "health.check",
				"request_id", RequestIDFromContext(r.Context()),
				"outcome", "unavailable",
				"err", err,
			)
			writeJSON(w, http.StatusServiceUnavailable, healthResponse{Status: "degraded", DB: "unavailable"})
			return
		}
	}
	writeJSON(w, http.StatusOK, healthResponse{Status: "ok", DB: "ok"})
}

func (s *Server) handleLivez(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, livenessResponse{Status: "alive"})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if s.health != nil {
		pingCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := s.health.Ping(pingCtx); err != nil {
			s.log.Warn("readiness check failed",
				"operation", "health.ready",
				"request_id", RequestIDFromContext(r.Context()),
				"outcome", "not_ready",
				"err", err,
			)
			writeJSON(w, http.StatusServiceUnavailable, healthResponse{Status: "not_ready", DB: "unavailable"})
			return
		}
	}
	writeJSON(w, http.StatusOK, healthResponse{Status: "ready", DB: "ok"})
}

func (s *Server) handleFallback(w http.ResponseWriter, r *http.Request) {
	writeError(w, r, http.StatusNotFound, CodeJobNotFound, "endpoint not found", "")
}
