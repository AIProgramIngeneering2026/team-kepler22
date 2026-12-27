package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/advice"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/job"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/registry"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/service"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tool"
)

// Коды ошибок API из docs/api/openapi.yaml (схема Error).
const (
	CodeInvalidParams       = "invalid_params"
	CodeUnknownTool         = "unknown_tool"
	CodePayloadTooLarge     = "payload_too_large"
	CodeUnauthorized        = "unauthorized"
	CodeIdempotencyConflict = "idempotency_conflict"
	CodeJobNotFound         = "job_not_found"
	CodeInvalidTransition   = "invalid_transition"
	CodeAdviceNotFound      = "advice_not_found"
	CodeDecisionConflict    = "decision_conflict"
	CodeAdvisorUnavailable  = "advisor_unavailable"
	CodeAdvisorBadResponse  = "advisor_bad_response"
	CodeInternalError       = "internal_error"
)

type errorEnvelope struct {
	Error errorBody `json:"error"`
}

type errorBody struct {
	Code      string        `json:"code"`
	Message   string        `json:"message"`
	RequestID string        `json:"request_id"`
	Details   *errorDetails `json:"details,omitempty"`
}

type errorDetails struct {
	Field string `json:"field,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, r *http.Request, status int, code, message, field string) {
	body := errorBody{
		Code:      code,
		Message:   message,
		RequestID: RequestIDFromContext(r.Context()),
	}
	if field != "" {
		body.Details = &errorDetails{Field: field}
	}
	writeJSON(w, status, errorEnvelope{Error: body})
}

// writeCoreError переводит ошибки доменного ядра в единый HTTP-формат без утечки деталей БД и трасс.
func (s *Server) writeCoreError(w http.ResponseWriter, r *http.Request, err error) {
	var reqErr *service.RequestError
	if errors.As(err, &reqErr) {
		field := mapRequestField(reqErr.Field)
		if errors.Is(err, registry.ErrUnknownTool) {
			writeError(w, r, http.StatusBadRequest, CodeUnknownTool, problemMessage(reqErr.Problem), field)
			return
		}
		writeError(w, r, http.StatusBadRequest, CodeInvalidParams, problemMessage(reqErr.Problem), field)
		return
	}

	var decErr *advice.DecisionInputError
	if errors.As(err, &decErr) {
		writeError(w, r, http.StatusBadRequest, CodeInvalidParams, decErr.Message, decErr.Field)
		return
	}

	switch {
	case errors.Is(err, service.ErrInvalidParams), errors.Is(err, advice.ErrInvalidDecision):
		writeError(w, r, http.StatusBadRequest, CodeInvalidParams, "invalid request parameters", "")
	case errors.Is(err, registry.ErrUnknownTool):
		writeError(w, r, http.StatusBadRequest, CodeUnknownTool, "requested source is not registered", "sources")
	case errors.Is(err, job.ErrNotFound):
		writeError(w, r, http.StatusNotFound, CodeJobNotFound, "job not found", "")
	case errors.Is(err, advice.ErrAdviceNotFound):
		writeError(w, r, http.StatusNotFound, CodeAdviceNotFound, "advice proposal not found", "")
	case errors.Is(err, job.ErrInvalidTransition):
		writeError(w, r, http.StatusConflict, CodeInvalidTransition, "job state does not allow this operation", "")
	case errors.Is(err, advice.ErrDecisionConflict):
		writeError(w, r, http.StatusConflict, CodeDecisionConflict, "decision for this proposal is already finalized with different values", "")
	case errors.Is(err, service.ErrIdempotencyConflict):
		writeError(w, r, http.StatusConflict, CodeIdempotencyConflict, "Idempotency-Key was already used with a different request body", "Idempotency-Key")
	case errors.Is(err, tool.ErrAdvisorUnavailable):
		writeError(w, r, http.StatusServiceUnavailable, CodeAdvisorUnavailable, "advisor is temporarily unavailable or timed out", "")
	case errors.Is(err, tool.ErrAdvisorBadResponse):
		writeError(w, r, http.StatusBadGateway, CodeAdvisorBadResponse, "advisor returned an invalid proposal", "")
	default:
		s.log.Error("internal error handling request",
			"request_id", RequestIDFromContext(r.Context()),
			"method", r.Method,
			"path", r.URL.Path,
			"err", err,
		)
		writeError(w, r, http.StatusInternalServerError, CodeInternalError, "internal server error", "")
	}
}

func mapRequestField(field string) string {
	if field == "components" || strings.HasPrefix(field, "components[") {
		return "sbom." + field
	}
	return field
}

func problemMessage(p service.Problem) string {
	switch p {
	case service.NoComponents:
		return "SBOM must contain at least one component"
	case service.TooManyComponents:
		return "SBOM exceeds maximum allowed 10000 components"
	case service.ComponentWithoutName:
		return "component name is required"
	case service.NoSources:
		return "sources list must not be empty"
	case service.DuplicateSource:
		return "duplicate source in sources list"
	case service.UnknownSource:
		return "requested source is not registered"
	case service.NoFinder:
		return "sources must include at least one finder source"
	default:
		return "invalid request parameters"
	}
}
