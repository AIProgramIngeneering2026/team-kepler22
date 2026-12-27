package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/advice"
)

const maxDecisionBodyBytes = 16 * 1024

type adviceResponse struct {
	JobID    string            `json:"job_id"`
	Proposal *proposalResponse `json:"proposal"`
	Decision *decisionResponse `json:"decision"`
}

type proposalResponse struct {
	ID         string            `json:"id"`
	JobID      string            `json:"job_id"`
	Status     string            `json:"status"`
	Action     string            `json:"action"`
	Reason     string            `json:"reason"`
	Evidence   []advice.Evidence `json:"evidence"`
	Confidence float64           `json:"confidence"`
	CreatedAt  string            `json:"created_at"`
}

type decisionResponse struct {
	ProposalID string `json:"proposal_id"`
	JobID      string `json:"job_id"`
	Decision   string `json:"decision"`
	Comment    string `json:"comment"`
	DecidedAt  string `json:"decided_at"`
}

type decisionRequestPayload struct {
	Decision string `json:"decision"`
	Comment  string `json:"comment"`
}

func (s *Server) routeJobAdvice(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		s.requireAPIKey(s.handleRequestAdvice)(w, r)
	case http.MethodGet:
		s.requireAPIKey(s.handleGetAdvice)(w, r)
	default:
		writeError(w, r, http.StatusMethodNotAllowed, CodeInvalidParams, "method not allowed", "")
	}
}

func (s *Server) routeJobAdviceDecision(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, r, http.StatusMethodNotAllowed, CodeInvalidParams, "method not allowed", "")
		return
	}
	s.requireAPIKey(s.handleDecideAdvice)(w, r)
}

func (s *Server) handleRequestAdvice(w http.ResponseWriter, r *http.Request) {
	reqID := RequestIDFromContext(r.Context())
	id := r.PathValue("id")
	if !isValidUUID(id) {
		writeError(w, r, http.StatusBadRequest, CodeInvalidParams, "job id must be a valid UUID", "id")
		return
	}
	if s.advisor == nil {
		writeError(w, r, http.StatusServiceUnavailable, CodeAdvisorUnavailable, "advisor is not configured", "")
		return
	}

	rec, created, err := s.advisor.RequestAdvice(r.Context(), id, reqID)
	if err != nil {
		s.writeCoreError(w, r, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, toAdviceResponse(rec))
}

func (s *Server) handleGetAdvice(w http.ResponseWriter, r *http.Request) {
	reqID := RequestIDFromContext(r.Context())
	id := r.PathValue("id")
	if !isValidUUID(id) {
		writeError(w, r, http.StatusBadRequest, CodeInvalidParams, "job id must be a valid UUID", "id")
		return
	}
	if s.advisor == nil {
		writeError(w, r, http.StatusServiceUnavailable, CodeAdvisorUnavailable, "advisor is not configured", "")
		return
	}

	rec, err := s.advisor.GetAdvice(r.Context(), id, reqID)
	if err != nil {
		s.writeCoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toAdviceResponse(rec))
}

func (s *Server) handleDecideAdvice(w http.ResponseWriter, r *http.Request) {
	reqID := RequestIDFromContext(r.Context())
	jobID := r.PathValue("id")
	if !isValidUUID(jobID) {
		writeError(w, r, http.StatusBadRequest, CodeInvalidParams, "job id must be a valid UUID", "id")
		return
	}
	proposalID := r.PathValue("proposal_id")
	if !isValidUUID(proposalID) {
		writeError(w, r, http.StatusBadRequest, CodeInvalidParams, "proposal id must be a valid UUID", "proposal_id")
		return
	}
	if s.advisor == nil {
		writeError(w, r, http.StatusServiceUnavailable, CodeAdvisorUnavailable, "advisor is not configured", "")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxDecisionBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, r, http.StatusRequestEntityTooLarge, CodePayloadTooLarge, "request body too large", "")
			return
		}
		writeError(w, r, http.StatusBadRequest, CodeInvalidParams, "failed to read request body", "body")
		return
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		writeError(w, r, http.StatusBadRequest, CodeInvalidParams, "request body must be valid JSON", "body")
		return
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var payload decisionRequestPayload
	if err := dec.Decode(&payload); err != nil {
		writeError(w, r, http.StatusBadRequest, CodeInvalidParams, "invalid decision request body", extractJSONField(err))
		return
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeError(w, r, http.StatusBadRequest, CodeInvalidParams, "unexpected trailing data after JSON body", "body")
		return
	}

	rec, err := s.advisor.Decide(r.Context(), jobID, proposalID, advice.DecisionKind(payload.Decision), payload.Comment, reqID)
	if err != nil {
		s.writeCoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toAdviceResponse(rec))
}

func toAdviceResponse(rec advice.Record) adviceResponse {
	out := adviceResponse{JobID: rec.JobID}
	if rec.Proposal != nil {
		ev := rec.Proposal.Evidence
		if ev == nil {
			ev = []advice.Evidence{}
		}
		out.Proposal = &proposalResponse{
			ID:         rec.Proposal.ID,
			JobID:      rec.Proposal.JobID,
			Status:     string(rec.Proposal.Status),
			Action:     string(rec.Proposal.Action),
			Reason:     rec.Proposal.Reason,
			Evidence:   ev,
			Confidence: rec.Proposal.Confidence,
			CreatedAt:  rec.Proposal.CreatedAt.UTC().Format(time.RFC3339Nano),
		}
	}
	if rec.Decision != nil {
		out.Decision = &decisionResponse{
			ProposalID: rec.Decision.ProposalID,
			JobID:      rec.Decision.JobID,
			Decision:   string(rec.Decision.Decision),
			Comment:    rec.Decision.Comment,
			DecidedAt:  rec.Decision.DecidedAt.UTC().Format(time.RFC3339Nano),
		}
	}
	return out
}
