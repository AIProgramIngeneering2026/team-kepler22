package advice

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tool"
)

// ValidationError объясняет, почему ответ агента был отклонён (без утечки секретов).
type ValidationError struct {
	Reason  string
	Message string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("%s: %s", e.Reason, e.Message)
}

func (e *ValidationError) Unwrap() error { return tool.ErrAdvisorBadResponse }

type rawProposal struct {
	Action     string     `json:"action"`
	Reason     string     `json:"reason"`
	Evidence   []Evidence `json:"evidence"`
	Confidence *float64   `json:"confidence"`
}

// ValidateProposal строго проверяет JSON-ответ агента по контракту п. 8.2-8.3:
// - только разрешённые поля (DisallowUnknownFields отклоняет попытки записать решение или статус Job);
// - action входит в закрытый перечень;
// - reason не пустой;
// - confidence в [0, 1];
// - evidence не пустой, и каждый факт точно совпадает с полем из AdvisorInput.
func ValidateProposal(raw json.RawMessage, in tool.AdvisorInput) (Action, string, []Evidence, float64, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return "", "", nil, 0, &ValidationError{Reason: "invalid_json", Message: "advisor response must be a JSON object"}
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()

	var parsed rawProposal
	if err := dec.Decode(&parsed); err != nil {
		reason := "invalid_json"
		if strings.Contains(err.Error(), "unknown field") {
			reason = "forbidden_field"
		}
		return "", "", nil, 0, &ValidationError{Reason: reason, Message: err.Error()}
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return "", "", nil, 0, &ValidationError{Reason: "invalid_json", Message: "unexpected trailing data in advisor response"}
	}

	action := Action(strings.TrimSpace(parsed.Action))
	if !action.Valid() {
		return "", "", nil, 0, &ValidationError{
			Reason:  "invalid_action",
			Message: fmt.Sprintf("action %q is not in allowed list", parsed.Action),
		}
	}

	reasonText := strings.TrimSpace(parsed.Reason)
	if reasonText == "" {
		return "", "", nil, 0, &ValidationError{Reason: "empty_reason", Message: "reason must not be empty"}
	}

	if parsed.Confidence == nil {
		return "", "", nil, 0, &ValidationError{Reason: "missing_confidence", Message: "confidence is required"}
	}
	conf := *parsed.Confidence
	if math.IsNaN(conf) || math.IsInf(conf, 0) || conf < 0 || conf > 1 {
		return "", "", nil, 0, &ValidationError{
			Reason:  "invalid_confidence",
			Message: fmt.Sprintf("confidence %v must be between 0 and 1", conf),
		}
	}

	if len(parsed.Evidence) == 0 {
		return "", "", nil, 0, &ValidationError{Reason: "empty_evidence", Message: "at least one evidence item is required"}
	}

	allowed := allowedEvidenceValues(in)
	cleaned := make([]Evidence, 0, len(parsed.Evidence))
	for i, ev := range parsed.Evidence {
		field := strings.TrimSpace(ev.Field)
		val := strings.TrimSpace(ev.Value)
		if field == "" || val == "" {
			return "", "", nil, 0, &ValidationError{
				Reason:  "invalid_evidence",
				Message: fmt.Sprintf("evidence[%d] must have non-empty field and value", i),
			}
		}
		if !matchesAllowed(allowed, field, val) {
			return "", "", nil, 0, &ValidationError{
				Reason:  "fabricated_evidence",
				Message: fmt.Sprintf("evidence[%d] (%s=%q) does not match job context", i, field, val),
			}
		}
		cleaned = append(cleaned, Evidence{Field: field, Value: val})
	}

	return action, reasonText, cleaned, conf, nil
}

func allowedEvidenceValues(in tool.AdvisorInput) map[string][]string {
	m := map[string][]string{
		"job_id":         {in.JobID},
		"job_status":     {in.JobStatus},
		"findings_total": {strconv.Itoa(in.FindingsTotal)},
		"urgent_count":   {strconv.Itoa(in.UrgentCount)},
		"soon_count":     {strconv.Itoa(in.SoonCount)},
		"planned_count":  {strconv.Itoa(in.PlannedCount)},
		"later_count":    {strconv.Itoa(in.LaterCount)},
		"no_data_count":  {strconv.Itoa(in.NoDataCount)},
		"skipped_count":  {strconv.Itoa(in.SkippedCount)},
	}
	if in.ErrorCode != "" {
		m["error_code"] = []string{in.ErrorCode}
	}
	if in.ErrorSource != "" {
		m["error_source"] = []string{in.ErrorSource}
	}
	if in.TopCVE != "" {
		m["top_cve"] = []string{in.TopCVE}
	}
	if len(in.MissingSources) > 0 {
		vals := append([]string{strings.Join(in.MissingSources, ",")}, in.MissingSources...)
		m["missing_sources"] = vals
	}
	return m
}

func matchesAllowed(allowed map[string][]string, field, val string) bool {
	vals, ok := allowed[field]
	if !ok {
		return false
	}
	for _, v := range vals {
		if v == val {
			return true
		}
	}
	return false
}
