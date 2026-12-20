package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/job"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/service"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/vuln"
)

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func isValidUUID(id string) bool {
	return uuidRe.MatchString(id)
}

type createJobPayload struct {
	SBOM    json.RawMessage `json:"sbom"`
	Sources []string        `json:"sources"`
}

type cycloneDXSBOM struct {
	BomFormat   string               `json:"bomFormat"`
	SpecVersion string               `json:"specVersion"`
	Components  []cycloneDXComponent `json:"components"`
}

type cycloneDXComponent struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	PURL    string `json:"purl"`
}

type parseError struct {
	field   string
	message string
}

func (e *parseError) Error() string { return e.message }

func parseCreateJobRequest(raw []byte) (service.Request, *parseError) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return service.Request{}, &parseError{field: "body", message: "request body must be valid JSON"}
	}

	// Верхний уровень декодируем строго: неизвестные поля вроде status или report отклоняются (Н41).
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()

	var payload createJobPayload
	if err := dec.Decode(&payload); err != nil {
		return service.Request{}, &parseError{field: extractJSONField(err), message: "invalid JSON request body"}
	}
	// Запрещаем второй JSON-объект в хвосте тела.
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return service.Request{}, &parseError{field: "body", message: "unexpected trailing data after JSON body"}
	}

	sbomTrimmed := bytes.TrimSpace(payload.SBOM)
	if len(sbomTrimmed) == 0 || bytes.Equal(sbomTrimmed, []byte("null")) {
		return service.Request{}, &parseError{field: "sbom", message: "sbom is required"}
	}
	if sbomTrimmed[0] != '{' {
		return service.Request{}, &parseError{field: "sbom", message: "sbom must be a JSON object"}
	}

	// Внутри CycloneDXSbom дополнительные поля разрешены (additionalProperties: true в openapi.yaml).
	var sbom cycloneDXSBOM
	if err := json.Unmarshal(sbomTrimmed, &sbom); err != nil {
		return service.Request{}, &parseError{field: "sbom", message: "invalid CycloneDX SBOM structure"}
	}
	if sbom.BomFormat != "CycloneDX" {
		return service.Request{}, &parseError{field: "sbom.bomFormat", message: "SBOM must be CycloneDX JSON"}
	}
	if strings.TrimSpace(sbom.SpecVersion) == "" {
		return service.Request{}, &parseError{field: "sbom.specVersion", message: "sbom.specVersion is required"}
	}
	if sbom.Components == nil {
		return service.Request{}, &parseError{field: "sbom.components", message: "sbom.components is required"}
	}

	components := make([]vuln.Component, len(sbom.Components))
	for i, c := range sbom.Components {
		components[i] = vuln.Component{
			Name:      c.Name,
			Version:   c.Version,
			Ecosystem: ecosystemFromPURL(c.PURL),
			PURL:      c.PURL,
		}
	}

	return service.Request{
		Components: components,
		Sources:    payload.Sources,
	}, nil
}

func extractJSONField(err error) string {
	msg := err.Error()
	const prefix = "json: unknown field "
	if idx := strings.Index(msg, prefix); idx >= 0 {
		field := strings.Trim(msg[idx+len(prefix):], `"`)
		if field != "" {
			return field
		}
	}
	var ut *json.UnmarshalTypeError
	if errors.As(err, &ut) && ut.Field != "" {
		return ut.Field
	}
	return "body"
}

// ecosystemFromPURL извлекает тип экосистемы из PURL вида "pkg:npm/lodash@4.17.11".
func ecosystemFromPURL(purl string) string {
	if !strings.HasPrefix(purl, "pkg:") {
		return ""
	}
	rest := strings.TrimPrefix(purl, "pkg:")
	if idx := strings.IndexByte(rest, '/'); idx > 0 {
		return rest[:idx]
	}
	return ""
}

// --- DTO ответов строго по docs/api/openapi.yaml ---

type jobResponse struct {
	ID         string          `json:"id"`
	Status     string          `json:"status"`
	CreatedAt  string          `json:"created_at"`
	FinishedAt *string         `json:"finished_at"`
	Sources    []string        `json:"sources"`
	Error      *jobErrResponse `json:"error"`
	Report     *reportResponse `json:"report"`
}

type jobErrResponse struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Source  string `json:"source,omitempty"`
}

type reportResponse struct {
	Findings       []findingResponse `json:"findings"`
	Skipped        []skippedResponse `json:"skipped"`
	MissingSources []string          `json:"missing_sources"`
	DataDates      *dataDatesResp    `json:"data_dates,omitempty"`
}

type dataDatesResp struct {
	KEV string `json:"kev,omitempty"`
}

type findingResponse struct {
	IDs           []string        `json:"ids"`
	CVEs          []string        `json:"cves,omitempty"`
	Package       packageResponse `json:"package"`
	Level         string          `json:"level"`
	Reason        string          `json:"reason"`
	CVSS          *float64        `json:"cvss"`
	EPSS          *float64        `json:"epss"`
	InKEV         bool            `json:"in_kev"`
	Malicious     bool            `json:"malicious"`
	FixedVersions []string        `json:"fixed_versions,omitempty"`
}

type packageResponse struct {
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"`
	PURL      string `json:"purl,omitempty"`
}

type skippedResponse struct {
	Name   string `json:"name"`
	PURL   string `json:"purl,omitempty"`
	Reason string `json:"reason"`
}

type healthResponse struct {
	Status string `json:"status"`
	DB     string `json:"db"`
}

type livenessResponse struct {
	Status string `json:"status"`
}

func toJobResponse(j *job.Job) jobResponse {
	s := j.Snapshot()
	sources := s.Sources
	if sources == nil {
		sources = []string{}
	}
	resp := jobResponse{
		ID:        s.ID,
		Status:    string(s.Status),
		CreatedAt: s.CreatedAt.UTC().Format(time.RFC3339),
		Sources:   sources,
	}
	if s.FinishedAt != nil {
		formatted := s.FinishedAt.UTC().Format(time.RFC3339)
		resp.FinishedAt = &formatted
	}
	if s.Error != nil {
		resp.Error = &jobErrResponse{
			Code:    string(s.Error.Code),
			Message: s.Error.Message,
			Source:  s.Error.Source,
		}
	}
	if s.Report != nil {
		resp.Report = toReportResponse(s.Report)
	}
	return resp
}

func toReportResponse(r *job.Report) *reportResponse {
	findings := make([]findingResponse, 0, len(r.Findings))
	for _, f := range r.Findings {
		ids := f.IDs
		if ids == nil {
			ids = []string{}
		}
		level := string(f.Level)
		if level == "" {
			level = string(vuln.LevelNoData)
		}
		reason := f.Reason
		if reason == "" {
			reason = fmt.Sprintf("уровень %s", level)
		}
		findings = append(findings, findingResponse{
			IDs:  ids,
			CVEs: f.CVEs,
			Package: packageResponse{
				Name:      f.Package.Name,
				Version:   f.Package.Version,
				Ecosystem: f.Package.Ecosystem,
				PURL:      f.Package.PURL,
			},
			Level:         level,
			Reason:        reason,
			CVSS:          f.CVSS,
			EPSS:          f.EPSS,
			InKEV:         f.InKEV,
			Malicious:     f.Malicious,
			FixedVersions: f.FixedVersions,
		})
	}

	skipped := make([]skippedResponse, 0, len(r.Skipped))
	for _, sk := range r.Skipped {
		skipped = append(skipped, skippedResponse{
			Name:   sk.Component.Name,
			PURL:   sk.Component.PURL,
			Reason: string(sk.Reason),
		})
	}

	missing := r.MissingSources
	if missing == nil {
		missing = []string{}
	}

	out := &reportResponse{
		Findings:       findings,
		Skipped:        skipped,
		MissingSources: missing,
	}
	if r.DataDate != nil {
		out.DataDates = &dataDatesResp{
			KEV: r.DataDate.UTC().Format("2006-01-02"),
		}
	}
	return out
}
