// Package osv реализует HTTP-адаптер к внешнему API OSV.dev (порт osv.Client).
package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tool"
	osvtool "github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/osv"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/vuln"
)

const (
	// DefaultBaseURL — боевой адрес OSV.dev. В тестах подменяется на URL fake-сервера.
	DefaultBaseURL = "https://api.osv.dev"
	// maxResponseBytes ограничивает чтение тела ответа внешнего сервиса.
	maxResponseBytes = 10 * 1024 * 1024
)

// Config задаёт параметры HTTP-адаптера OSV.dev.
type Config struct {
	BaseURL    string
	HTTPClient *http.Client
}

// Client реализует osvtool.Client через HTTP POST /v1/querybatch.
type Client struct {
	baseURL string
	http    *http.Client
}

var _ osvtool.Client = (*Client)(nil)

// New создаёт HTTP-адаптер OSV.dev с настраиваемым адресом.
func New(cfg Config) *Client {
	base := strings.TrimRight(cfg.BaseURL, "/")
	if base == "" {
		base = DefaultBaseURL
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{}
	}
	return &Client{baseURL: base, http: hc}
}

type batchRequest struct {
	Queries []queryItem `json:"queries"`
}

type queryItem struct {
	Version string       `json:"version,omitempty"`
	Package queryPackage `json:"package"`
}

type queryPackage struct {
	Name      string `json:"name,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"`
	PURL      string `json:"purl,omitempty"`
}

type batchResponse struct {
	Results []batchResult `json:"results"`
}

type batchResult struct {
	Vulns []osvVuln `json:"vulns"`
}

type osvVuln struct {
	ID            string   `json:"id"`
	Aliases       []string `json:"aliases"`
	CVSS          *float64 `json:"cvss"`
	Malicious     bool     `json:"malicious"`
	FixedVersions []string `json:"fixed_versions"`
}

// Query отправляет компоненты в POST /v1/querybatch и преобразует найденные уязвимости в vuln.Finding.
func (c *Client) Query(ctx context.Context, components []vuln.Component) ([]vuln.Finding, error) {
	if len(components) == 0 {
		return nil, nil
	}

	reqBody, err := marshalBatchRequest(components)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/querybatch", bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", tool.ErrSourceUnavailable, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: %v", tool.ErrSourceUnavailable, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", tool.ErrSourceUnavailable, err)
	}

	if err := validateHTTPResponse(resp); err != nil {
		return nil, err
	}

	findings, err := parseBatchResponse(body, components)
	if err != nil {
		return nil, err
	}
	c.enrichCompactFindings(ctx, findings)
	return findings, nil
}

func validateHTTPResponse(resp *http.Response) error {
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode >= 500 && resp.StatusCode <= 599):
		return fmt.Errorf("%w: OSV вернул HTTP %d", tool.ErrSourceUnavailable, resp.StatusCode)
	default:
		return fmt.Errorf("%w: OSV вернул HTTP %d", tool.ErrBadResponse, resp.StatusCode)
	}

	rawCT := resp.Header.Get("Content-Type")
	mediaType, _, err := mime.ParseMediaType(rawCT)
	if err != nil || mediaType != "application/json" {
		return fmt.Errorf("%w: неожиданный Content-Type %q", tool.ErrBadResponse, rawCT)
	}
	return nil
}

func marshalBatchRequest(components []vuln.Component) ([]byte, error) {
	queries := make([]queryItem, len(components))
	for i, comp := range components {
		if comp.PURL != "" {
			queries[i] = queryItem{Package: queryPackage{PURL: comp.PURL}}
		} else {
			queries[i] = queryItem{
				Version: comp.Version,
				Package: queryPackage{Name: comp.Name, Ecosystem: comp.Ecosystem},
			}
		}
	}
	return json.Marshal(batchRequest{Queries: queries})
}

func parseBatchResponse(body []byte, components []vuln.Component) ([]vuln.Finding, error) {
	var parsed batchResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("%w: не удалось разобрать JSON OSV: %v", tool.ErrBadResponse, err)
	}
	if parsed.Results == nil {
		return nil, fmt.Errorf("%w: в ответе OSV отсутствует поле results", tool.ErrBadResponse)
	}
	if len(parsed.Results) != len(components) {
		return nil, fmt.Errorf("%w: OSV вернул %d результатов вместо %d", tool.ErrBadResponse, len(parsed.Results), len(components))
	}

	var findings []vuln.Finding
	for i, res := range parsed.Results {
		for _, v := range res.Vulns {
			if strings.TrimSpace(v.ID) == "" {
				return nil, fmt.Errorf("%w: в ответе OSV найдена запись без id", tool.ErrBadResponse)
			}
			ids := make([]string, 0, 1+len(v.Aliases))
			ids = append(ids, v.ID)
			ids = append(ids, v.Aliases...)

			cves := extractCVEs(ids)
			findings = append(findings, vuln.Finding{
				IDs:           ids,
				CVEs:          cves,
				Package:       components[i],
				CVSS:          v.CVSS,
				Malicious:     v.Malicious || strings.HasPrefix(v.ID, "MAL-"),
				FixedVersions: append([]string(nil), v.FixedVersions...),
			})
		}
	}
	return findings, nil
}

func extractCVEs(ids []string) []string {
	var cves []string
	seen := make(map[string]bool)
	for _, id := range ids {
		if strings.HasPrefix(id, "CVE-") && !seen[id] {
			seen[id] = true
			cves = append(cves, id)
		}
	}
	return cves
}

type vulnDetails struct {
	Aliases  []string `json:"aliases"`
	Affected []struct {
		Ranges []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

func (c *Client) enrichCompactFindings(ctx context.Context, findings []vuln.Finding) {
	for i := range findings {
		f := &findings[i]
		if len(f.IDs) != 1 || len(f.CVEs) > 0 || len(f.FixedVersions) > 0 {
			continue
		}
		details, ok := c.fetchVulnDetails(ctx, f.IDs[0])
		if !ok {
			continue
		}
		for _, a := range details.Aliases {
			if a != "" && !contains(f.IDs, a) {
				f.IDs = append(f.IDs, a)
			}
		}
		f.CVEs = extractCVEs(f.IDs)
		seenFix := make(map[string]bool)
		for _, aff := range details.Affected {
			for _, rng := range aff.Ranges {
				for _, ev := range rng.Events {
					if ev.Fixed != "" && !seenFix[ev.Fixed] {
						seenFix[ev.Fixed] = true
						f.FixedVersions = append(f.FixedVersions, ev.Fixed)
					}
				}
			}
		}
	}
}

func (c *Client) fetchVulnDetails(ctx context.Context, id string) (vulnDetails, bool) {
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.baseURL+"/v1/vulns/"+url.PathEscape(id), nil)
	if err != nil {
		return vulnDetails{}, false
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return vulnDetails{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return vulnDetails{}, false
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return vulnDetails{}, false
	}
	var details vulnDetails
	if err := json.Unmarshal(body, &details); err != nil {
		return vulnDetails{}, false
	}
	return details, true
}

func contains(list []string, target string) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}