// Package osv реализует HTTP-адаптер к внешнему API OSV.dev (порт osv.Client).
package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	// DefaultAttemptTimeout ограничивает ожидание одной HTTP-попытки (docs/tool-contract.md).
	DefaultAttemptTimeout = 10 * time.Second
	// DefaultTotalTimeout ограничивает общее время выполнения операции с учётом повторов.
	DefaultTotalTimeout = 35 * time.Second
	// DefaultMaxRetries задаёт число повторов после первой неудачной попытки.
	DefaultMaxRetries = 3
	// maxResponseBytes ограничивает чтение тела ответа внешнего сервиса.
	maxResponseBytes = 10 * 1024 * 1024
)

// Config задаёт параметры HTTP-адаптера OSV.dev.
type Config struct {
	BaseURL        string
	HTTPClient     *http.Client
	AttemptTimeout time.Duration
	TotalTimeout   time.Duration
	// MaxRetries задаёт число повторов (0 означает значение по умолчанию 3; отрицательное отключает повторы).
	MaxRetries int
	Backoff    []time.Duration
}

// Client реализует osvtool.Client через HTTP POST /v1/querybatch.
type Client struct {
	baseURL        string
	http           *http.Client
	attemptTimeout time.Duration
	totalTimeout   time.Duration
	maxRetries     int
	backoff        []time.Duration
}

var _ osvtool.Client = (*Client)(nil)

// New создаёт HTTP-адаптер OSV.dev с настраиваемым адресом, таймаутами и политикой повторов.
func New(cfg Config) *Client {
	base := strings.TrimRight(cfg.BaseURL, "/")
	if base == "" {
		base = DefaultBaseURL
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{}
	}
	attemptTimeout := cfg.AttemptTimeout
	if attemptTimeout <= 0 {
		attemptTimeout = DefaultAttemptTimeout
	}
	totalTimeout := cfg.TotalTimeout
	if totalTimeout <= 0 {
		totalTimeout = DefaultTotalTimeout
	}
	maxRetries := cfg.MaxRetries
	if maxRetries == 0 {
		maxRetries = DefaultMaxRetries
	} else if maxRetries < 0 {
		maxRetries = 0
	}
	backoff := cfg.Backoff
	if len(backoff) == 0 {
		backoff = []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second}
	}
	return &Client{
		baseURL:        base,
		http:           hc,
		attemptTimeout: attemptTimeout,
		totalTimeout:   totalTimeout,
		maxRetries:     maxRetries,
		backoff:        append([]time.Duration(nil), backoff...),
	}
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

// Query отправляет компоненты в POST /v1/querybatch с общим пределом ожидания,
// таймаутом каждой попытки и ограниченными повторами при временных сбоях.
func (c *Client) Query(ctx context.Context, components []vuln.Component) ([]vuln.Finding, error) {
	if len(components) == 0 {
		return nil, nil
	}

	reqBody, err := marshalBatchRequest(components)
	if err != nil {
		return nil, err
	}

	totalCtx, cancelTotal := context.WithTimeout(ctx, c.totalTimeout)
	defer cancelTotal()

	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if totalCtx.Err() != nil {
			return nil, wrapTotalTimeout(ctx, lastErr)
		}

		findings, retryable, err := c.doAttempt(totalCtx, ctx, reqBody, components)
		if err == nil {
			return findings, nil
		}
		if !retryable {
			return nil, err
		}
		lastErr = err

		if attempt == c.maxRetries {
			break
		}
		if waitErr := waitBackoff(ctx, totalCtx, c.backoffFor(attempt)); waitErr != nil {
			return nil, wrapTotalTimeout(ctx, lastErr)
		}
	}

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, lastErr
}

func (c *Client) doAttempt(totalCtx, parentCtx context.Context, reqBody []byte, components []vuln.Component) (findings []vuln.Finding, retryable bool, err error) {
	attemptCtx, cancelAttempt := context.WithTimeout(totalCtx, c.attemptTimeout)
	defer cancelAttempt()

	req, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, c.baseURL+"/v1/querybatch", bytes.NewReader(reqBody))
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", tool.ErrSourceUnavailable, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		if parentCtx.Err() != nil {
			return nil, false, parentCtx.Err()
		}
		// Таймаут попытки или сетевой сбой считаются временной ошибкой и допускают повтор.
		return nil, true, fmt.Errorf("%w: %v", tool.ErrSourceUnavailable, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		if parentCtx.Err() != nil {
			return nil, false, parentCtx.Err()
		}
		return nil, true, fmt.Errorf("%w: %v", tool.ErrSourceUnavailable, err)
	}

	retryable, err = validateHTTPResponse(resp)
	if err != nil {
		return nil, retryable, err
	}

	findings, err = parseBatchResponse(body, components)
	if err != nil {
		return nil, false, err
	}
	c.enrichCompactFindings(totalCtx, findings)
	return findings, false, nil
}

func (c *Client) backoffFor(attempt int) time.Duration {
	if attempt < len(c.backoff) {
		return c.backoff[attempt]
	}
	return c.backoff[len(c.backoff)-1]
}

func waitBackoff(parentCtx, totalCtx context.Context, d time.Duration) error {
	if d <= 0 {
		return totalCtx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-parentCtx.Done():
		return parentCtx.Err()
	case <-totalCtx.Done():
		return totalCtx.Err()
	}
}

func wrapTotalTimeout(parentCtx context.Context, lastErr error) error {
	if parentCtx.Err() != nil {
		return parentCtx.Err()
	}
	if lastErr != nil && errors.Is(lastErr, tool.ErrSourceUnavailable) {
		return lastErr
	}
	return fmt.Errorf("%w: превышено общее время ожидания OSV", tool.ErrSourceUnavailable)
}

func validateHTTPResponse(resp *http.Response) (retryable bool, err error) {
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode >= 500 && resp.StatusCode <= 599):
		return true, fmt.Errorf("%w: OSV вернул HTTP %d", tool.ErrSourceUnavailable, resp.StatusCode)
	default:
		return false, fmt.Errorf("%w: OSV вернул HTTP %d", tool.ErrBadResponse, resp.StatusCode)
	}

	rawCT := resp.Header.Get("Content-Type")
	mediaType, _, err := mime.ParseMediaType(rawCT)
	if err != nil || mediaType != "application/json" {
		return false, fmt.Errorf("%w: неожиданный Content-Type %q", tool.ErrBadResponse, rawCT)
	}
	return false, nil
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

// enrichCompactFindings добирает aliases (CVE) и fixed_versions из GET /v1/vulns/{id},
// когда /v1/querybatch вернул только идентификаторы (поведение реального api.osv.dev).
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
	reqCtx, cancel := context.WithTimeout(ctx, c.attemptTimeout)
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
