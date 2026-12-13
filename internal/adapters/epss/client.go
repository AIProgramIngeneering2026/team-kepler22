// Package epss реализует HTTP-адаптер к внешнему API FIRST EPSS (порт epss.Client).
package epss

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tool"
	epsstool "github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/epss"
)

const (
	// DefaultBaseURL — базовый адрес FIRST EPSS API.
	DefaultBaseURL = "https://api.first.org"
	// DefaultTimeout ограничивает ожидание одного запроса к FIRST EPSS.
	DefaultTimeout = 10 * time.Second
	// batchSize ограничивает число CVE в одном запросе (docs/tool-contract.md).
	batchSize        = 100
	maxResponseBytes = 10 * 1024 * 1024
)

// Config задаёт параметры HTTP-адаптера FIRST EPSS.
type Config struct {
	BaseURL    string
	HTTPClient *http.Client
	Timeout    time.Duration
}

// Client реализует epsstool.Client через HTTP GET /data/v1/epss.
type Client struct {
	baseURL string
	http    *http.Client
	timeout time.Duration
}

var _ epsstool.Client = (*Client)(nil)

// New создаёт HTTP-адаптер FIRST EPSS.
func New(cfg Config) *Client {
	base := strings.TrimRight(cfg.BaseURL, "/")
	if base == "" {
		base = DefaultBaseURL
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{}
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return &Client{baseURL: base, http: hc, timeout: timeout}
}

type apiResponse struct {
	Data []epssItem `json:"data"`
}

type epssItem struct {
	CVE  string `json:"cve"`
	EPSS string `json:"epss"`
}

// Scores запрашивает оценки EPSS пачками по 100 CVE.
func (c *Client) Scores(ctx context.Context, cves []string) (map[string]float64, error) {
	out := make(map[string]float64, len(cves))
	if len(cves) == 0 {
		return out, nil
	}

	for start := 0; start < len(cves); start += batchSize {
		end := start + batchSize
		if end > len(cves) {
			end = len(cves)
		}
		if err := c.fetchBatch(ctx, cves[start:end], out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (c *Client) fetchBatch(ctx context.Context, batch []string, out map[string]float64) error {
	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	endpoint := c.baseURL + "/data/v1/epss?cve=" + url.QueryEscape(strings.Join(batch, ","))
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("%w: %v", tool.ErrSourceUnavailable, err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w: %v", tool.ErrSourceUnavailable, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return fmt.Errorf("%w: %v", tool.ErrSourceUnavailable, err)
	}

	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode >= 500 && resp.StatusCode <= 599):
		return fmt.Errorf("%w: EPSS вернул HTTP %d", tool.ErrSourceUnavailable, resp.StatusCode)
	default:
		return fmt.Errorf("%w: EPSS вернул HTTP %d", tool.ErrBadResponse, resp.StatusCode)
	}

	rawCT := resp.Header.Get("Content-Type")
	mediaType, _, err := mime.ParseMediaType(rawCT)
	if err != nil || mediaType != "application/json" {
		return fmt.Errorf("%w: неожиданный Content-Type %q", tool.ErrBadResponse, rawCT)
	}

	var parsed apiResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return fmt.Errorf("%w: не удалось разобрать JSON EPSS: %v", tool.ErrBadResponse, err)
	}
	if parsed.Data == nil {
		return fmt.Errorf("%w: в ответе EPSS отсутствует поле data", tool.ErrBadResponse)
	}

	for _, item := range parsed.Data {
		if item.CVE == "" || item.EPSS == "" {
			continue
		}
		val, err := strconv.ParseFloat(item.EPSS, 64)
		if err != nil {
			continue
		}
		out[item.CVE] = val
	}
	return nil
}
