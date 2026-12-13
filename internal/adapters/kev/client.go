// Package kev реализует HTTP-адаптер к каталогу CISA KEV (порт kev.Client).
package kev

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tool"
	kevtool "github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/kev"
)

const (
	// DefaultURL — официальный JSON-каталог CISA Known Exploited Vulnerabilities.
	DefaultURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	// DefaultTimeout ограничивает ожидание ответа от CISA KEV.
	DefaultTimeout = 10 * time.Second
	// DefaultCacheTTL — срок свежести кэша каталога KEV.
	DefaultCacheTTL = 24 * time.Hour
	// maxStaleAge — допустимый возраст кэша при временной недоступности CISA (docs/tool-contract.md).
	maxStaleAge      = 7 * 24 * time.Hour
	maxResponseBytes = 20 * 1024 * 1024
)

// Config задаёт параметры HTTP-адаптера CISA KEV.
type Config struct {
	URL        string
	HTTPClient *http.Client
	Timeout    time.Duration
	CacheTTL   time.Duration
}

// Client реализует kevtool.Client с кэшированием каталога.
type Client struct {
	url      string
	http     *http.Client
	timeout  time.Duration
	cacheTTL time.Duration
	now      func() time.Time

	mu        sync.Mutex
	cached    kevtool.Catalog
	cachedAt  time.Time
	hasCached bool
}

var _ kevtool.Client = (*Client)(nil)

// New создаёт HTTP-адаптер CISA KEV.
func New(cfg Config) *Client {
	u := strings.TrimSpace(cfg.URL)
	if u == "" {
		u = DefaultURL
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{}
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	cacheTTL := cfg.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = DefaultCacheTTL
	}
	return &Client{
		url:      u,
		http:     hc,
		timeout:  timeout,
		cacheTTL: cacheTTL,
		now:      func() time.Time { return time.Now().UTC() },
	}
}

type feedResponse struct {
	Vulnerabilities []feedVuln `json:"vulnerabilities"`
}

type feedVuln struct {
	CVEID string `json:"cveID"`
}

// Catalog возвращает каталог атакуемых CVE из свежего кэша или по HTTP от CISA KEV.
func (c *Client) Catalog(ctx context.Context) (kevtool.Catalog, error) {
	now := c.now()
	c.mu.Lock()
	if c.hasCached && now.Sub(c.cachedAt) < c.cacheTTL {
		cat := cloneCatalog(c.cached)
		c.mu.Unlock()
		return cat, nil
	}
	c.mu.Unlock()

	cat, err := c.fetch(ctx, now)
	if err == nil {
		c.mu.Lock()
		c.cached = cloneCatalog(cat)
		c.cachedAt = now
		c.hasCached = true
		c.mu.Unlock()
		return cat, nil
	}

	if ctx.Err() != nil {
		return kevtool.Catalog{}, ctx.Err()
	}

	// При недоступности источника используем кэш не старше 7 дней с датой DataDate.
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hasCached && now.Sub(c.cachedAt) <= maxStaleAge {
		stale := cloneCatalog(c.cached)
		d := c.cachedAt
		stale.DataDate = &d
		return stale, nil
	}
	return kevtool.Catalog{}, err
}

func (c *Client) fetch(ctx context.Context, now time.Time) (kevtool.Catalog, error) {
	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.url, nil)
	if err != nil {
		return kevtool.Catalog{}, fmt.Errorf("%w: %v", tool.ErrSourceUnavailable, err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return kevtool.Catalog{}, ctx.Err()
		}
		return kevtool.Catalog{}, fmt.Errorf("%w: %v", tool.ErrSourceUnavailable, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return kevtool.Catalog{}, fmt.Errorf("%w: %v", tool.ErrSourceUnavailable, err)
	}

	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode >= 500 && resp.StatusCode <= 599):
		return kevtool.Catalog{}, fmt.Errorf("%w: KEV вернул HTTP %d", tool.ErrSourceUnavailable, resp.StatusCode)
	default:
		return kevtool.Catalog{}, fmt.Errorf("%w: KEV вернул HTTP %d", tool.ErrBadResponse, resp.StatusCode)
	}

	rawCT := resp.Header.Get("Content-Type")
	mediaType, _, err := mime.ParseMediaType(rawCT)
	if err != nil || mediaType != "application/json" {
		return kevtool.Catalog{}, fmt.Errorf("%w: неожиданный Content-Type %q", tool.ErrBadResponse, rawCT)
	}

	var parsed feedResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return kevtool.Catalog{}, fmt.Errorf("%w: не удалось разобрать JSON KEV: %v", tool.ErrBadResponse, err)
	}
	if parsed.Vulnerabilities == nil {
		return kevtool.Catalog{}, fmt.Errorf("%w: в ответе KEV отсутствует поле vulnerabilities", tool.ErrBadResponse)
	}

	set := make(map[string]bool, len(parsed.Vulnerabilities))
	for _, v := range parsed.Vulnerabilities {
		if id := strings.TrimSpace(v.CVEID); id != "" {
			set[id] = true
		}
	}
	d := now
	return kevtool.Catalog{CVEs: set, DataDate: &d}, nil
}

func cloneCatalog(src kevtool.Catalog) kevtool.Catalog {
	cp := make(map[string]bool, len(src.CVEs))
	for k, v := range src.CVEs {
		cp[k] = v
	}
	var dateCopy *time.Time
	if src.DataDate != nil {
		d := *src.DataDate
		dateCopy = &d
	}
	return kevtool.Catalog{CVEs: cp, DataDate: dateCopy}
}
