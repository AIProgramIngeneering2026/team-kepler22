package kev_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tool"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/kev"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/vuln"
)

type stubKEVClient struct {
	calls int
	cat   kev.Catalog
	err   error
}

func (s *stubKEVClient) Catalog(context.Context) (kev.Catalog, error) {
	s.calls++
	return s.cat, s.err
}

func Test_ToolKEV_Run_WhenFindingsEmpty_DoesNotQueryCatalog(t *testing.T) {
	// Arrange
	client := &stubKEVClient{}
	src := kev.New(client)

	// Act
	res, err := src.Run(context.Background(), tool.Input{})

	// Assert
	if err != nil {
		t.Fatalf("неожиданная ошибка: %v", err)
	}
	if client.calls != 0 || len(res.Findings) != 0 {
		t.Fatalf("ожидали 0 вызовов клиента и 0 находок, получили calls=%d findings=%d", client.calls, len(res.Findings))
	}
}

func Test_ToolKEV_Run_WhenCatalogCachedOrUnavailable_PropagatesDateOrError(t *testing.T) {
	cacheDate := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name         string
		client       *stubKEVClient
		wantInKEV    bool
		wantDataDate *time.Time
		wantErr      error
	}{
		{
			name:         "cve_in_cached_catalog_sets_flag_and_date",
			client:       &stubKEVClient{cat: kev.Catalog{CVEs: map[string]bool{"CVE-2021-44228": true}, DataDate: &cacheDate}},
			wantInKEV:    true,
			wantDataDate: &cacheDate,
		},
		{
			name:    "catalog_unavailable_propagates_error",
			client:  &stubKEVClient{err: tool.ErrSourceUnavailable},
			wantErr: tool.ErrSourceUnavailable,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange
			src := kev.New(tc.client)
			in := tool.Input{Findings: []vuln.Finding{{IDs: []string{"CVE-2021-44228"}, CVEs: []string{"CVE-2021-44228"}}}}

			// Act
			res, err := src.Run(context.Background(), in)

			// Assert
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ожидали %v, получили %v", tc.wantErr, err)
				}
				return
			}
			if err != nil || res.Findings[0].InKEV != tc.wantInKEV {
				t.Fatalf("res=%+v err=%v", res, err)
			}
			if tc.wantDataDate != nil && (res.DataDate == nil || !res.DataDate.Equal(*tc.wantDataDate)) {
				t.Fatalf("DataDate=%v, ожидали %v", res.DataDate, tc.wantDataDate)
			}
		})
	}
}
