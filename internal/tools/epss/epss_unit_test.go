package epss_test

import (
	"context"
	"testing"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tool"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/epss"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/vuln"
)

type mapEPSSClient map[string]float64

func (m mapEPSSClient) Scores(_ context.Context, _ []string) (map[string]float64, error) {
	return m, nil
}

func Test_ToolEPSS_Run_WhenScoresAtBoundariesOrMultipleCVEs_AppliesValidMax(t *testing.T) {
	cases := []struct {
		name      string
		cves      []string
		scores    map[string]float64
		wantNil   bool
		wantScore float64
	}{
		{
			name:      "exact_zero_is_valid",
			cves:      []string{"CVE-1"},
			scores:    map[string]float64{"CVE-1": 0.0},
			wantScore: 0.0,
		},
		{
			name:      "exact_one_is_valid",
			cves:      []string{"CVE-1"},
			scores:    map[string]float64{"CVE-1": 1.0},
			wantScore: 1.0,
		},
		{
			name:    "negative_and_above_one_ignored",
			cves:    []string{"CVE-1", "CVE-2"},
			scores:  map[string]float64{"CVE-1": -0.01, "CVE-2": 1.01},
			wantNil: true,
		},
		{
			name:      "multiple_cves_picks_maximum_valid",
			cves:      []string{"CVE-1", "CVE-2", "CVE-3"},
			scores:    map[string]float64{"CVE-1": 0.12, "CVE-2": 0.87, "CVE-3": 1.5},
			wantScore: 0.87,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange
			src := epss.New(mapEPSSClient(tc.scores))
			in := tool.Input{Findings: []vuln.Finding{{IDs: tc.cves, CVEs: tc.cves}}}

			// Act
			res, err := src.Run(context.Background(), in)

			// Assert
			if err != nil {
				t.Fatalf("неожиданная ошибка: %v", err)
			}
			got := res.Findings[0].EPSS
			if tc.wantNil {
				if got != nil {
					t.Fatalf("ожидали nil, получили %v", *got)
				}
				return
			}
			if got == nil || *got != tc.wantScore {
				t.Fatalf("получили %v, ожидали %v", got, tc.wantScore)
			}
		})
	}
}
