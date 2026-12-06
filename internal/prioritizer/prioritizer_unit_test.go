package prioritizer_test

import (
	"testing"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/prioritizer"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/vuln"
)

func Test_Prioritizer_Classify_WhenAtThresholdBoundaries_AssignsExpectedLevel(t *testing.T) {
	cases := []struct {
		name      string
		finding   vuln.Finding
		wantLevel vuln.Level
	}{
		{
			name:      "kev_and_malicious_is_urgent",
			finding:   vuln.Finding{IDs: []string{"CVE-1"}, InKEV: true, Malicious: true},
			wantLevel: vuln.LevelUrgent,
		},
		{
			name:      "epss_exact_0_10_is_soon",
			finding:   vuln.Finding{IDs: []string{"CVE-2"}, EPSS: ptr(0.10)},
			wantLevel: vuln.LevelSoon,
		},
		{
			name:      "epss_just_below_0_10_and_low_cvss_is_later",
			finding:   vuln.Finding{IDs: []string{"CVE-3"}, CVSS: ptr(6.9), EPSS: ptr(0.099)},
			wantLevel: vuln.LevelLater,
		},
		{
			name:      "cvss_9_0_and_epss_0_01_is_soon",
			finding:   vuln.Finding{IDs: []string{"CVE-4"}, CVSS: ptr(9.0), EPSS: ptr(0.01)},
			wantLevel: vuln.LevelSoon,
		},
		{
			name:      "cvss_9_0_and_epss_below_0_01_is_planned",
			finding:   vuln.Finding{IDs: []string{"CVE-5"}, CVSS: ptr(9.0), EPSS: ptr(0.009)},
			wantLevel: vuln.LevelPlanned,
		},
		{
			name:      "cvss_exact_7_0_without_epss_is_planned",
			finding:   vuln.Finding{IDs: []string{"CVE-6"}, CVSS: ptr(7.0)},
			wantLevel: vuln.LevelPlanned,
		},
		{
			name:      "cvss_6_9_without_epss_is_later",
			finding:   vuln.Finding{IDs: []string{"CVE-7"}, CVSS: ptr(6.9)},
			wantLevel: vuln.LevelLater,
		},
		{
			name:      "no_cvss_and_no_epss_is_no_data",
			finding:   vuln.Finding{IDs: []string{"CVE-8"}},
			wantLevel: vuln.LevelNoData,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange
			in := []vuln.Finding{tc.finding}

			// Act
			got := prioritizer.Prioritize(in)

			// Assert
			if len(got) != 1 || got[0].Level != tc.wantLevel || got[0].Reason == "" {
				t.Fatalf("получили (%s, %q), ожидали %s с непустой причиной", got[0].Level, got[0].Reason, tc.wantLevel)
			}
		})
	}
}

func Test_Prioritizer_Sort_WhenSameLevel_OrdersByEPSSThenCVSSThenID(t *testing.T) {
	// Arrange
	in := []vuln.Finding{
		{IDs: []string{"CVE-B"}, CVSS: ptr(8.0), EPSS: ptr(0.05)},
		{IDs: []string{"CVE-A"}, CVSS: ptr(8.0), EPSS: ptr(0.05)},
		{IDs: []string{"CVE-HIGH-CVSS"}, CVSS: ptr(8.8), EPSS: ptr(0.05)},
		{IDs: []string{"CVE-NO-EPSS"}, CVSS: ptr(8.9)},
		{IDs: []string{"CVE-HIGH-EPSS"}, CVSS: ptr(7.1), EPSS: ptr(0.08)},
	}

	// Act
	got := prioritizer.Prioritize(in)

	// Assert
	want := []string{"CVE-HIGH-EPSS", "CVE-HIGH-CVSS", "CVE-A", "CVE-B", "CVE-NO-EPSS"}
	for i, wantID := range want {
		if got[i].IDs[0] != wantID {
			t.Fatalf("позиция %d: получили %s, ожидали %s", i, got[i].IDs[0], wantID)
		}
	}
}
