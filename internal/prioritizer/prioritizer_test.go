package prioritizer_test

import (
	"testing"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/prioritizer"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/vuln"
)

func ptr(v float64) *float64 { return &v }

func TestPrioritizeLevelsAndOrder(t *testing.T) {
	input := []vuln.Finding{
		{IDs: []string{"F-nodata"}},
		{IDs: []string{"F-later"}, CVSS: ptr(5.0), EPSS: ptr(0.005)},
		{IDs: []string{"F-planned"}, CVSS: ptr(7.5), EPSS: ptr(0.02)},
		{IDs: []string{"F-soon-cvss"}, CVSS: ptr(9.8), EPSS: ptr(0.02)},
		{IDs: []string{"F-soon-epss"}, CVSS: ptr(6.0), EPSS: ptr(0.25)},
		{IDs: []string{"F-kev"}, CVSS: ptr(7.0), EPSS: ptr(0.05), InKEV: true},
		{IDs: []string{"F-mal"}, Malicious: true},
	}

	got := prioritizer.Prioritize(input)
	wantOrder := []struct {
		id    string
		level vuln.Level
	}{
		{"F-kev", vuln.LevelUrgent},
		{"F-mal", vuln.LevelUrgent},
		{"F-soon-epss", vuln.LevelSoon},
		{"F-soon-cvss", vuln.LevelSoon},
		{"F-planned", vuln.LevelPlanned},
		{"F-later", vuln.LevelLater},
		{"F-nodata", vuln.LevelNoData},
	}

	if len(got) != len(wantOrder) {
		t.Fatalf("ожидали %d находок, получили %d", len(wantOrder), len(got))
	}
	for i, w := range wantOrder {
		if got[i].IDs[0] != w.id || got[i].Level != w.level || got[i].Reason == "" {
			t.Errorf("[%d] получили (%s, %s, %q), ожидали (%s, %s)",
				i, got[i].IDs[0], got[i].Level, got[i].Reason, w.id, w.level)
		}
	}
}
