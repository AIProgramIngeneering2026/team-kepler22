// Package prioritizer распределяет находки по уровням приоритета и сортирует их
// по реальной опасности (README.md, docs/api/openapi.yaml).
package prioritizer

import (
	"fmt"
	"sort"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/vuln"
)

var levelOrder = map[vuln.Level]int{
	vuln.LevelUrgent:  0,
	vuln.LevelSoon:    1,
	vuln.LevelPlanned: 2,
	vuln.LevelLater:   3,
	vuln.LevelNoData:  4,
}

// Prioritize выставляет каждой находке уровень и причину, затем сортирует список:
// по уровню, внутри уровня по EPSS (по убыванию) и CVSS (по убыванию).
func Prioritize(findings []vuln.Finding) []vuln.Finding {
	out := vuln.CloneAll(findings)
	for i := range out {
		out[i].Level, out[i].Reason = classify(out[i])
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := rank(a.Level), rank(b.Level); ra != rb {
			return ra < rb
		}
		if c := cmpOptDesc(a.EPSS, b.EPSS); c != 0 {
			return c < 0
		}
		if c := cmpOptDesc(a.CVSS, b.CVSS); c != 0 {
			return c < 0
		}
		return firstID(a) < firstID(b)
	})
	return out
}

func classify(f vuln.Finding) (vuln.Level, string) {
	switch {
	case f.InKEV && f.Malicious:
		return vuln.LevelUrgent, "есть в KEV и вредоносный пакет"
	case f.InKEV:
		return vuln.LevelUrgent, "есть в KEV"
	case f.Malicious:
		return vuln.LevelUrgent, "вредоносный пакет"
	case f.EPSS != nil && *f.EPSS >= 0.10:
		return vuln.LevelSoon, fmt.Sprintf("высокий EPSS %.1f%%", *f.EPSS*100)
	case f.CVSS != nil && *f.CVSS >= 9.0 && f.EPSS != nil && *f.EPSS >= 0.01:
		return vuln.LevelSoon, fmt.Sprintf("CVSS %.1f при EPSS %.1f%%", *f.CVSS, *f.EPSS*100)
	case f.CVSS != nil && *f.CVSS >= 7.0:
		return vuln.LevelPlanned, fmt.Sprintf("CVSS %.1f", *f.CVSS)
	case f.CVSS == nil && f.EPSS == nil:
		return vuln.LevelNoData, "нет оценок CVSS и EPSS"
	default:
		return vuln.LevelLater, "низкий риск по EPSS и CVSS"
	}
}

func rank(l vuln.Level) int {
	if r, ok := levelOrder[l]; ok {
		return r
	}
	return len(levelOrder)
}

func cmpOptDesc(a, b *float64) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return 1
	case b == nil:
		return -1
	case *a > *b:
		return -1
	case *a < *b:
		return 1
	default:
		return 0
	}
}

func firstID(f vuln.Finding) string {
	if len(f.IDs) == 0 {
		return ""
	}
	return f.IDs[0]
}
