package advice_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/advice"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/job"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tool"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/advisor"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/vuln"
)

func TestBuildInput_AllowListExcludesPackageSecrets(t *testing.T) {
	j, err := job.New("11111111-1111-4111-8111-111111111111", []string{"osv", "kev"}, []vuln.Component{
		{Name: "SECRET-INTERNAL-PKG-999", Version: "1.0.0", PURL: "pkg:npm/secret-internal-pkg@1.0.0"},
	})
	if err != nil {
		t.Fatalf("job.New: %v", err)
	}
	_ = j.Start()
	_ = j.Finish(job.Report{
		Findings: []vuln.Finding{
			{IDs: []string{"CVE-2021-44228"}, CVEs: []string{"CVE-2021-44228"}, Level: vuln.LevelUrgent},
			{IDs: []string{"CVE-2022-0001"}, CVEs: []string{"CVE-2022-0001"}, Level: vuln.LevelSoon},
			{IDs: []string{"CVE-2022-0002"}, Level: vuln.LevelPlanned},
			{IDs: []string{"CVE-2022-0003"}, Level: vuln.LevelLater},
			{IDs: []string{"CVE-2022-0004"}, Level: vuln.LevelNoData},
		},
		MissingSources: []string{"epss"},
		Skipped:        []vuln.Skipped{{Component: vuln.Component{Name: "SECRET-SKIPPED"}, Reason: vuln.NoVersion}},
	})

	in := advice.BuildInput(j.Snapshot())
	raw, _ := json.Marshal(in)
	if strings.Contains(string(raw), "SECRET-INTERNAL-PKG-999") || strings.Contains(string(raw), "SECRET-SKIPPED") {
		t.Fatalf("имена пользовательских пакетов не должны попадать в AdvisorInput: %s", raw)
	}
	if in.JobStatus != "partial" || in.UrgentCount != 1 || in.SoonCount != 1 || in.PlannedCount != 1 ||
		in.LaterCount != 1 || in.NoDataCount != 1 || in.TopCVE != "CVE-2021-44228" || in.SkippedCount != 1 {
		t.Fatalf("неожиданная сводка BuildInput: %+v", in)
	}
}

func TestValidateProposal_Table(t *testing.T) {
	in := tool.AdvisorInput{
		JobID:         "11111111-1111-4111-8111-111111111111",
		JobStatus:     "failed",
		ErrorCode:     "source_unavailable",
		ErrorSource:   "osv",
		FindingsTotal: 0,
	}

	cases := []struct {
		name       string
		raw        string
		wantReason string
	}{
		{
			name: "valid_with_confidence_1",
			raw:  `{"action":"check_external_source","reason":"Проверьте OSV","evidence":[{"field":"error_code","value":"source_unavailable"}],"confidence":1.0}`,
		},
		{
			name:       "forbidden_action",
			raw:        `{"action":"auto_restart_job","reason":"Перезапустить","evidence":[{"field":"error_code","value":"source_unavailable"}],"confidence":0.8}`,
			wantReason: "invalid_action",
		},
		{
			name:       "confidence_above_1",
			raw:        `{"action":"check_external_source","reason":"Проверьте OSV","evidence":[{"field":"error_code","value":"source_unavailable"}],"confidence":1.2}`,
			wantReason: "invalid_confidence",
		},
		{
			name:       "confidence_negative",
			raw:        `{"action":"check_external_source","reason":"Проверьте OSV","evidence":[{"field":"error_code","value":"source_unavailable"}],"confidence":-0.1}`,
			wantReason: "invalid_confidence",
		},
		{
			name:       "fabricated_evidence_value",
			raw:        `{"action":"check_external_source","reason":"Проверьте OSV","evidence":[{"field":"error_code","value":"invented_code"}],"confidence":0.7}`,
			wantReason: "fabricated_evidence",
		},
		{
			name:       "fabricated_evidence_field",
			raw:        `{"action":"check_external_source","reason":"Проверьте OSV","evidence":[{"field":"api_key","value":"secret"}],"confidence":0.7}`,
			wantReason: "fabricated_evidence",
		},
		{
			name:       "empty_evidence",
			raw:        `{"action":"check_external_source","reason":"Проверьте OSV","evidence":[],"confidence":0.7}`,
			wantReason: "empty_evidence",
		},
		{
			name:       "empty_reason",
			raw:        `{"action":"check_external_source","reason":"   ","evidence":[{"field":"error_code","value":"source_unavailable"}],"confidence":0.7}`,
			wantReason: "empty_reason",
		},
		{
			name:       "extra_operator_decision_field",
			raw:        `{"action":"check_external_source","reason":"Проверьте OSV","evidence":[{"field":"error_code","value":"source_unavailable"}],"confidence":0.9,"decision":"accepted"}`,
			wantReason: "forbidden_field",
		},
		{
			name:       "extra_job_status_override_field",
			raw:        `{"action":"check_external_source","reason":"Проверьте OSV","evidence":[{"field":"error_code","value":"source_unavailable"}],"confidence":0.9,"job_status":"done"}`,
			wantReason: "forbidden_field",
		},
		{
			name:       "invalid_json",
			raw:        `not-json`,
			wantReason: "invalid_json",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, _, err := advice.ValidateProposal(json.RawMessage(tc.raw), in)
			if tc.wantReason == "" {
				if err != nil {
					t.Fatalf("ожидали валидный ответ, получили ошибку: %v", err)
				}
				return
			}
			if !errors.Is(err, tool.ErrAdvisorBadResponse) {
				t.Fatalf("ожидали ErrAdvisorBadResponse, получили: %v", err)
			}
			var ve *advice.ValidationError
			if !errors.As(err, &ve) || ve.Reason != tc.wantReason {
				t.Fatalf("ожидали ValidationError.Reason=%q, получили: %v", tc.wantReason, err)
			}
		})
	}
}

func TestMockAdvisor_CoversAllBranchesAndValidates(t *testing.T) {
	mock := advisor.NewMock()
	if mock.Name() == "" || mock.Description() == "" {
		t.Fatal("у mock-агента должны быть имя и описание")
	}

	inputs := []struct {
		name       string
		in         tool.AdvisorInput
		wantAction advice.Action
	}{
		{
			name:       "failed_source_unavailable",
			in:         tool.AdvisorInput{JobID: "j1", JobStatus: "failed", ErrorCode: "source_unavailable", ErrorSource: "osv"},
			wantAction: advice.ActionCheckExternalSource,
		},
		{
			name:       "failed_interrupted",
			in:         tool.AdvisorInput{JobID: "j2", JobStatus: "failed", ErrorCode: "interrupted"},
			wantAction: advice.ActionManualTriage,
		},
		{
			name:       "done_urgent",
			in:         tool.AdvisorInput{JobID: "j3", JobStatus: "done", FindingsTotal: 2, UrgentCount: 1, TopCVE: "CVE-2021-44228"},
			wantAction: advice.ActionEscalateUrgentPatch,
		},
		{
			name:       "partial_missing_sources",
			in:         tool.AdvisorInput{JobID: "j4", JobStatus: "partial", MissingSources: []string{"kev", "epss"}},
			wantAction: advice.ActionCheckExternalSource,
		},
		{
			name:       "done_soon",
			in:         tool.AdvisorInput{JobID: "j5", JobStatus: "done", FindingsTotal: 3, SoonCount: 2},
			wantAction: advice.ActionScheduleRemediation,
		},
		{
			name:       "done_no_data",
			in:         tool.AdvisorInput{JobID: "j6", JobStatus: "done", FindingsTotal: 1, NoDataCount: 1},
			wantAction: advice.ActionManualTriage,
		},
		{
			name:       "done_clean",
			in:         tool.AdvisorInput{JobID: "j7", JobStatus: "done", FindingsTotal: 0},
			wantAction: advice.ActionVerifyCleanResult,
		},
	}

	for _, tc := range inputs {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := mock.Advise(context.Background(), tc.in)
			if err != nil {
				t.Fatalf("Advise: %v", err)
			}
			action, _, _, _, err := advice.ValidateProposal(raw, tc.in)
			if err != nil {
				t.Fatalf("ответ mock не прошёл ValidateProposal: %v (raw=%s)", err, raw)
			}
			if action != tc.wantAction {
				t.Fatalf("action=%s, ожидали %s", action, tc.wantAction)
			}
		})
	}
}
