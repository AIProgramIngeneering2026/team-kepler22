package dispatcher_test

import (
	"context"
	"errors"
	"testing"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/dispatcher"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/job"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/registry"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tool"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/vuln"
)

func Test_Dispatcher_Run_WhenToolsSucceedOrFail_SetsExpectedJobStatus(t *testing.T) {
	cases := []struct {
		name        string
		tools       []tool.Tool
		wantStatus  job.Status
		wantErrCode job.ErrorCode
		wantMissing int
	}{
		{
			name:       "all_tools_succeed_gives_done",
			tools:      []tool.Tool{finder("osv", found), marker("kev")},
			wantStatus: job.Done,
		},
		{
			name:        "enricher_unavailable_gives_partial",
			tools:       []tool.Tool{finder("osv", found), failing("kev", tool.Enricher, tool.ErrSourceUnavailable)},
			wantStatus:  job.Partial,
			wantMissing: 1,
		},
		{
			name:        "enricher_bad_response_gives_partial",
			tools:       []tool.Tool{finder("osv", found), failing("epss", tool.Enricher, tool.ErrBadResponse)},
			wantStatus:  job.Partial,
			wantMissing: 1,
		},
		{
			name:        "finder_unavailable_gives_failed",
			tools:       []tool.Tool{failing("osv", tool.Finder, tool.ErrSourceUnavailable), marker("kev")},
			wantStatus:  job.Failed,
			wantErrCode: job.SourceUnavailable,
		},
		{
			name:        "finder_bad_response_gives_failed",
			tools:       []tool.Tool{failing("osv", tool.Finder, tool.ErrBadResponse)},
			wantStatus:  job.Failed,
			wantErrCode: job.BadSourceResponse,
		},
		{
			name:        "unexpected_error_gives_internal_error",
			tools:       []tool.Tool{failing("osv", tool.Finder, errors.New("unexpected bug"))},
			wantStatus:  job.Failed,
			wantErrCode: job.InternalError,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange
			reg, err := registry.New(tc.tools...)
			if err != nil {
				t.Fatalf("registry.New: %v", err)
			}
			j := claimed(t, reg.Names()...)
			disp := dispatcher.New(reg, nil)

			// Act
			runErr := disp.Run(context.Background(), j)

			// Assert
			if runErr != nil {
				t.Fatalf("Run вернул ошибку %v", runErr)
			}
			snap := j.Snapshot()
			if snap.Status != tc.wantStatus {
				t.Fatalf("status=%s, ожидали %s (err=%+v)", snap.Status, tc.wantStatus, snap.Error)
			}
			if tc.wantErrCode != "" && (snap.Error == nil || snap.Error.Code != tc.wantErrCode) {
				t.Fatalf("error=%+v, ожидали код %s", snap.Error, tc.wantErrCode)
			}
			if tc.wantMissing > 0 && (snap.Report == nil || len(snap.Report.MissingSources) != tc.wantMissing) {
				t.Fatalf("missing_sources=%v, ожидали %d", snap.Report, tc.wantMissing)
			}
		})
	}
}

func Test_Dispatcher_Run_WhenEnricherPanics_FailsWithInternalError(t *testing.T) {
	// Arrange
	panicEnricher := fakeTool{
		name: "kev",
		role: tool.Enricher,
		run: func(context.Context, tool.Input) (tool.Result, error) {
			panic("nil map write")
		},
	}
	reg, _ := registry.New(finder("osv", found), panicEnricher)
	j := claimed(t, "osv", "kev")
	disp := dispatcher.New(reg, nil)

	// Act
	_ = disp.Run(context.Background(), j)

	// Assert
	snap := j.Snapshot()
	if snap.Status != job.Failed || snap.Error == nil || snap.Error.Code != job.InternalError || snap.Error.Source != "kev" {
		t.Fatalf("ожидали failed(internal_error, kev), получили status=%s err=%+v", snap.Status, snap.Error)
	}
}

func Test_Dispatcher_Run_WhenFindingsProduced_SetsPriorityLevelAndReason(t *testing.T) {
	// Arrange
	reg, _ := registry.New(finder("osv", vuln.Finding{IDs: []string{"CVE-2021-44228"}, CVEs: []string{"CVE-2021-44228"}}), marker("kev"))
	j := claimed(t, "osv", "kev")
	disp := dispatcher.New(reg, nil)

	// Act
	_ = disp.Run(context.Background(), j)

	// Assert
	snap := j.Snapshot()
	if snap.Status != job.Done || snap.Report == nil || len(snap.Report.Findings) != 1 {
		t.Fatalf("неожиданный итог: %+v", snap)
	}
	if snap.Report.Findings[0].Level != vuln.LevelUrgent || snap.Report.Findings[0].Reason == "" {
		t.Fatalf("Prioritizer не заполнил уровень/причину: %+v", snap.Report.Findings[0])
	}
}
