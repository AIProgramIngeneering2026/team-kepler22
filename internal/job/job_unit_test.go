package job_test

import (
	"errors"
	"testing"
	"time"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/job"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/vuln"
)

func Test_Job_Transition_WhenAllowedOrForbidden_MatchesStateMachine(t *testing.T) {
	cases := []struct {
		name        string
		from        job.Status
		to          job.Status
		wantAllowed bool
	}{
		{name: "created_to_running_allowed", from: job.Created, to: job.Running, wantAllowed: true},
		{name: "created_to_cancelled_allowed", from: job.Created, to: job.Cancelled, wantAllowed: true},
		{name: "created_to_done_forbidden", from: job.Created, to: job.Done, wantAllowed: false},
		{name: "created_to_failed_forbidden", from: job.Created, to: job.Failed, wantAllowed: false},
		{name: "running_to_done_allowed", from: job.Running, to: job.Done, wantAllowed: true},
		{name: "running_to_partial_allowed", from: job.Running, to: job.Partial, wantAllowed: true},
		{name: "running_to_failed_allowed", from: job.Running, to: job.Failed, wantAllowed: true},
		{name: "running_to_cancelled_allowed", from: job.Running, to: job.Cancelled, wantAllowed: true},
		{name: "done_to_running_forbidden", from: job.Done, to: job.Running, wantAllowed: false},
		{name: "done_to_cancelled_forbidden", from: job.Done, to: job.Cancelled, wantAllowed: false},
		{name: "partial_to_done_forbidden", from: job.Partial, to: job.Done, wantAllowed: false},
		{name: "failed_to_done_forbidden", from: job.Failed, to: job.Done, wantAllowed: false},
		{name: "cancelled_to_running_forbidden", from: job.Cancelled, to: job.Running, wantAllowed: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange
			j := jobIn(t, tc.from)

			// Act
			err := try(j, tc.to)

			// Assert
			if tc.wantAllowed {
				if err != nil {
					t.Fatalf("ожидали успешный переход %s -> %s, получили %v", tc.from, tc.to, err)
				}
				if j.Status() != tc.to {
					t.Fatalf("статус = %s, ожидали %s", j.Status(), tc.to)
				}
				return
			}
			if !errors.Is(err, job.ErrInvalidTransition) {
				t.Fatalf("ожидали ErrInvalidTransition, получили %v", err)
			}
			if j.Status() != tc.from {
				t.Fatalf("статус изменился с %s на %s при запрещённом переходе", tc.from, j.Status())
			}
		})
	}
}

func Test_Job_FinishedAt_WhenTerminalOrActive_MatchesStatus(t *testing.T) {
	cases := []struct {
		name           string
		status         job.Status
		wantFinishedAt bool
	}{
		{name: "created_has_nil_finished_at", status: job.Created, wantFinishedAt: false},
		{name: "running_has_nil_finished_at", status: job.Running, wantFinishedAt: false},
		{name: "done_sets_finished_at", status: job.Done, wantFinishedAt: true},
		{name: "partial_sets_finished_at", status: job.Partial, wantFinishedAt: true},
		{name: "failed_sets_finished_at", status: job.Failed, wantFinishedAt: true},
		{name: "cancelled_sets_finished_at", status: job.Cancelled, wantFinishedAt: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange
			j := jobIn(t, tc.status)

			// Act
			snap := j.Snapshot()

			// Assert
			hasFinished := snap.FinishedAt != nil
			if hasFinished != tc.wantFinishedAt {
				t.Fatalf("status=%s: FinishedAt!=nil (%v), ожидали %v", tc.status, hasFinished, tc.wantFinishedAt)
			}
		})
	}
}

func Test_Job_Restore_WhenSnapshotInconsistent_ReturnsErrInvalidJob(t *testing.T) {
	now := time.Now().UTC()
	baseComps := []vuln.Component{{Name: "lodash", Version: "4.17.20"}}
	cases := []struct {
		name string
		snap job.Snapshot
	}{
		{
			name: "created_with_finished_at",
			snap: job.Snapshot{ID: "id-1", Sources: []string{"osv"}, Components: baseComps, Status: job.Created, FinishedAt: &now},
		},
		{
			name: "running_with_finished_at",
			snap: job.Snapshot{ID: "id-1", Sources: []string{"osv"}, Components: baseComps, Status: job.Running, FinishedAt: &now},
		},
		{
			name: "done_with_missing_sources",
			snap: job.Snapshot{ID: "id-1", Sources: []string{"osv"}, Components: baseComps, Status: job.Done, Report: &job.Report{MissingSources: []string{"kev"}}},
		},
		{
			name: "cancelled_with_error",
			snap: job.Snapshot{ID: "id-1", Sources: []string{"osv"}, Components: baseComps, Status: job.Cancelled, Error: &job.Error{Code: job.Interrupted}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange: снимок задан в tc.snap.

			// Act
			_, err := job.Restore(tc.snap)

			// Assert
			if !errors.Is(err, job.ErrInvalidJob) {
				t.Fatalf("ожидали ErrInvalidJob, получили %v", err)
			}
		})
	}
}
