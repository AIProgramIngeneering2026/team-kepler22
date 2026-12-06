package registry_test

import (
	"context"
	"errors"
	"testing"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/registry"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tool"
)

type stubTool struct {
	name string
	role tool.Role
}

func (s stubTool) Name() string                                          { return s.name }
func (s stubTool) Role() tool.Role                                       { return s.role }
func (s stubTool) Description() string                                   { return s.name + " stub" }
func (s stubTool) Run(context.Context, tool.Input) (tool.Result, error)  { return tool.Result{}, nil }

func Test_Registry_Get_WhenRegisteredOrUnknown_ReturnsExpectedResult(t *testing.T) {
	// Arrange
	reg, err := registry.New(
		stubTool{name: "osv", role: tool.Finder},
		stubTool{name: "kev", role: tool.Enricher},
	)
	if err != nil {
		t.Fatalf("registry.New: %v", err)
	}

	cases := []struct {
		name     string
		lookup   string
		wantRole tool.Role
		wantErr  error
	}{
		{name: "existing_finder", lookup: "osv", wantRole: tool.Finder},
		{name: "existing_enricher", lookup: "kev", wantRole: tool.Enricher},
		{name: "unknown_tool_name", lookup: "nvd", wantErr: registry.ErrUnknownTool},
		{name: "wrong_case_is_unknown", lookup: "OSV", wantErr: registry.ErrUnknownTool},
		{name: "empty_name_is_unknown", lookup: "", wantErr: registry.ErrUnknownTool},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Act
			got, err := reg.Get(tc.lookup)

			// Assert
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ожидали %v, получили %v", tc.wantErr, err)
				}
				return
			}
			if err != nil || got.Role() != tc.wantRole {
				t.Fatalf("got=(%v, %v), ожидали роль %s", got, err, tc.wantRole)
			}
		})
	}
}
