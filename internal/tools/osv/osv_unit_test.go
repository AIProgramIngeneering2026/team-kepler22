package osv_test

import (
	"context"
	"testing"

	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tool"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tools/osv"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/vuln"
)

type spyClient struct {
	calls int
	seen  []vuln.Component
}

func (s *spyClient) Query(_ context.Context, comps []vuln.Component) ([]vuln.Finding, error) {
	s.calls++
	s.seen = append([]vuln.Component(nil), comps...)
	return nil, nil
}

func Test_ToolOSV_Run_WhenAllComponentsLackVersion_SkipsAllWithoutCallingClient(t *testing.T) {
	// Arrange
	spy := &spyClient{}
	src := osv.New(spy)
	in := tool.Input{
		Components: []vuln.Component{
			{Name: "alpha"},
			{Name: "beta"},
		},
	}

	// Act
	res, err := src.Run(context.Background(), in)

	// Assert
	if err != nil {
		t.Fatalf("неожиданная ошибка: %v", err)
	}
	if spy.calls != 0 {
		t.Fatalf("osv.Client.Query не должен вызываться, вызовов: %d", spy.calls)
	}
	if len(res.Skipped) != 2 || res.Skipped[0].Reason != vuln.NoVersion || res.Skipped[1].Reason != vuln.NoVersion {
		t.Fatalf("ожидали 2 пропущенных компонента с no_version, получили %+v", res.Skipped)
	}
}
