package patterntest

import (
	"fmt"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/require"
)

func AnalyzeGoSnippet(t *testing.T, rule FileRule, code string) []*core.Violation {
	t.Helper()
	ctx := core.NewFileContext("/src/handler.go", "/src", []byte(code), core.DefaultConfig())
	fset, astFile, err := core.NewParser().ParseGoFile("/src/handler.go", []byte(code))
	require.NoError(t, err)
	ctx.SetGoAST(fset, astFile)
	return rule.AnalyzeFile(ctx)
}

// ParseBothWays returns the file parsed as the walker parses it and as the
// project load does: the load leaves identifiers unresolved, and a rule must
// tell a package from a local name the same way in both.
func ParseBothWays(t *testing.T, path, code string) map[string]*core.FileContext {
	t.Helper()
	walker := core.NewFileContext(path, "/src", []byte(code), core.DefaultConfig())
	fset, file, err := core.NewParser().ParseGoFile(path, []byte(code))
	require.NoError(t, err)
	walker.SetGoAST(fset, file)

	loader := core.NewFileContext(path, "/src", []byte(code), core.DefaultConfig())
	require.NoError(t, core.ParseGoFiles("/src", []*core.FileContext{loader}, false))
	return map[string]*core.FileContext{"walker": walker, "loader": loader}
}

func AppRuleMessages(t *testing.T, rule rules.GoProjectRule, source string) []string {
	t.Helper()
	violations, err := rule.AnalyzeGoProject(rulestest.Project(t, map[string]string{"app.go": source}))
	require.NoError(t, err)
	var got []string
	for _, v := range violations {
		got = append(got, fmt.Sprintf("%d: %s", v.Line, v.Message))
	}
	return got
}

type LineRuleCase struct {
	Name     string
	Filename string
	Code     string
	Want     []int
}

func RunLineRuleCases(t *testing.T, rule FileRule, cases []LineRuleCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			ctx := core.NewFileContext(tc.Filename, ".", []byte(tc.Code), nil)
			AssertLines(t, rule.AnalyzeFile(ctx), tc.Want)
		})
	}
}
