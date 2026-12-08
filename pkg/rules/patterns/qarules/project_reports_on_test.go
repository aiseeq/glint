package qarules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/core"
)

func TestProjectQARulesReportOnFrontendTests(t *testing.T) {
	contexts := []*core.FileContext{
		core.NewFileContext("src/example.test.ts", ".", nil, nil),
		core.NewFileContext("src/example.test.tsx", ".", nil, nil),
		core.NewFileContext("src/example.test.js", ".", nil, nil),
		core.NewFileContext("src/example.test.jsx", ".", nil, nil),
	}
	for _, rule := range []interface{ ReportsOn(*core.FileContext) bool }{NewSkippedTestRule(), NewUnfalsifiableTestCaseRule()} {
		for _, ctx := range contexts {
			if !rule.ReportsOn(ctx) {
				t.Errorf("%T.ReportsOn(%q)=false, want true", rule, ctx.RelPath)
			}
		}
	}
}

func TestGoTestProjectRulesReportOnGoTestsOnly(t *testing.T) {
	cases := map[string]bool{
		"pkg/state_test.go":   true,
		"pkg/state.go":        false,
		"src/example.test.ts": false,
	}
	for _, rule := range []interface{ ReportsOn(*core.FileContext) bool }{NewParallelTestMutatesPackageGlobalRule(), NewTestWithoutParallelRule()} {
		for path, want := range cases {
			if got := rule.ReportsOn(core.NewFileContext(path, ".", nil, nil)); got != want {
				t.Errorf("%T.ReportsOn(%q)=%v, want %v", rule, path, got, want)
			}
		}
	}
}
