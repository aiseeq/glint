package frontendrules

import (
	"regexp"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() {
	rules.Register(NewMockedSubjectUnderTestRule())
}

// MockedSubjectUnderTestRule detects a test that replaces a function of an
// imported module and then checks what that function returns:
//
//	vi.spyOn(sync, 'fetchWithRetry').mockResolvedValue({ ok: true })
//	await expect(sync.fetchWithRetry(url)).resolves.toEqual({ ok: true })
//
// The assertion compares the stub with itself, and the real function may be
// broken or gone. unfalsifiable-test-case judges a single assertion by its
// form; here the assertion is ordinary, and only the stub, often set outside
// the test, makes it empty. Replacing what the function calls is fine.
type MockedSubjectUnderTestRule struct {
	*rules.BaseRule
}

// NewMockedSubjectUnderTestRule creates the rule
func NewMockedSubjectUnderTestRule() *MockedSubjectUnderTestRule {
	return &MockedSubjectUnderTestRule{BaseRule: rules.NewBaseRule(
		"mocked-subject-under-test",
		"patterns",
		"Detects a test that replaces a function of an imported module and asserts on what the same function returns — the stub is compared with itself",
		core.SeverityHigh,
	)}
}

var (
	jsSpyStub     = regexp.MustCompile(`\b(?:vi|jest)\s*\.\s*spyOn\s*\(\s*([A-Za-z_$][\w$]*)\s*,\s*['"]([\w$]+)['"]\s*\)\s*\.\s*mock(?:Resolved|Rejected|Return|Implementation)\w*\s*\(`)
	jsMockRestore = regexp.MustCompile(`\.\s*(?:mockRestore|restoreAllMocks|resetAllMocks)\s*\(`)
	jsExpectOpen  = regexp.MustCompile(`\bexpect\s*(\()`)
)

// AnalyzeFile reports the assertions of a test file on its own stubs.
func (r *MockedSubjectUnderTestRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if !frontendTestFile(ctx) || !strings.Contains(string(ctx.Content), "spyOn") {
		return nil
	}
	f := patternkit.NewJSFlat(ctx)
	var violations []*core.Violation
	for _, m := range jsSpyStub.FindAllStringSubmatchIndex(f.Text, -1) {
		module, function := f.Text[m[2]:m[3]], f.Text[m[4]:m[5]]
		if f.Code[m[0]] == ' ' || !importsName(f.Code, module) {
			continue
		}
		scope := patternkit.JsSpanRange{Start: m[1], End: len(f.Code)}
		if fn, ok := f.EnclosingFunction(m[0]); ok && !setupHook(f, fn.Start) {
			if end, ok := f.Closing(fn.Brace); ok {
				scope.End = end
			}
		}
		call := regexp.MustCompile(`^\s*(?:await\s+)?` + regexp.QuoteMeta(module) + `\s*\.\s*` + regexp.QuoteMeta(function) + `\s*\(`)
		for _, expect := range jsExpectOpen.FindAllStringSubmatchIndex(f.Code[scope.Start:scope.End], -1) {
			open := scope.Start + expect[2]
			end, ok := f.Closing(open)
			if !ok || !call.MatchString(f.Code[open+1:end]) || jsMockRestore.MatchString(f.Code[scope.Start:open]) {
				continue
			}
			violations = patternkit.JsReport(violations, r.BaseRule, ctx, f.Line(open),
				"The test replaced "+module+"."+function+" and asserts on its result — the stub is compared with itself",
				"Call the real "+function+" and replace only what it depends on")
		}
	}
	return violations
}

// importsName reports a name an import or a require gives.
func importsName(code, name string) bool {
	quoted := regexp.QuoteMeta(name)
	return regexp.MustCompile(`\bimport\b[^;]*?\b` + quoted + `\b[^;]*?\bfrom\b|\b(?:const|let|var)\s+` + quoted + `\s*=\s*(?:await\s+import|require)\s*\(`).MatchString(code)
}

// setupHook reports a function given to beforeEach or beforeAll: what it sets
// holds in the tests after it.
func setupHook(f patternkit.JsFlat, start int) bool {
	head := f.Code[max(0, start-40):min(len(f.Code), start+40)]
	return strings.Contains(head, "beforeEach") || strings.Contains(head, "beforeAll")
}
