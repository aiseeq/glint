package frontendrules

import (
	"regexp"
	"slices"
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
// the test, makes it empty. Replacing what the function calls is fine. A stub of
// beforeEach holds in its describe.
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
	jsSpyNamed    = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*=\s*(?:vi|jest)\s*\.\s*spyOn\s*\(\s*([A-Za-z_$][\w$]*)\s*,\s*['"]([\w$]+)['"]\s*\)`)
	jsAfterEach   = regexp.MustCompile(`\bafterEach\s*(\()`)
	jsLaterCall   = regexp.MustCompile(`\bexpect\s*\(|\bawait\b[^\n]*[;\n]`)
	jsMockRestore = regexp.MustCompile(`\.\s*(?:mockRestore|restoreAllMocks|resetAllMocks)\s*\(`)
	jsExpectOpen  = regexp.MustCompile(`\bexpect\s*(\()`)
)

// AnalyzeFile reports the assertions of a test file on its own stubs.
func (r *MockedSubjectUnderTestRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if !frontendTestFile(ctx) || !strings.Contains(string(ctx.Content), "spyOn") {
		return nil
	}
	f := patternkit.NewJSFlat(ctx)
	var restoring []patternkit.JsSpanRange // afterEach hooks
	for _, m := range jsAfterEach.FindAllStringSubmatchIndex(f.Code, -1) {
		if end, ok := f.Closing(m[2]); ok {
			restoring = append(restoring, patternkit.JsSpanRange{Start: m[2], End: end})
		}
	}
	var violations []*core.Violation
	for _, stub := range spyStubs(f) {
		if !importsName(f.Code, stub.module) {
			continue
		}
		scope, eachTest := stubScope(f, stub.pos)
		restored := func(before int) bool {
			if stub.once && jsLaterCall.MatchString(f.Code[scope.Start:before]) {
				return true // the call before may have taken the only result
			}
			for _, m := range jsMockRestore.FindAllStringIndex(f.Code[scope.Start:before], -1) {
				at := scope.Start + m[0]
				if !eachTest || !slices.ContainsFunc(restoring, func(hook patternkit.JsSpanRange) bool { return hook.Start < at && at < hook.End }) {
					return true
				}
			}
			return false
		}
		called := `(?:await\s+)?` + regexp.QuoteMeta(stub.module) + `\s*\.\s*` + regexp.QuoteMeta(stub.function) + `\s*\(`
		call := regexp.MustCompile(`^\s*(?:\(\s*\)\s*=>\s*)?` + called)
		var results []callResult
		for _, m := range regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*`+called).FindAllStringSubmatchIndex(f.Code[scope.Start:scope.End], -1) {
			at, end := scope.Start+m[0], scope.End
			if brace := f.EnclosingBrace(at); brace > scope.Start {
				if closing, ok := f.Closing(brace); ok {
					end = closing
				}
			}
			if !restored(at) {
				results = append(results, callResult{
					span: patternkit.JsSpanRange{Start: at, End: end},
					used: regexp.MustCompile(`^\s*` + regexp.QuoteMeta(f.Code[scope.Start+m[2]:scope.Start+m[3]]) + `(?:[^\w$(]|$)`),
				})
			}
		}
		for _, expect := range jsExpectOpen.FindAllStringSubmatchIndex(f.Code[scope.Start:scope.End], -1) {
			open := scope.Start + expect[2]
			end, ok := f.Closing(open)
			if !ok {
				continue
			}
			subject := f.Code[open+1 : end]
			ofResult := slices.ContainsFunc(results, func(r callResult) bool {
				return r.span.Start < open && open < r.span.End && r.used.MatchString(subject)
			})
			if !ofResult && (!call.MatchString(subject) || restored(open)) {
				continue
			}
			violations = patternkit.JsReport(violations, r.BaseRule, ctx, f.Line(open),
				"The test replaced "+stub.module+"."+stub.function+" and asserts on its result — the stub is compared with itself",
				"Call the real "+stub.function+" and replace only what it depends on")
		}
	}
	return violations
}

// callResult is a variable given what a function returns, and where it is seen.
type callResult struct {
	span patternkit.JsSpanRange
	used *regexp.Regexp
}

// spyStub is a function of a module given a result of the test's own.
type spyStub struct {
	module, function string
	pos              int  // where the result is set
	once             bool // for the next call only
}

// spyStubs finds spyOn(module, 'fn').mockReturnValue(...), and the same through
// a variable that holds the spy.
func spyStubs(f patternkit.JsFlat) []spyStub {
	var stubs []spyStub
	for _, m := range jsSpyStub.FindAllStringSubmatchIndex(f.Text, -1) {
		if f.Code[m[0]] != ' ' {
			stubs = append(stubs, spyStub{module: f.Text[m[2]:m[3]], function: f.Text[m[4]:m[5]], pos: m[0], once: strings.Contains(f.Text[m[5]:m[1]], "Once")})
		}
	}
	for _, m := range jsSpyNamed.FindAllStringSubmatchIndex(f.Text, -1) {
		if f.Code[m[0]] == ' ' {
			continue
		}
		set := regexp.MustCompile(`(?:^|[^\w$.])` + regexp.QuoteMeta(f.Text[m[2]:m[3]]) + `\s*\.\s*mock(?:Resolved|Rejected|Return|Implementation)\w*\s*\(`)
		for _, at := range set.FindAllStringIndex(f.Code[m[1]:], -1) {
			stubs = append(stubs, spyStub{module: f.Text[m[4]:m[5]], function: f.Text[m[6]:m[7]], pos: m[1] + at[0] + 1, once: strings.Contains(f.Code[m[1]+at[0]:m[1]+at[1]], "Once")})
		}
	}
	return stubs
}

// stubScope returns where a stub holds: the function that sets it, or for a
// setup hook the describe around the hook. eachTest tells that the stub is set
// again for every test, whatever an afterEach restores.
func stubScope(f patternkit.JsFlat, pos int) (scope patternkit.JsSpanRange, eachTest bool) {
	scope = patternkit.JsSpanRange{Start: pos, End: len(f.Code)}
	fn, ok := f.EnclosingFunction(pos)
	if !ok {
		return scope, false
	}
	brace := fn.Brace
	if setupHook(f, fn.Start) {
		eachTest = strings.Contains(f.Code[max(0, fn.Start-40):fn.Start], "beforeEach")
		if brace = f.EnclosingBrace(fn.Start); brace < 0 {
			return scope, eachTest
		}
	}
	if end, ok := f.Closing(brace); ok {
		scope.End = end
	}
	return scope, eachTest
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
