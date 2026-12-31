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
	jsSpyReplaced = regexp.MustCompile(`\b(?:vi|jest)\s*\.\s*spyOn\s*\(\s*([A-Za-z_$][\w$]*)\s*,\s*['"]([\w$]+)['"]\s*\)\s*\.\s*mock(?:Resolved|Rejected|Return|Implementation)\w*\s*\(`)
	jsSpyNamed    = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*=\s*(?:vi|jest)\s*\.\s*spyOn\s*\(\s*([A-Za-z_$][\w$]*)\s*,\s*['"]([\w$]+)['"]\s*\)`)
	jsAfterEach   = regexp.MustCompile(`\bafterEach\s*(\()`)
	jsLaterCall   = regexp.MustCompile(`\bexpect\s*\(|\bawait\b[^\n]*[;\n]`)
	jsSpyRestored = regexp.MustCompile(`\.\s*(?:mockRestore|restoreAllMocks|resetAllMocks)\s*\(`)
	jsCallMatcher = regexp.MustCompile(`^\s*\.\s*(?:not\s*\.\s*)?(?:toHaveBeen|toBeCalled|lastCalledWith|nthCalledWith|toHave(?:Last|Nth)?Return|toReturn|lastReturned|nthReturned)`)
	// jsCallRecord is what a stub remembers of its calls: router.push.mock.calls.
	jsCallRecord = regexp.MustCompile(`\.\s*mock\s*\.\s*(?:calls|results|lastCall|instances|contexts|invocationCallOrder)\b`)
	// jsStepCall is a call that stands alone: await handle(); jsTestTool names
	// those that run no code under test.
	jsTestTool   = regexp.MustCompile(`^(?:expect|console|vi|jest|sinon)\b|\.\s*mock(?:Restore|Reset|Clear)$`)
	jsStepCall   = regexp.MustCompile(`(?:^|[;{}\n])[ \t]*(?:await\s+)?([A-Za-z_$][\w$]*)([\w$.]*)\s*\(`)
	jsExpectOpen = regexp.MustCompile(`\bexpect\s*(\()`)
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
	for _, stub := range replacedFuncs(f) {
		if !importsName(f.Code, stub.module) {
			continue
		}
		scope, eachTest := replacementScope(f, stub.pos)
		stub.scope = scope
		if eachTest {
			stub.restoring = restoring
		}
		for _, open := range stub.asserted(f) {
			violations = patternkit.JsReport(violations, r.BaseRule, ctx, f.Line(open),
				"The test replaced "+stub.module+"."+stub.function+" and asserts on its result — the stub is compared with itself",
				"Call the real "+stub.function+" and replace only what it depends on")
		}
	}
	return violations
}

// asserted returns the expect calls on what the replaced function returns.
func (s replacedFunc) asserted(f patternkit.JsFlat) []int {
	called := `(?:await\s+)?` + regexp.QuoteMeta(s.module) + `\s*\.\s*` + regexp.QuoteMeta(s.function) + `\s*\(`
	call := regexp.MustCompile(`^\s*(?:\(\s*\)\s*=>\s*)?` + called)
	results := s.results(f, called)
	var opens []int
	for _, expect := range jsExpectOpen.FindAllStringSubmatchIndex(f.Code[s.scope.Start:s.scope.End], -1) {
		open := s.scope.Start + expect[2]
		end, ok := f.Closing(open)
		if !ok {
			continue
		}
		if jsCallMatcher.MatchString(f.Code[end+1:]) {
			continue // the work of other code on the stub: expect(router.push).toHaveBeenCalled()
		}
		subject := f.Code[open+1 : end]
		if jsCallRecord.MatchString(subject) {
			continue
		}
		ofResult := slices.ContainsFunc(results, func(r callResult) bool {
			return r.span.Start < open && open < r.span.End && r.used.MatchString(subject) && !r.mayChange(subject, f.Code[min(r.made, open):open])
		})
		if ofResult || call.MatchString(subject) && !s.restored(f, open) {
			opens = append(opens, open)
		}
	}
	return opens
}

// results returns the variables given what the replaced function returns.
func (s replacedFunc) results(f patternkit.JsFlat, called string) []callResult {
	var results []callResult
	code := f.Code[s.scope.Start:s.scope.End]
	for _, m := range regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*`+called).FindAllStringSubmatchIndex(code, -1) {
		at, end := s.scope.Start+m[0], s.scope.End
		if s.restored(f, at) {
			continue
		}
		if brace := f.EnclosingBrace(at); brace > s.scope.Start {
			if closing, ok := f.Closing(brace); ok {
				end = closing
			}
		}
		made, ok := f.Closing(s.scope.Start + m[1] - 1)
		if !ok {
			continue
		}
		results = append(results, callResult{
			made:  made,
			span:  patternkit.JsSpanRange{Start: at, End: end},
			used:  regexp.MustCompile(`^\s*` + regexp.QuoteMeta(code[m[2]:m[3]]) + `(?:[^\w$(]|$)`),
			given: regexp.MustCompile(`([\w$]+)\s*\((?:[^()]*,)?\s*` + regexp.QuoteMeta(code[m[2]:m[3]]) + `\s*[,)]`),
		})
	}
	return results
}

// restored reports a place where the real function is back.
func (s replacedFunc) restored(f patternkit.JsFlat, before int) bool {
	code := f.Code[s.scope.Start:before]
	if s.once && jsLaterCall.MatchString(code) {
		return true // the call before may have taken the only result
	}
	return slices.ContainsFunc(jsSpyRestored.FindAllStringIndex(code, -1), func(m []int) bool {
		at := s.scope.Start + m[0]
		return !slices.ContainsFunc(s.restoring, func(hook patternkit.JsSpanRange) bool { return hook.Start < at && at < hook.End })
	})
}

// callResult is a variable given what a function returns, and where it is seen.
type callResult struct {
	span  patternkit.JsSpanRange
	made  int // where the call that gives it ends
	used  *regexp.Regexp
	given *regexp.Regexp // passed to other code, which may change it
}

// mayChange reports a result other code may have changed by the time of the
// assertion: it was given to a function, or a step between them ran the code
// under test, which gets the same object from the stub.
func (r callResult) mayChange(subject, code string) bool {
	if slices.ContainsFunc(r.given.FindAllStringSubmatch(code, -1), func(m []string) bool { return m[1] != "expect" && m[1] != "isArray" }) {
		return true
	}
	return strings.Contains(subject, ".") &&
		slices.ContainsFunc(jsStepCall.FindAllStringSubmatch(code, -1), func(m []string) bool { return !jsTestTool.MatchString(m[1] + m[2]) })
}

// replacedFunc is a function of a module given a result of the test's own.
type replacedFunc struct {
	module, function string
	pos              int  // where the result is set
	once             bool // for the next call only
	scope            patternkit.JsSpanRange
	restoring        []patternkit.JsSpanRange // hooks after which it is replaced again
}

// replacedFuncs finds spyOn(module, 'fn').mockReturnValue(...), and the same through
// a variable that holds the spy.
func replacedFuncs(f patternkit.JsFlat) []replacedFunc {
	var stubs []replacedFunc
	for _, m := range jsSpyReplaced.FindAllStringSubmatchIndex(f.Text, -1) {
		if f.Code[m[0]] != ' ' {
			stubs = append(stubs, replacedFunc{module: f.Text[m[2]:m[3]], function: f.Text[m[4]:m[5]], pos: m[0], once: strings.Contains(f.Text[m[5]:m[1]], "Once")})
		}
	}
	for _, m := range jsSpyNamed.FindAllStringSubmatchIndex(f.Text, -1) {
		if f.Code[m[0]] == ' ' {
			continue
		}
		set := regexp.MustCompile(`(?:^|[^\w$.])` + regexp.QuoteMeta(f.Text[m[2]:m[3]]) + `\s*\.\s*mock(?:Resolved|Rejected|Return|Implementation)\w*\s*\(`)
		for _, at := range set.FindAllStringIndex(f.Code[m[1]:], -1) {
			stubs = append(stubs, replacedFunc{module: f.Text[m[4]:m[5]], function: f.Text[m[6]:m[7]], pos: m[1] + at[0] + 1, once: strings.Contains(f.Code[m[1]+at[0]:m[1]+at[1]], "Once")})
		}
	}
	return stubs
}

// replacementScope returns where a stub holds: the function that sets it, or for a
// setup hook the describe around the hook. eachTest tells that the stub is set
// again for every test, whatever an afterEach restores.
func replacementScope(f patternkit.JsFlat, pos int) (scope patternkit.JsSpanRange, eachTest bool) {
	scope = patternkit.JsSpanRange{Start: pos, End: len(f.Code)}
	fn, ok := f.EnclosingFunction(pos)
	if !ok {
		return scope, false
	}
	brace := fn.Brace
	if setupHook(f, fn.Start) {
		eachTest = strings.Contains(f.Code[max(0, fn.Start-hookName):fn.Start], "beforeEach")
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

// hookName is room for beforeEach( and async before a function.
const hookName = 40

// setupHook reports a function given to beforeEach or beforeAll: what it sets
// holds in the tests after it.
func setupHook(f patternkit.JsFlat, start int) bool {
	head := f.Code[max(0, start-hookName):min(len(f.Code), start+hookName)]
	return strings.Contains(head, "beforeEach") || strings.Contains(head, "beforeAll")
}
