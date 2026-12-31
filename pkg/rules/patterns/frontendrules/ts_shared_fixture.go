package frontendrules

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() {
	rules.Register(newTSTestRule("shared-mutable-test-fixture",
		"Detects a value created once for a describe or a test file that one test changes and another asserts on — the tests pass alone and fail in another order",
		checkSharedFixture))
}

var (
	jsFixture  = regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]+)?=\s*(?:new\s+([A-Za-z_$][\w$.]*)|[\[{])`)
	jsTestCall = regexp.MustCompile(`(?:^|[^\w$.])(?:it|test)((?:\s*\.\s*(?:only|skip|concurrent|each|fails))*)\s*(\()`)
	jsTestHook = regexp.MustCompile(`\b(?:beforeEach|afterEach|beforeAll|afterAll)\s*(\()`)
	// jsInOrder is a suite that says its tests run one after another.
	jsInOrder    = regexp.MustCompile(`\bmode\s*:\s*['"]serial['"]|\b(?:describe|test)\s*\.\s*(?:serial|sequential)\b`)
	jsCollection = regexp.MustCompile(`^(?:Map|Set|WeakMap|WeakSet|Array|\w+Array|URLSearchParams|Headers|FormData)$`)
	jsMutators   = `add|push|pop|shift|unshift|splice|set|delete|insert|append|remove|enqueue|dequeue|sort|reverse|fill|clear|reset`
)

// checkSharedFixture reports a fixture that a test changes while another test
// asserts on it. A hook that touches the fixture, or what the fixture is made
// of, sets it up again. A method of a class may be named add and change nothing:
// there the call has to stand alone, the test may not look for it in a mock, and
// the other test has to read the state.
func checkSharedFixture(r *tsRule, ctx *core.FileContext, f patternkit.JsFlat) []*core.Violation {
	var out []*core.Violation
	var tests []patternkit.JsSpanRange
	var hooks []testHook
	for _, m := range jsTestCall.FindAllStringSubmatchIndex(f.Code, -1) {
		if span, ok := callSpan(f, m[4]); ok {
			tests = append(tests, span)
		}
	}
	if len(tests) < 2 || jsInOrder.MatchString(f.Text) {
		return nil
	}
	for _, m := range jsTestHook.FindAllStringSubmatchIndex(f.Code, -1) {
		if span, ok := callSpan(f, m[2]); ok {
			hooks = append(hooks, newTestHook(f, m[0], span))
		}
	}
	for _, m := range jsFixture.FindAllStringSubmatchIndex(f.Code, -1) {
		scope, ok := suiteScope(f, m[0])
		if !ok {
			continue
		}
		name := f.Code[m[2]:m[3]]
		quoted := regexp.QuoteMeta(name)
		used := regexp.MustCompile(`(?:^|[^\w$.]|\.\.\.)` + quoted + `(?:[^\w$:]|$)`)
		touched := []*regexp.Regexp{used}
		collection := m[4] < 0 || jsCollection.MatchString(f.Code[m[4]:m[5]])
		if m[4] >= 0 {
			for _, part := range jsImportedName.FindAllString(f.Code[m[5]:f.ExpressionEnd(m[5], len(f.Code))], -1) {
				touched = append(touched, regexp.MustCompile(`(?:^|[^\w$.])`+regexp.QuoteMeta(part)+`(?:[^\w$:]|$)`))
			}
		}
		if slices.ContainsFunc(hooks, func(hook testHook) bool { return hook.reaches(m[0], scope) && hook.touches(touched) }) {
			continue
		}
		declared := regexp.MustCompile(`\b(?:const|let|var)\s+` + quoted + `\b`)
		changed := regexp.MustCompile(`(?:^|[^\w$.])` + quoted + `(?:\s*\.\s*(?:` + jsMutators + `)\s*\(|(?:\s*\.\s*[\w$]+|\s*\[[^\]\n]*\])+\s*(?:[-+*/]?=[^=>]|\+\+|--))`)
		assigned := `(?:\s*\.\s*[\w$]+|\s*\[[^\]\n]*\])+\s*(?:[-+*/]?=[^=>]|\+\+|--)`
		reads := used
		if !collection {
			changed = regexp.MustCompile(`(?:(?:^|[;{}\n]|=>)\s*(?:await\s+|void\s+)?` + quoted + `\s*\.\s*(?:` + jsMutators + `)\s*\(|(?:^|[^\w$.])` + quoted + assigned + `)`)
			reads = regexp.MustCompile(`(?:^|[^\w$.])` + quoted + `(?:\s*\.\s*[\w$]+\s*(?:\(\s*\)|[^\w$\s(]|$)|\s*[^\w$:.\s]|$)`)
		}
		sets := regexp.MustCompile(`(?:^|[^\w$.])` + quoted + `((?:\s*\.\s*[\w$]+)+)\s*=[^=>]`)
		restored := regexp.MustCompile(`(?:^|[^\w$.])` + quoted + `(?:\s*\.\s*(?:clear|reset\w*)\s*\(|\s*\.\s*length\s*=\s*0|\s*=[^=>])`)
		changer, reader := -1, -1
		for i, test := range tests {
			body := f.Code[test.Start:test.End]
			if test.Start < scope.Start || test.End > scope.End || !used.MatchString(body) || declared.MatchString(body) {
				continue
			}
			if restored.MatchString(body) || setsTwice(sets, body) {
				changer = -1
				break
			}
			if changer < 0 && changed.MatchString(body) && (collection || !strings.Contains(body, "toHaveBeenCalled")) {
				changer = i
			} else if reader < 0 && !sets.MatchString(body) && assertsOn(f, test, reads) {
				reader = i
			}
		}
		if changer < 0 || reader < 0 {
			continue
		}
		out = patternkit.JsReport(out, r.BaseRule, ctx, f.Line(m[0]),
			name+" is created once for all tests: the test on line "+lineText(f, tests[changer])+" changes it, and the one on line "+lineText(f, tests[reader])+" asserts on it — the result depends on their order",
			"Create "+name+" in beforeEach or inside each test")
	}
	return out
}

// setsTwice reports a test that puts a property back: it gives the same one a
// value twice.
func setsTwice(sets *regexp.Regexp, body string) bool {
	seen := make(map[string]bool)
	for _, m := range sets.FindAllStringSubmatch(body, -1) {
		if seen[m[1]] {
			return true
		}
		seen[m[1]] = true
	}
	return false
}

// callSpan returns the arguments of a call; those of it.each(table)(name, fn)
// are the second ones.
func callSpan(f patternkit.JsFlat, open int) (patternkit.JsSpanRange, bool) {
	end, ok := f.Closing(open)
	if !ok {
		return patternkit.JsSpanRange{}, false
	}
	if next := strings.TrimLeft(f.Code[end+1:], " \t\n"); strings.HasPrefix(next, "(") {
		open = len(f.Code) - len(next)
		if end, ok = f.Closing(open); !ok {
			return patternkit.JsSpanRange{}, false
		}
	}
	return patternkit.JsSpanRange{Start: open + 1, End: end}, true
}

// suiteScope returns the span a declaration of a test file or of a describe
// holds in; one inside a test, a hook or a helper has none.
func suiteScope(f patternkit.JsFlat, pos int) (patternkit.JsSpanRange, bool) {
	brace := f.EnclosingBrace(pos)
	if brace < 0 {
		return patternkit.JsSpanRange{Start: pos, End: len(f.Code)}, true
	}
	end, ok := f.Closing(brace)
	line := strings.LastIndexByte(f.Code[:brace], '\n') + 1
	return patternkit.JsSpanRange{Start: pos, End: end}, ok && jsDescribeHead.MatchString(f.Code[line:brace])
}

var (
	jsDescribeHead = regexp.MustCompile(`(?:^|[^\w$])(?:describe|suite)\b.*(?:=>|\bfunction\b[^{]*)\s*$`)
	jsPlainCall    = regexp.MustCompile(`(?:^|[^\w$.])([A-Za-z_$][\w$]*)\s*\(`)
)

// testHook is a beforeEach or its kin.
type testHook struct {
	suite  patternkit.JsSpanRange // the describe it stands in, or the file
	bodies []string               // its code and that of the functions it calls
}

func newTestHook(f patternkit.JsFlat, pos int, span patternkit.JsSpanRange) testHook {
	hook := testHook{suite: patternkit.JsSpanRange{End: len(f.Code)}, bodies: []string{f.Code[span.Start:span.End]}}
	if brace := f.EnclosingBrace(pos); brace >= 0 {
		if end, ok := f.Closing(brace); ok {
			hook.suite = patternkit.JsSpanRange{Start: brace, End: end}
		}
	}
	called := []string{strings.TrimSpace(hook.bodies[0])} // beforeEach(resetCart)
	for _, m := range jsPlainCall.FindAllStringSubmatch(hook.bodies[0], -1) {
		called = append(called, m[1])
	}
	for _, name := range called {
		if !patternkit.JsIdentifier.MatchString(name) {
			continue
		}
		if body, ok := functionText(f, name); ok {
			hook.bodies = append(hook.bodies, body)
		}
	}
	return hook
}

// reaches reports a hook that runs for the tests which see a fixture declared
// at pos.
func (h testHook) reaches(pos int, scope patternkit.JsSpanRange) bool {
	return h.suite.Start <= pos && pos < h.suite.End || scope.Start <= h.suite.Start && h.suite.End <= scope.End
}

func (h testHook) touches(names []*regexp.Regexp) bool {
	return slices.ContainsFunc(h.bodies, func(body string) bool {
		return slices.ContainsFunc(names, func(name *regexp.Regexp) bool { return name.MatchString(body) })
	})
}

// assertsOn reports a test with an expect over the fixture.
func assertsOn(f patternkit.JsFlat, test patternkit.JsSpanRange, used *regexp.Regexp) bool {
	for _, m := range jsExpectOpen.FindAllStringSubmatchIndex(f.Code[test.Start:test.End], -1) {
		open := test.Start + m[2]
		if end, ok := f.Closing(open); ok && used.MatchString(f.Code[open:end+1]) {
			return true
		}
	}
	return false
}

func lineText(f patternkit.JsFlat, span patternkit.JsSpanRange) string {
	return strconv.Itoa(f.Line(span.Start))
}
