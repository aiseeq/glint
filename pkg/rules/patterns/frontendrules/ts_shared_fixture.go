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
	jsFixture  = regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]+)?=\s*(?:new\s+[A-Za-z_$]|[\[{])`)
	jsTestCall = regexp.MustCompile(`(?:^|[^\w$.])(?:it|test)((?:\s*\.\s*(?:only|skip|concurrent|each|fails))*)\s*(\()`)
	jsTestHook = regexp.MustCompile(`\b(?:beforeEach|afterEach|beforeAll|afterAll)\s*(\()`)
	jsMutators = `add|push|pop|shift|unshift|splice|set|delete|insert|append|remove|enqueue|dequeue|sort|reverse|fill|clear|reset`
)

// checkSharedFixture reports a fixture that a test changes while another test
// asserts on it. A hook that touches the fixture sets it up again.
func checkSharedFixture(r *tsRule, ctx *core.FileContext, f patternkit.JsFlat) []*core.Violation {
	var out []*core.Violation
	var tests, hooks []patternkit.JsSpanRange
	for _, m := range jsTestCall.FindAllStringSubmatchIndex(f.Code, -1) {
		if span, ok := callSpan(f, m[4]); ok {
			tests = append(tests, span)
		}
	}
	if len(tests) < 2 {
		return nil
	}
	for _, m := range jsTestHook.FindAllStringSubmatchIndex(f.Code, -1) {
		if span, ok := callSpan(f, m[2]); ok {
			hooks = append(hooks, span)
		}
	}
	for _, m := range jsFixture.FindAllStringSubmatchIndex(f.Code, -1) {
		scope, ok := suiteScope(f, m[0])
		if !ok {
			continue
		}
		name := f.Code[m[2]:m[3]]
		quoted := regexp.QuoteMeta(name)
		used := regexp.MustCompile(`(?:^|[^\w$.])` + quoted + `(?:[^\w$:]|$)`)
		if slices.ContainsFunc(hooks, func(hook patternkit.JsSpanRange) bool { return hookTouches(f, hook, used) }) {
			continue
		}
		declared := regexp.MustCompile(`\b(?:const|let|var)\s+` + quoted + `\b`)
		changed := regexp.MustCompile(`(?:^|[^\w$.])` + quoted + `(?:\s*\.\s*(?:` + jsMutators + `)\s*\(|(?:\s*\.\s*[\w$]+|\s*\[[^\]\n]*\])+\s*(?:[-+*/]?=[^=>]|\+\+|--))`)
		restored := regexp.MustCompile(`(?:^|[^\w$.])` + quoted + `(?:\s*\.\s*(?:clear|reset\w*)\s*\(|\s*\.\s*length\s*=\s*0|\s*=[^=>])`)
		changer, reader := -1, -1
		for i, test := range tests {
			body := f.Code[test.Start:test.End]
			if test.Start < scope.Start || test.End > scope.End || !used.MatchString(body) || declared.MatchString(body) {
				continue
			}
			if restored.MatchString(body) {
				changer = -1
				break
			}
			if changer < 0 && changed.MatchString(body) {
				changer = i
			} else if reader < 0 && assertsOn(f, test, used) {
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

// hookTouches reports a hook that uses the fixture, itself or in a function of
// the file it calls.
func hookTouches(f patternkit.JsFlat, hook patternkit.JsSpanRange, used *regexp.Regexp) bool {
	body := f.Code[hook.Start:hook.End]
	if used.MatchString(body) {
		return true
	}
	called := []string{strings.TrimSpace(body)} // beforeEach(resetCart)
	for _, m := range jsPlainCall.FindAllStringSubmatch(body, -1) {
		called = append(called, m[1])
	}
	for _, brace := range patternkit.NewJsBrackets(f.Code).Braces() {
		fn, ok := f.FunctionAtBrace(brace.Open)
		if !ok || fn.Name == "" || !slices.Contains(called, fn.Name) {
			continue
		}
		if end, ok := f.Closing(brace.Open); ok && used.MatchString(f.Code[brace.Open:end]) {
			return true
		}
	}
	return false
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
