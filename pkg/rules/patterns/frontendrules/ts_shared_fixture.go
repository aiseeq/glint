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
	var tests []patternkit.JsSpanRange
	for _, m := range jsTestCall.FindAllStringSubmatchIndex(f.Code, -1) {
		if span, ok := callSpan(f, m[4]); ok {
			tests = append(tests, span)
		}
	}
	if len(tests) < 2 || jsInOrder.MatchString(f.Text) {
		return nil
	}
	var hooks []testHook
	for _, m := range jsTestHook.FindAllStringSubmatchIndex(f.Code, -1) {
		if span, ok := callSpan(f, m[2]); ok {
			hooks = append(hooks, newTestHook(f, m[0], span))
		}
	}
	var out []*core.Violation
	for _, m := range jsFixture.FindAllStringSubmatchIndex(f.Code, -1) {
		scope, ok := suiteScope(f, m[0])
		if !ok {
			continue
		}
		class, made := "", ""
		if m[4] >= 0 {
			class, made = f.Code[m[4]:m[5]], f.Code[m[5]:f.ExpressionEnd(m[5], len(f.Code))]
		}
		fixture := newFixture(f.Code[m[2]:m[3]], class)
		touched := []*regexp.Regexp{fixture.used}
		for _, part := range jsImportedName.FindAllString(made, -1) {
			touched = append(touched, regexp.MustCompile(`(?:^|[^\w$.])`+regexp.QuoteMeta(part)+`(?:[^\w$:]|$)`))
		}
		if slices.ContainsFunc(hooks, func(hook testHook) bool { return hook.reaches(m[0], scope) && hook.touches(touched) }) {
			continue
		}
		changer, reader, ok := fixture.changerAndReader(f, tests, scope)
		if !ok {
			continue
		}
		out = patternkit.JsReport(out, r.BaseRule, ctx, f.Line(m[0]),
			fixture.name+" is created once for all tests: the test on line "+strconv.Itoa(f.Line(changer))+" changes it, and the one on line "+strconv.Itoa(f.Line(reader))+" asserts on it — the result depends on their order",
			"Create "+fixture.name+" in beforeEach or inside each test")
	}
	return out
}

// sharedFixture is an object declared outside the tests, with the forms in
// which a test deals with it.
type sharedFixture struct {
	name       string
	collection bool // an array, an object or a class whose methods are known

	used, declared, changed, reads, sets, restored *regexp.Regexp
}

func newFixture(name, class string) sharedFixture {
	const (
		before   = `(?:^|[^\w$.])`
		assigned = `(?:\s*\.\s*[\w$]+|\s*\[[^\]\n]*\])+\s*(?:[-+*/]?=[^=>]|\+\+|--)`
	)
	mutates := `\s*\.\s*(?:` + jsMutators + `)\s*\(`
	quoted := regexp.QuoteMeta(name)
	x := sharedFixture{
		name:       name,
		collection: class == "" || jsCollection.MatchString(class),
		used:       regexp.MustCompile(`(?:^|[^\w$.]|\.\.\.)` + quoted + `(?:[^\w$:]|$)`),
		declared:   regexp.MustCompile(`\b(?:const|let|var)\s+` + quoted + `\b`),
		changed:    regexp.MustCompile(before + quoted + `(?:` + mutates + `|` + assigned + `)`),
		sets:       regexp.MustCompile(before + quoted + `((?:\s*\.\s*[\w$]+)+)\s*=[^=>]`),
		restored:   regexp.MustCompile(before + quoted + `(?:\s*\.\s*(?:clear|reset\w*)\s*\(|\s*\.\s*length\s*=\s*0|\s*=[^=>])`),
	}
	x.reads = x.used
	if !x.collection {
		x.changed = regexp.MustCompile(`(?:(?:^|[;{}\n]|=>)\s*(?:await\s+|void\s+)?` + quoted + mutates + `|` + before + quoted + assigned + `)`)
		x.reads = regexp.MustCompile(before + quoted + `(?:\s*\.\s*[\w$]+\s*(?:\(\s*\)|[^\w$\s(]|$)|\s*[^\w$:.\s]|$)`)
	}
	return x
}

// changerAndReader returns where a test that changes the fixture starts, and
// one that asserts on it; false when a test puts the fixture back.
func (x sharedFixture) changerAndReader(f patternkit.JsFlat, tests []patternkit.JsSpanRange, scope patternkit.JsSpanRange) (changer, reader int, found bool) {
	changer, reader = -1, -1
	for _, test := range tests {
		body := f.Code[test.Start:test.End]
		if test.Start < scope.Start || test.End > scope.End || !x.used.MatchString(body) || x.declared.MatchString(body) {
			continue
		}
		if x.restored.MatchString(body) || setsTwice(x.sets, body) {
			return -1, -1, false
		}
		if changer < 0 && x.changed.MatchString(body) && (x.collection || !strings.Contains(body, "toHaveBeenCalled")) {
			changer = test.Start
		} else if reader < 0 && !x.sets.MatchString(body) && assertsOn(f, test, x.reads) {
			reader = test.Start
		}
	}
	return changer, reader, changer >= 0 && reader >= 0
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
