package frontendrules

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() {
	rules.Register(&sharedFixtureRule{newTSTestRule("shared-mutable-test-fixture",
		"Detects a value created once for a describe, a test file or a Go test package that one test changes and another asserts on — the tests pass alone and fail in another order",
		checkSharedFixture)})
}

var (
	// jsResetName is a function that puts a store back: truncateAll(), resetDatabase().
	jsResetName = regexp.MustCompile(`(?i)^(?:reset|clear|truncate|clean|restore|wipe|seed|setup|drop|flush|migrate|rollback|begin|purge|empty|prepare|init|(?:delete|remove)(?:Many|All))`)
	// jsToolReset are those that deal with mocks, timers and the page only.
	jsToolReset = regexp.MustCompile(`^(?:(?:clear|reset|restore)All(?:Mocks|Timers|Stubs|Globals|Envs)|resetModules|resetHandlers|clear(?:Timeout|Interval)|cleanup|setup(?:Server|User|Worker))$`)
	// jsToolCall is a call of a test tool: sinon.restore(), userEvent.setup().
	jsToolCall = regexp.MustCompile(`(?i)(?:^|[^\w$.])(?:sinon|sandbox|userEvent|vi|jest|nock|\w*mock\w*|\w*clock|\w*server|console|screen|cy)\s*\.\s*$`)
	// jsToolMade is a variable that holds one: const box = sinon.createSandbox().
	jsToolMade = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?(?:sinon|vi|jest|userEvent|nock)\s*\.`)
	// jsRowsDelete is a query builder that empties a table: db.delete(users),
	// knex('users').del().
	jsRowsDelete = regexp.MustCompile(`(?i)(?:^|[^\w$])(?:db|database|tx|trx|conn|connection|orm)\s*\.\s*delete\s*\(|\bknex\b[^;]*\.\s*del(?:ete)?\s*\(|\)\s*\.\s*del\s*\(`)
	// sqlReset is a query that puts a table back.
	sqlReset   = regexp.MustCompile(`(?i)['"\x60]\s*(?:delete\s+from|truncate|drop\s+(?:table|schema)|rollback)\b`)
	jsLiteral  = regexp.MustCompile(`'[^'\n]{3,}'|"[^"\n]{3,}"|\x60[^\x60\n]{3,}\x60`)
	jsAnyCall  = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*\(`)
	jsFileCall = regexp.MustCompile(`(?m)^(?:await[ \t]+)?([A-Za-z_$][\w$]*)[ \t]*\(`)
	jsFixture  = regexp.MustCompile(`^(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]+)?=\s*(?:new\s+([A-Za-z_$][\w$.]*)|[\[{])`)
	jsTestCall = regexp.MustCompile(`^(?:it|test)((?:\s*\.\s*(?:only|skip|concurrent|each|fails))*)\s*(\()`)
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
	for _, m := range matchesAtWords(jsTestCall, f.Code, "it", "test") {
		if m[0] > 0 && f.Code[m[0]-1] == '.' {
			continue // a method
		}
		if span, ok := callSpan(f, m[4]); ok {
			tests = append(tests, span)
		}
	}
	if len(tests) < 2 {
		return nil
	}
	setUp := sync.OnceValue(func() fileSetUp { return newFileSetUp(f) }) // read only for a fixture that tests change
	var out []*core.Violation
	for _, m := range matchesAtWords(jsFixture, f.Code, "const", "let", "var") {
		scope, ok := suiteScope(f, m[0])
		if !ok || !mayChangeInTest(f.Code, f.Code[m[2]:m[3]], tests) {
			continue
		}
		class, made, given := "", "", ""
		if m[4] >= 0 {
			end := f.ExpressionEnd(m[5], len(f.Code))
			class, made, given = f.Code[m[4]:m[5]], f.Code[m[5]:end], f.Text[m[5]:end]
		}
		fixture := newFixture(f.Code[m[2]:m[3]], class)
		changer, reader, ok := fixture.changerAndReader(f, tests, scope)
		if !ok || setUp().inOrder {
			continue
		}
		if class != "" && !jsCollection.MatchString(class) && setUp().putsStoreBack(m[0], scope) {
			continue // the state may live in the store the hook puts back
		}
		touched := []*regexp.Regexp{fixture.used}
		for _, part := range jsImportedName.FindAllString(made, -1) {
			touched = append(touched, regexp.MustCompile(`(?:^|[^\w$.])`+regexp.QuoteMeta(part)+`(?:[^\w$:]|$)`))
		}
		if slices.ContainsFunc(setUp().hooks, func(hook testHook) bool {
			return hook.reaches(m[0], scope) && (hook.touches(touched) || hook.namesAny(jsLiteral.FindAllString(given, -1)))
		}) {
			continue
		}
		out = patternkit.JsReport(out, r.BaseRule, ctx, f.Line(m[0]),
			fixture.name+" is created once for all tests: the test on line "+strconv.Itoa(f.Line(changer))+" changes it, and the one on line "+strconv.Itoa(f.Line(reader))+" asserts on it — the result depends on their order",
			"Create "+fixture.name+" in beforeEach or inside each test")
	}
	return out
}

// matchesAtWords returns the matches of an expression that starts with one of
// the words, in the order of the code. The words are looked for as plain text,
// which is many times faster than the expression.
func matchesAtWords(re *regexp.Regexp, code string, words ...string) [][]int {
	var matches [][]int
	for _, word := range words {
		for at := range nameOffsets(code, word) {
			m := re.FindStringSubmatchIndex(code[at:])
			for i := range m {
				if m[i] >= 0 {
					m[i] += at
				}
			}
			if m != nil {
				matches = append(matches, m)
			}
		}
	}
	slices.SortFunc(matches, func(a, b []int) int { return a[0] - b[0] })
	return matches
}

// jsMayChange follows a fixture in any of the forms that change it.
var (
	jsMayChange = regexp.MustCompile(`^(?:` + jsPart + `)+\s*(?:\(|` + jsAssigns + `)`)
	// jsChangedBefore stands before a fixture in the forms that start with an
	// operator, and in Object.assign(cart, …).
	jsChangedBefore = regexp.MustCompile(`(?:\+\+|--|\bdelete\s|\.assign\()[ \t]*$`)
)

const (
	// jsPart is a property or an element of a fixture, jsAssigns what gives it a
	// value.
	jsPart    = `\s*[?!]?\s*\.\s*[\w$]+|\s*!?(?:\?\.)?\s*\[[^\]\n]*\]`
	jsAssigns = `(?:[-+*/]|\|\||&&|\?\?)?=[^=>]|\+\+|--`
)

// mayChangeInTest reports a name that a test calls a method of or gives a part a
// value: without one there is no need to look at the tests closer.
func mayChangeInTest(code, name string, tests []patternkit.JsSpanRange) bool {
	return slices.ContainsFunc(tests, func(test patternkit.JsSpanRange) bool {
		for at := range nameOffsets(code[test.Start:test.End], name) {
			pos := test.Start + at
			if jsMayChange.MatchString(code[pos+len(name):test.End]) || jsChangedBefore.MatchString(code[max(test.Start, pos-len("delete   ")):pos]) {
				return true
			}
		}
		return false
	})
}

// fileSetUp is what a test file does around its tests.
type fileSetUp struct {
	inOrder    bool // the tests run one after another by its own word
	storeSetUp bool // a call outside the tests puts a store back
	hooks      []testHook
}

func newFileSetUp(f patternkit.JsFlat) fileSetUp {
	setUp := fileSetUp{inOrder: jsInOrder.MatchString(f.Text)}
	setUp.storeSetUp = slices.ContainsFunc(jsFileCall.FindAllStringSubmatch(f.Code, -1), func(m []string) bool { return resetsStore(f, m[1]) })
	for _, m := range jsTestHook.FindAllStringSubmatchIndex(f.Code, -1) {
		if span, ok := callSpan(f, m[2]); ok {
			setUp.hooks = append(setUp.hooks, newTestHook(f, m[0], span))
		}
	}
	return setUp
}

// putsStoreBack reports a store set up again for the tests of the fixture at pos.
func (s fileSetUp) putsStoreBack(pos int, scope patternkit.JsSpanRange) bool {
	return s.storeSetUp || slices.ContainsFunc(s.hooks, func(hook testHook) bool { return hook.resets && hook.reaches(pos, scope) })
}

// sharedFixture is an object declared outside the tests, with the forms in
// which a test deals with it.
type sharedFixture struct {
	name       string
	collection bool // an array, an object or a class whose methods are known

	used, declared, changed, reads, sets, restored *regexp.Regexp
	undone                                         [][2]*regexp.Regexp // a change and what takes it back
}

func newFixture(name, class string) sharedFixture {
	const (
		before   = `(?:^|[^\w$.])`
		assigned = `(?:` + jsPart + `)+\s*(?:` + jsAssigns + `)`
	)
	mutates := `\s*[?!]?\s*\.\s*(?:` + jsMutators + `)\s*\(`
	quoted := regexp.QuoteMeta(name)
	assign := `\bObject\s*\.\s*assign\s*\(\s*` + quoted + `\s*,` // a second one puts back what the first changed
	operated := `(?:\+\+|--|\bdelete\s)[ \t]*` + quoted + `(?:` + jsPart + `)|` + assign
	x := sharedFixture{
		name:       name,
		collection: class == "" || jsCollection.MatchString(class),
		used:       regexp.MustCompile(`(?:^|[^\w$.]|\.\.\.)` + quoted + `(?:[^\w$:]|$)`),
		declared:   regexp.MustCompile(`\b(?:const|let|var)\s+(?:` + quoted + `\b|[{\[][^=;]*\b` + quoted + `\b[^=;]*[}\]]\s*=)|\([^()]*\b` + quoted + `\b[^()]*\)\s*=>|` + before + quoted + `\s*=>`),
		changed:    regexp.MustCompile(before + quoted + `(?:` + mutates + `|(?:\s*[?!]?\s*\.\s*[\w$]+)+\s*[?!]?\s*\.\s*(?:push|pop|shift|unshift|splice|sort)\s*\(|` + assigned + `)|` + operated),
		sets:       regexp.MustCompile(before + quoted + `((?:\s*\.\s*[\w$]+)+)\s*=[^=>]`),
		restored:   regexp.MustCompile(before + quoted + `(?:\s*\.\s*(?:clear|reset\w*)\s*\(|\s*\.\s*splice\s*\(\s*0\s*(?:\)|,\s*` + quoted + `\s*\.\s*length)|\s*\.\s*length\s*=\s*0|\s*=[^=>])|` + assign + `(?s:.*)` + assign),
	}
	method := func(names string) *regexp.Regexp {
		return regexp.MustCompile(before + quoted + `\s*\.\s*(?:` + names + `)\s*\(`)
	}
	x.undone = [][2]*regexp.Regexp{
		{method("push"), method("pop")}, {method("unshift"), method("shift")}, {method("add|set"), method("delete")},
		{x.sets, regexp.MustCompile(`\bdelete\s+` + quoted + `\s*[.\[]`)},
	}
	x.reads = x.used
	if !x.collection {
		x.changed = regexp.MustCompile(`(?:(?:^|[;{}\n]|=>)\s*(?:await\s+|void\s+)?` + quoted + mutates + `|` + before + quoted + assigned + `|` + operated + `)`)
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
		if test.Start < scope.Start || test.End > scope.End || !strings.Contains(body, x.name) || !x.used.MatchString(body) || x.declared.MatchString(body) {
			continue
		}
		if x.restored.MatchString(body) || setsTwice(x.sets, body) {
			return -1, -1, false
		}
		if x.undoes(body) {
			continue // leaves the fixture as it was, and the others may not
		}
		if changer < 0 && x.changed.MatchString(body) && (x.collection || !strings.Contains(body, "toHaveBeenCalled")) {
			changer = test.Start
		} else if reader < 0 && !x.sets.MatchString(body) && assertsOn(f, test, x.reads) {
			reader = test.Start
		}
	}
	return changer, reader, changer >= 0 && reader >= 0
}

// undoes reports a test that takes its own change back: list.push(2), then
// list.pop().
func (x sharedFixture) undoes(body string) bool {
	return slices.ContainsFunc(x.undone, func(pair [2]*regexp.Regexp) bool {
		change := pair[0].FindStringIndex(body)
		return change != nil && pair[1].MatchString(body[change[1]:])
	})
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
	texts  []string               // the same with the strings
	resets bool                   // calls a function of another file that puts a store back
}

// resetsStore reports a function of another file named as one that puts a
// store back.
func resetsStore(f patternkit.JsFlat, name string) bool {
	if !jsResetName.MatchString(name) || jsToolReset.MatchString(name) {
		return false
	}
	_, local := functionText(f, name)
	return !local
}

// jsReceiver returns the name a method that starts after code is called on.
func jsReceiver(code string) string {
	receiver, dotted := strings.CutSuffix(strings.TrimRight(code, " \t\r\n"), ".")
	if !dotted {
		return ""
	}
	return receiver[strings.LastIndexFunc(receiver, func(c rune) bool { return c != '$' && (c > 127 || !patternkit.IsWordChar(byte(c))) })+1:]
}

func newTestHook(f patternkit.JsFlat, pos int, span patternkit.JsSpanRange) testHook {
	hook := testHook{suite: patternkit.JsSpanRange{End: len(f.Code)}, bodies: []string{f.Code[span.Start:span.End]}, texts: []string{f.Text[span.Start:span.End]}}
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
		if body, ok := functionSpan(f, name); ok {
			hook.bodies = append(hook.bodies, f.Code[body.Start:body.End])
			hook.texts = append(hook.texts, f.Text[body.Start:body.End])
		} else if resetsStore(f, name) {
			hook.resets = true // beforeEach(resetDatabase)
		}
	}
	tools := make(map[string]bool)
	for _, m := range jsToolMade.FindAllStringSubmatch(f.Code, -1) {
		tools[m[1]] = true
	}
	for _, body := range hook.bodies {
		hook.resets = hook.resets || jsRowsDelete.MatchString(body)
		for _, m := range jsAnyCall.FindAllStringSubmatchIndex(body, -1) {
			hook.resets = hook.resets || resetsStore(f, body[m[2]:m[3]]) && !tools[jsReceiver(body[:m[2]])] && !jsToolCall.MatchString(body[:m[2]])
		}
	}
	hook.resets = hook.resets || slices.ContainsFunc(hook.texts, sqlReset.MatchString)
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

// namesAny reports a hook with one of the strings the fixture is made with: the
// file of new FileStore('/tmp/x').
func (h testHook) namesAny(literals []string) bool {
	return slices.ContainsFunc(h.texts, func(text string) bool {
		return slices.ContainsFunc(literals, func(literal string) bool { return strings.Contains(text, literal) })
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
