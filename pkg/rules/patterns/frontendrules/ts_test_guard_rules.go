package frontendrules

import (
	"go/ast"
	"go/token"
	"go/types"
	"regexp"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() {
	rules.Register(NewForcedClickPastDisabledRule())
	rules.Register(NewSubsumedNegativeAssertRule())
}

// ForcedClickPastDisabledRule detects a browser test that finds a control
// disabled and then clicks it past that state:
//
//	await expect(submit).toBeDisabled()
//	await submit.click({ force: true })
//	expect(requests).toHaveLength(1)
//
// The forced click, a dispatched event and a click() of the element inside
// evaluate go around the guard the test is about, so what follows proves
// nothing of it. The refused click is the proof:
// expect(submit.click({ timeout: 300 })).rejects.toThrow().
type ForcedClickPastDisabledRule struct {
	*rules.BaseRule
}

// NewForcedClickPastDisabledRule creates the rule
func NewForcedClickPastDisabledRule() *ForcedClickPastDisabledRule {
	return &ForcedClickPastDisabledRule{BaseRule: rules.NewBaseRule(
		"forced-click-past-disabled",
		"patterns",
		"Detects a test that checks a control is disabled and then clicks it by force — the click goes around the guard under test",
		core.SeverityMedium,
	)}
}

var (
	jsExpectState = regexp.MustCompile(`\.\s*(toBeDisabled|toBeEnabled)\s*\(`)
	jsForcedClick = regexp.MustCompile(`\.\s*(?:(?:click|dblclick|tap)\s*\(\s*\{[^}]*\bforce\s*:\s*true\b|dispatchEvent\s*\(\s*['"]click['"]|evaluate\s*\(\s*\(?\s*[\w$]+\s*(?::[^)=]*)?\)?\s*=>\s*(?:\(\s*[\w$]+\s+as\s+\w+\s*\)|[\w$]+)\s*\.\s*click\s*\()`)
)

// AnalyzeFile reports the forced clicks of a test file.
func (r *ForcedClickPastDisabledRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if !frontendTestFile(ctx) || !strings.Contains(string(ctx.Content), "toBeDisabled") {
		return nil
	}
	f := patternkit.NewJSFlat(ctx)
	type state struct {
		pos      int
		control  string
		disabled bool
	}
	var states []state
	for _, m := range jsExpectState.FindAllStringSubmatchIndex(f.Code, -1) {
		call := f.Code[patternkit.JsReceiverStart(f.Code, m[0]):m[0]]
		start := patternkit.JsReceiverStart(f.Code, m[0])
		open := strings.IndexByte(call, '(')
		if !strings.HasPrefix(call, "expect") || open < 0 || !strings.HasSuffix(call, ")") {
			continue // also .not: the opposite is not the state the click goes around
		}
		states = append(states, state{pos: m[0], control: patternkit.JsCompact(f.Text[start+open+1 : m[0]-1]), disabled: f.Code[m[2]:m[3]] == "toBeDisabled"})
	}
	var violations []*core.Violation
	for _, m := range jsForcedClick.FindAllStringIndex(f.Text, -1) {
		if f.Code[m[0]] != '.' {
			continue // in a string
		}
		control := patternkit.JsCompact(f.Text[patternkit.JsReceiverStart(f.Code, m[0]):m[0]])
		disabled := false
		for _, s := range states {
			if s.pos < m[0] && s.control == control && sameTest(f, s.pos, m[0]) {
				disabled = s.disabled
			}
		}
		if disabled {
			violations = patternkit.JsReport(violations, r.BaseRule, ctx, f.Line(m[0]),
				"The test found "+control+" disabled and clicks it past that state — the guard under test is not exercised",
				"Expect the ordinary click to be refused: expect("+control+".click({ timeout: 300 })).rejects.toThrow()")
		}
	}
	return violations
}

// sameTest reports two places of one function.
func sameTest(f patternkit.JsFlat, first, second int) bool {
	a, okA := f.EnclosingFunction(first)
	b, okB := f.EnclosingFunction(second)
	return okA && okB && a.Brace == b.Brace
}

// SubsumedNegativeAssertRule detects two checks that a text does not hold a
// string, where one string contains the other:
//
//	expect(blob).not.toContain('credential')
//	expect(blob).not.toContain('credential_ref')
//
// A text without the shorter string cannot hold the longer one: the second
// check never decides anything and looks like coverage. Only texts count: in a
// list the two are different elements.
type SubsumedNegativeAssertRule struct {
	*rules.BaseRule
}

// NewSubsumedNegativeAssertRule creates the rule
func NewSubsumedNegativeAssertRule() *SubsumedNegativeAssertRule {
	return &SubsumedNegativeAssertRule{BaseRule: rules.NewBaseRule(
		"subsumed-negative-assert",
		"patterns",
		"Detects a check that a text does not hold a string next to a check for a part of that string — the longer one can never fail on its own",
		core.SeverityLow,
	)}
}

// negativeAssert is a check that a text does not hold a string.
type negativeAssert struct {
	pos    int
	block  any // the block the check stands in
	text   string
	absent string
	line   int
}

var (
	jsNegativeContain = regexp.MustCompile(`\.\s*not\s*\.\s*(toContainText|toContain)\s*\(\s*(?:'([^'\\\n]+)'|"([^"\\\n]+)"|` + "`([^`\\\\$\\n]+)`" + `)\s*[,)]`)
	// jsTextValue is an expression that makes a string.
	jsTextValue = regexp.MustCompile("`|" + `['"]\s*\+|\+\s*['"]|\.text\s*\(|\.content\s*\(|\.toString\s*\(|\.join\s*\(|JSON\.stringify\s*\(|readFileSync\s*\(|renderTo\w*String\s*\(|\bString\s*\(|\.(?:innerHTML|innerText|textContent|outerHTML|stdout|stderr|body|message|text)\b\s*(?:[;,)+]|$)`)
)

// AnalyzeFile reports the subsumed checks of a test file.
func (r *SubsumedNegativeAssertRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	var asserts []negativeAssert
	assigned := func(string, int, int) bool { return false }
	switch {
	case ctx.HasGoAST():
		if !strings.HasSuffix(ctx.RelPath, "_test.go") {
			return nil
		}
		asserts, assigned = goNegativeAsserts(ctx)
	case frontendTestFile(ctx) && strings.Contains(string(ctx.Content), "toContain"):
		asserts, assigned = jsNegativeAsserts(patternkit.NewJSFlat(ctx))
	}
	var violations []*core.Violation
	for i, long := range asserts {
		for j, short := range asserts {
			if i == j || long.block != short.block || long.text != short.text || !strings.Contains(long.absent, short.absent) ||
				long.absent == short.absent || assigned(long.text, min(long.pos, short.pos), max(long.pos, short.pos)) {
				continue
			}
			violations = patternkit.JsReport(violations, r.BaseRule, ctx, long.line,
				"A text without "+quoted(short.absent)+" cannot hold "+quoted(long.absent)+" — this check never decides anything",
				"Remove it, or check for what the shorter string does not cover")
			break
		}
	}
	return violations
}

func quoted(text string) string { return "\"" + text + "\"" }

func jsNegativeAsserts(f patternkit.JsFlat) ([]negativeAssert, func(string, int, int) bool) {
	var asserts []negativeAssert
	for _, m := range jsNegativeContain.FindAllStringSubmatchIndex(f.Text, -1) {
		if f.Code[m[0]] != '.' {
			continue
		}
		start := patternkit.JsReceiverStart(f.Code, m[0])
		open := strings.IndexByte(f.Code[start:m[0]], '(')
		if open < 0 || !strings.HasPrefix(f.Code[start:], "expect") {
			continue
		}
		text := strings.TrimSpace(f.Text[start+open+1 : strings.LastIndexByte(f.Code[:m[0]], ')')])
		if f.Code[m[2]:m[3]] == "toContain" && !jsHoldsText(f, text, m[0]) {
			continue
		}
		absent := ""
		for g := 4; g < len(m); g += 2 {
			if m[g] >= 0 {
				absent = f.Text[m[g]:m[g+1]]
			}
		}
		asserts = append(asserts, negativeAssert{pos: m[0], block: f.EnclosingBrace(m[0]), text: patternkit.JsCompact(text), absent: absent, line: f.Line(m[0])})
	}
	return asserts, func(text string, from, to int) bool {
		return regexp.MustCompile(`(?:^|[^\w$.])` + regexp.QuoteMeta(text) + `\s*\+?=[^=>]`).MatchString(f.Code[from:to])
	}
}

// jsHoldsText reports an expression known to be a string: it makes one itself,
// or it is a name defined before by an expression that does.
func jsHoldsText(f patternkit.JsFlat, text string, before int) bool {
	if jsTextValue.MatchString(text) {
		return true
	}
	if !patternkit.JsIdentifier.MatchString(text) {
		return false
	}
	definitions := regexp.MustCompile(`\b(?:const|let|var)\s+`+regexp.QuoteMeta(text)+`\s*(:\s*string\s*)?=\s*([^\n;]*)`).FindAllStringSubmatch(f.Text[:before], -1)
	if len(definitions) == 0 {
		return false
	}
	last := definitions[len(definitions)-1]
	return last[1] != "" || jsTextValue.MatchString(last[2]) && !strings.HasPrefix(strings.TrimSpace(last[2]), "[")
}

func goNegativeAsserts(ctx *core.FileContext) ([]negativeAssert, func(string, int, int) bool) {
	var asserts []negativeAssert
	texts := make(map[*ast.FuncDecl]map[string]bool)
	assignments := make(map[string][]int)
	for _, decl := range ctx.GoAST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		texts[fn] = make(map[string]bool)
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			assign, ok := node.(*ast.AssignStmt)
			if !ok {
				return true
			}
			for i, left := range assign.Lhs {
				name := types.ExprString(left)
				if assign.Tok != token.DEFINE {
					assignments[name] = append(assignments[name], int(assign.Pos()))
				}
				if len(assign.Lhs) == len(assign.Rhs) && goMakesText(assign.Rhs[i]) {
					texts[fn][name] = true
				}
			}
			return true
		})
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			block, ok := node.(*ast.BlockStmt)
			if !ok {
				return true
			}
			for _, stmt := range block.List {
				expr, ok := stmt.(*ast.ExprStmt)
				if !ok {
					continue
				}
				text, absent, ok := goNotContains(expr.X)
				if !ok || !goMakesText(text) && !texts[fn][types.ExprString(text)] {
					continue
				}
				asserts = append(asserts, negativeAssert{pos: int(expr.Pos()), block: block, text: types.ExprString(text), absent: absent, line: ctx.LineFor(expr)})
			}
			return true
		})
	}
	return asserts, func(text string, from, to int) bool {
		for _, pos := range assignments[text] {
			if from < pos && pos < to {
				return true
			}
		}
		return false
	}
}

// goNotContains reads assert.NotContains(t, text, "string") of testify, or the
// method form without t.
func goNotContains(expr ast.Expr) (ast.Expr, string, bool) {
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) < 2 {
		return nil, "", false
	}
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "NotContains" {
		return nil, "", false
	}
	args := call.Args
	if pkg, ok := selector.X.(*ast.Ident); ok && (pkg.Name == "assert" || pkg.Name == "require") && len(args) > 2 {
		args = args[1:]
	}
	absent, ok := helpers.StringLiteral(args[1])
	return args[0], absent, ok && absent != ""
}

// goMakesText reports an expression that is a string by its form.
func goMakesText(expr ast.Expr) bool {
	switch x := ast.Unparen(expr).(type) {
	case *ast.BasicLit:
		return x.Kind == token.STRING
	case *ast.BinaryExpr:
		return x.Op == token.ADD && (goMakesText(x.X) || goMakesText(x.Y))
	case *ast.CallExpr:
		switch fun := x.Fun.(type) {
		case *ast.Ident:
			return fun.Name == "string"
		case *ast.SelectorExpr:
			switch fun.Sel.Name {
			case "String", "Error":
				return len(x.Args) == 0
			case "Sprintf", "Sprint", "Sprintln":
				return types.ExprString(fun.X) == "fmt"
			}
		}
	}
	return false
}
