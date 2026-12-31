package frontendrules

import (
	"go/ast"
	"go/token"
	"go/types"
	"regexp"
	"slices"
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
	// jsStateChange is a step that may enable the control.
	jsStateChange = regexp.MustCompile(`\.\s*(?:fill|check|uncheck|setChecked|selectOption|type|pressSequentially|press|clear|setInputFiles|reload|goto|removeAttribute)\s*\(`)
	jsForcedClick = regexp.MustCompile(`\.\s*(?:(?:click|dblclick|tap)\s*\(\s*\{[^}]*\bforce\s*:\s*true\b|dispatchEvent\s*\(\s*['"]click['"]|evaluate\s*\(\s*\(?\s*[\w$]+\s*(?::[^)=]*)?\)?\s*=>\s*(?:\(\s*[\w$]+\s+as\s+\w+\s*\)|[\w$]+)\s*\.\s*click\s*\()`)
)

// AnalyzeFile reports the forced clicks of a test file.
func (r *ForcedClickPastDisabledRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if !frontendTestFile(ctx) || !jsExpectState.Match(ctx.Content) {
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
		start := patternkit.JsReceiverStart(f.Code, m[0])
		call, negated := strings.CutSuffix(f.Code[start:m[0]], ".not")
		open := strings.IndexByte(call, '(')
		if !strings.HasPrefix(call, "expect") || open < 0 || !strings.HasSuffix(call, ")") {
			continue
		}
		states = append(states, state{pos: m[0], control: patternkit.JsCompact(f.Text[start+open+1 : start+len(call)-1]), disabled: (f.Code[m[2]:m[3]] == "toBeDisabled") != negated})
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
				disabled = s.disabled && !jsStateChange.MatchString(f.Code[s.pos:m[0]])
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
// list the two are different elements. A text read anew, of a page or a buffer,
// may have changed when something else runs between the two checks.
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
	pos     int
	block   any // the block the check stands in
	text    string
	absent  string
	line    int
	anyCase bool // the case of letters does not matter
}

var (
	jsNegativeContain = regexp.MustCompile(`\.\s*not\s*\.\s*(toContainText|toContain)\s*\(\s*(?:'([^'\\\n]+)'|"([^"\\\n]+)"|` + "`([^`\\\\$\\n]+)`" + `)\s*[,)]`)
	jsLocator         = regexp.MustCompile(`^\s*\.\s*not\s*\.\s*toContainText`)
	// jsTextCall, jsTextStep and jsTextField are what an expression that is a
	// string ends with: a call that makes one, a call that gives a string of a
	// string, a field that holds one.
	jsTextCall   = regexp.MustCompile(`(?:\.\s*(?:text|content|toString|join)|\bJSON\s*\.\s*stringify|\breadFileSync|\brenderTo\w*String|(?:^|[^\w$.])String)\s*$`)
	jsStringType = regexp.MustCompile(`^\s*:\s*string\s*=`)
	jsTextStep   = regexp.MustCompile(`\??\.\s*(?:trim|trimStart|trimEnd|toLowerCase|toUpperCase|replace|replaceAll|slice|substring|normalize)\s*$`)
	jsTextField  = regexp.MustCompile(`\.\s*(?:innerHTML|innerText|textContent|outerHTML|stdout|stderr|message|text)\s*!?$`)
	// jsTextTerm is what a text is summed of, though alone it may be an object.
	jsTextTerm = regexp.MustCompile(`(?:^|\.)\s*(?:body|html|stdout|stderr|output)\s*!?$`)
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
				long.absent == short.absent || long.anyCase && !short.anyCase || assigned(long.text, min(long.pos, short.pos), max(long.pos, short.pos)) {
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
		if f.Code[m[2]:m[3]] == "toContain" && !jsHoldsText(f, start+open+1, strings.LastIndexByte(f.Code[:m[0]], ')'), m[0]) {
			continue
		}
		absent := ""
		for g := 4; g < len(m); g += 2 {
			if m[g] >= 0 {
				absent = f.Text[m[g]:m[g+1]]
			}
		}
		asserts = append(asserts, negativeAssert{
			pos: m[0], block: f.EnclosingBrace(m[0]), text: patternkit.JsCompact(text), absent: absent, line: f.Line(m[0]),
			anyCase: strings.Contains(f.Code[m[1]:f.ExpressionEnd(m[1], len(f.Code))], "ignoreCase"),
		})
	}
	return asserts, func(text string, from, to int) bool {
		if patternkit.JsIdentifier.MatchString(text) && declaresVariable(f.Code[:from], text) && !jsLocator.MatchString(f.Code[from:min(len(f.Code), from+40)]) {
			return regexp.MustCompile(`(?:^|[^\w$.])` + text + `\s*\+?=[^=>]`).MatchString(f.Code[from:to])
		}
		return !onlyExpects(f, from, to)
	}
}

func declaresVariable(code, name string) bool {
	for range variableOffsets(code, name) {
		return true
	}
	return false
}

// onlyExpects reports code with nothing but assertions in it: the rest of the
// one at from, and whole ones.
func onlyExpects(f patternkit.JsFlat, from, to int) bool {
	for pos := f.ExpressionEnd(from, to); pos < to; {
		rest := f.Code[pos:to]
		if trimmed := strings.TrimLeft(rest, "; \t\r\n"); len(trimmed) < len(rest) {
			pos += len(rest) - len(trimmed)
			continue
		}
		if !strings.HasPrefix(strings.TrimPrefix(rest, "await "), "expect") && rest[0] != '.' {
			return false
		}
		pos = f.ExpressionEnd(pos, to)
	}
	return true
}

// jsHoldsText reports an expression known to be a string: it makes one itself,
// or it is a name defined before by an expression that does.
func jsHoldsText(f patternkit.JsFlat, start, end, before int) bool {
	text := strings.TrimSpace(f.Code[start:end])
	if !patternkit.JsIdentifier.MatchString(text) {
		return jsMakesText(f, start, end)
	}
	from := -1
	for at := range variableOffsets(f.Code[:before], text) {
		if value, ok := jsAssignedValue(f.Code[:before], at+len(text)); ok {
			from = value
			if jsStringType.MatchString(f.Code[at+len(text) : value]) {
				return true
			}
		}
	}
	if from < 0 {
		return false
	}
	stop := f.ExpressionEnd(from, before)
	for { // a chain goes on from the next line
		next := strings.TrimLeft(f.Code[stop:before], " \t\r\n")
		if !strings.HasPrefix(next, ".") && !strings.HasPrefix(next, "?.") && !strings.HasPrefix(next, "+") {
			break
		}
		stop = f.ExpressionEnd(before-len(next), before)
	}
	return jsMakesText(f, from, stop)
}

// jsMakesText reports an expression that is a string by its last step.
func jsMakesText(f patternkit.JsFlat, start, end int) bool {
	for end > start && strings.ContainsRune(" \t\r\n;", rune(f.Code[end-1])) {
		end--
	}
	for start < end && strings.ContainsRune(" \t\r\n", rune(f.Code[start])) {
		start++
	}
	if rest, ok := strings.CutPrefix(f.Code[start:end], "await "); ok {
		start = end - len(rest)
	}
	depth, open := 0, -1
	for i := start; i < end; i++ {
		switch f.Code[i] {
		case '(', '[', '{':
			if depth == 0 {
				open = i
			}
			depth++
		case ')', ']', '}':
			depth--
		case '+': // a sum with a text in it is a text
			if depth == 0 && i > start && f.Code[i-1] != '+' && i+1 < end && f.Code[i+1] != '+' {
				return jsMakesText(f, start, i) || jsMakesText(f, i+1, end) || jsTextTerm.MatchString(strings.TrimSpace(f.Code[start:i]))
			}
		}
	}
	if start == end {
		return false
	}
	switch f.Text[start] {
	case '\'', '"', '`':
		if strings.IndexByte(f.Text[start+1:end], f.Text[start]) == end-start-2 {
			return true
		}
	}
	if f.Code[end-1] != ')' || open < 0 {
		return jsTextField.MatchString(f.Code[start:end])
	}
	if open == start {
		return jsMakesText(f, start+1, end-1)
	}
	if step := jsTextStep.FindStringIndex(f.Code[start:open]); step != nil {
		return jsMakesText(f, start, start+step[0])
	}
	return jsTextCall.MatchString(f.Code[start:open])
}

func goNegativeAsserts(ctx *core.FileContext) ([]negativeAssert, func(string, int, int) bool) {
	var asserts []negativeAssert
	texts := make(map[*ast.FuncDecl]map[string]bool) // false: also the name of something else
	assignments := make(map[string][]int)
	var others []int // statements that are no assertions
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
				made := len(assign.Lhs) == len(assign.Rhs) && goMakesText(assign.Rhs[i])
				if other, known := texts[fn][name]; made && !known {
					texts[fn][name] = true
				} else if !made && assign.Tok == token.DEFINE && (other || !known) {
					texts[fn][name] = false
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
				if !ok || !goAssertion(expr.X) {
					others = append(others, int(stmt.Pos()))
				}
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
		changes := assignments[text]
		if !token.IsIdentifier(text) {
			changes = others // read anew: buf.String()
		}
		return slices.ContainsFunc(changes, func(pos int) bool { return from < pos && pos < to })
	}
}

// goAssertion reports a call of testify.
func goAssertion(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := selector.X.(*ast.Ident)
	return ok && (pkg.Name == "assert" || pkg.Name == "require")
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
