package qarules

import (
	"go/ast"
	"go/token"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() {
	rules.Register(NewTestMixesFixedAndRealClockRule())
}

// TestMixesFixedAndRealClockRule detects a Go test that runs the code on a
// fixed clock and dates its data from the real one:
//
//	func fixture(t *testing.T) Hooks {
//		now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
//		return Hooks{Now: func() time.Time { return now }}
//	}
//
//	func TestOldFile(t *testing.T) {
//		h := fixture(t)
//		old := time.Now().Add(-200 * time.Hour)   // 200 h before today, not before the fixture's noon
//		os.Chtimes(path, old, old)
//		if !Old(h, path, 168*time.Hour) { t.Fatal(...) }
//	}
//
// The gap between the two clocks grows by the day: the test passes while the
// margin lasts and then fails for everyone, with no change made. The fixed
// clock is a time.Date with a literal year bound to a name with "now" or
// "clock" in it, set as a Now or Clock field, or returned by a func literal -
// in the test, or in a function of the package the test calls, directly or
// through others. The data are dated by time.Now().Add or time.Now().AddDate;
// a deadline is no data: a moment passed to a function of a Deadline, or kept
// in a variable named for a deadline, a timeout or an end, is left alone.
// Date the data from the fixed clock instead.
type TestMixesFixedAndRealClockRule struct {
	*rules.BaseRule
	// fixed maps a directory to the names of its functions that set a fixed
	// clock, themselves or through a function they call.
	fixed map[string]map[string]bool
}

// NewTestMixesFixedAndRealClockRule creates the rule
func NewTestMixesFixedAndRealClockRule() *TestMixesFixedAndRealClockRule {
	return &TestMixesFixedAndRealClockRule{BaseRule: rules.NewBaseRule(
		"test-mixes-fixed-and-real-clock",
		"patterns",
		"Detects a Go test that runs the code on a fixed clock (time.Date) and dates its data from time.Now() — the gap grows by the day and the test starts failing at a set hour",
		core.SeverityMedium,
	)}
}

// fixedClockDecl is what the rule needs of a function declaration.
type fixedClockDecl struct {
	sets    bool
	callees map[string]bool
}

// UseProjectFiles finds, per directory, the functions that set a fixed clock.
func (r *TestMixesFixedAndRealClockRule) UseProjectFiles(files []*core.FileContext) {
	r.fixed = make(map[string]map[string]bool)
	decls := make(map[string]map[string][]fixedClockDecl)
	for _, ctx := range files {
		if !ctx.IsGoFile() || !ctx.HasGoAST() {
			continue
		}
		dir := filepath.Dir(ctx.Path)
		if decls[dir] == nil {
			decls[dir] = make(map[string][]fixedClockDecl)
		}
		for _, decl := range ctx.GoAST.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
				sets := setsFixedClock(fn.Body) || clockName(fn.Name.Name) && returnsFixedDate(fn.Body)
				decls[dir][fn.Name.Name] = append(decls[dir][fn.Name.Name], fixedClockDecl{sets: sets, callees: calledNames(fn.Body)})
			}
		}
	}
	for dir, byName := range decls {
		fixed := make(map[string]bool)
		for changed := true; changed; {
			changed = false
			for name, list := range byName {
				if fixed[name] {
					continue
				}
				every := len(list) > 0
				for _, d := range list {
					every = every && (d.sets || callsAny(d.callees, fixed))
				}
				if every {
					fixed[name] = true
					changed = true
				}
			}
		}
		r.fixed[dir] = fixed
	}
}

func callsAny(callees, names map[string]bool) bool {
	for name := range callees {
		if names[name] {
			return true
		}
	}
	return false
}

// ResetState drops what UseProjectFiles found.
func (r *TestMixesFixedAndRealClockRule) ResetState() { r.fixed = nil }

// AnalyzeFile reports the data a test dates from time.Now() while it runs the
// code on a fixed clock.
func (r *TestMixesFixedAndRealClockRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if !goTestFile(ctx) {
		return nil
	}
	fixed := r.fixed[filepath.Dir(ctx.Path)]
	bodies := testingBodies(ctx.GoAST)
	var violations []*core.Violation
	for _, decl := range ctx.GoAST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || len(bodiesWithin(bodies, fn)) == 0 {
			continue
		}
		if !setsFixedClock(fn.Body) && !callsAny(calledNames(fn.Body), fixed) {
			continue
		}
		deadlines := deadlineMoments(fn.Body)
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || deadlines[call] || !datesFromNow(call) {
				return true
			}
			line := ctx.LineFor(call)
			if ctx.IsSuppressed(line, r.Name()) {
				return true
			}
			violations = append(violations, patternkit.SqlViolation(r.BaseRule, ctx, line,
				"Test dates data from time.Now() while it runs the code on a fixed clock (time.Date) — the gap grows by the day and the test starts failing at a set hour",
				"Date the data from the fixed clock the code is given"))
			return true
		})
	}
	return violations
}

// datesFromNow reports time.Now().Add(…) and time.Now().AddDate(…).
func datesFromNow(call *ast.CallExpr) bool {
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	return ok && (sel.Sel.Name == "Add" || sel.Sel.Name == "AddDate") && patternkit.IsTimeNowCall(ast.Unparen(sel.X))
}

// deadlineName matches a variable that keeps when to stop, not data.
var deadlineName = regexp.MustCompile(`(?i)deadline|timeout|until|expire|stop|end$`)

// deadlineMoments returns the moments of a body that bound a wait: passed to a
// function of a Deadline (context.WithDeadline, conn.SetReadDeadline) or kept
// in a variable named for a deadline.
func deadlineMoments(body *ast.BlockStmt) map[*ast.CallExpr]bool {
	moments := make(map[*ast.CallExpr]bool)
	mark := func(e ast.Expr) {
		if call, ok := ast.Unparen(e).(*ast.CallExpr); ok {
			moments[call] = true
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			if strings.Contains(calledName(n), "Deadline") {
				for _, arg := range n.Args {
					mark(arg)
				}
			}
		case *ast.AssignStmt:
			if len(n.Lhs) != len(n.Rhs) {
				return true
			}
			for i, lhs := range n.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && deadlineName.MatchString(id.Name) {
					mark(n.Rhs[i])
				}
			}
		case *ast.ValueSpec:
			for i, name := range n.Names {
				if i < len(n.Values) && deadlineName.MatchString(name.Name) {
					mark(n.Values[i])
				}
			}
		}
		return true
	})
	return moments
}

func calledName(call *ast.CallExpr) string {
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		return fun.Name
	case *ast.SelectorExpr:
		return fun.Sel.Name
	}
	return ""
}

// clockName reports a name that says it holds the current moment.
func clockName(name string) bool {
	lower := strings.ToLower(name)
	return strings.Contains(lower, "now") || strings.Contains(lower, "clock")
}

// setsFixedClock reports a body that binds a fixed date as the current moment:
// to a name with "now" or "clock" in it, to a Now or Clock field, or as the
// result of a func literal - a clock.
func setsFixedClock(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		switch n := n.(type) {
		case *ast.AssignStmt:
			if len(n.Lhs) == len(n.Rhs) {
				for i, lhs := range n.Lhs {
					if id, ok := lhs.(*ast.Ident); ok && clockName(id.Name) && fixedDate(n.Rhs[i]) {
						found = true
					}
				}
			}
		case *ast.ValueSpec:
			for i, name := range n.Names {
				if i < len(n.Values) && clockName(name.Name) && fixedDate(n.Values[i]) {
					found = true
				}
			}
		case *ast.KeyValueExpr:
			if key, ok := n.Key.(*ast.Ident); ok && clockName(key.Name) && fixedDate(n.Value) {
				found = true
			}
		case *ast.FuncLit:
			if returnsFixedDate(n.Body) {
				found = true
			}
		}
		return true
	})
	return found
}

// returnsFixedDate reports a function body that returns a fixed date.
func returnsFixedDate(body *ast.BlockStmt) bool {
	found := false
	patternkit.InspectOwn(body, func(n ast.Node) bool {
		if ret, ok := n.(*ast.ReturnStmt); ok && len(ret.Results) == 1 && fixedDate(ret.Results[0]) {
			found = true
		}
		return !found
	})
	return found
}

// fixedDate reports time.Date with a literal year, also through a method
// returning the same or a shifted moment (wallClockViews, AddDate).
func fixedDate(e ast.Expr) bool {
	for {
		call, ok := ast.Unparen(e).(*ast.CallExpr)
		if !ok {
			return false
		}
		sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
		if !ok {
			return false
		}
		if pkg, isIdent := sel.X.(*ast.Ident); isIdent && pkg.Name == "time" && sel.Sel.Name == "Date" {
			if len(call.Args) != 8 {
				return false
			}
			year, isLit := ast.Unparen(call.Args[0]).(*ast.BasicLit)
			return isLit && year.Kind == token.INT
		}
		if !wallClockViews[sel.Sel.Name] && sel.Sel.Name != "AddDate" {
			return false
		}
		e = sel.X
	}
}

// ReportsOn reports whether TestMixesFixedAndRealClockRule can report on this file.
func (r *TestMixesFixedAndRealClockRule) ReportsOn(ctx *core.FileContext) bool {
	return ctx.IsGoFile()
}
