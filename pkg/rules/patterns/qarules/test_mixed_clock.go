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
//	func fixture(t *testing.T) (Hooks, time.Time) {
//		now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
//		return Hooks{Now: func() time.Time { return now }}, now
//	}
//
//	func TestOldFile(t *testing.T) {
//		h, _ := fixture(t)
//		old := time.Now().Add(-200 * time.Hour)   // 200 h before today, not before the fixture's noon
//		os.Chtimes(path, old, old)
//		if !Old(h, path, 168*time.Hour) { t.Fatal(...) }
//	}
//
// The gap between the two clocks grows by the day: the test passes while the
// margin lasts and then fails for everyone, with no change made. The fixed
// clock is a time.Date with a literal year the code is given as its clock: as
// a Now or Clock field, or as the result of a func literal. The test either
// gives it so itself, or calls a function of its package that gives it and
// also returns the fixed moment - and throws that moment away into _. A test
// that only holds a fixed date, or calls a helper whose clock it never asks
// for, is left alone: the code it runs may well read the real clock. So is a
// test that sets the clock of the code back to a moving one. The data are
// dated by time.Now().Add or time.Now().AddDate; a deadline is no data: a
// moment passed to a function of a Deadline, or kept in a variable named for a
// deadline, a timeout or an end, is left alone. Date the data from the fixed
// clock instead.
type TestMixesFixedAndRealClockRule struct {
	*rules.BaseRule
	// fixed maps a directory to its functions that give the code a fixed
	// clock, each with the places of its results that hold the fixed moment.
	fixed map[string]map[string]map[int]bool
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

// UseProjectFiles finds, per directory, the functions that give the code a
// fixed clock and return the fixed moment. A name declared more than once
// (build tags) keeps only the places every declaration returns it at.
func (r *TestMixesFixedAndRealClockRule) UseProjectFiles(files []*core.FileContext) {
	r.fixed = make(map[string]map[string]map[int]bool)
	seen := make(map[string]map[string]bool)
	for _, ctx := range files {
		if !ctx.IsGoFile() || !ctx.HasGoAST() {
			continue
		}
		dir := filepath.Dir(ctx.Path)
		if r.fixed[dir] == nil {
			r.fixed[dir] = make(map[string]map[int]bool)
			seen[dir] = make(map[string]bool)
		}
		for _, decl := range ctx.GoAST.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Body == nil {
				continue
			}
			var places map[int]bool
			if bound := fixedNames(fn.Body); givesFixedClock(fn.Body, bound) {
				places = fixedResults(fn.Body, bound)
			}
			name := fn.Name.Name
			if seen[dir][name] {
				places = intersect(r.fixed[dir][name], places)
			}
			seen[dir][name] = true
			r.fixed[dir][name] = places
		}
	}
}

func intersect(a, b map[int]bool) map[int]bool {
	both := make(map[int]bool)
	for k := range a {
		if b[k] {
			both[k] = true
		}
	}
	return both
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
		bound := fixedNames(fn.Body)
		if !givesFixedClock(fn.Body, bound) && !dropsFixedMoment(fn.Body, fixed) || resetsClock(fn.Body, bound) {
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

// dropsFixedMoment reports a body that calls a function giving the code a
// fixed clock and throws the fixed moment it returns into _.
func dropsFixedMoment(body *ast.BlockStmt, fixed map[string]map[int]bool) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if found || !ok || len(assign.Rhs) != 1 || len(assign.Lhs) < 2 {
			return !found
		}
		call, ok := ast.Unparen(assign.Rhs[0]).(*ast.CallExpr)
		if !ok {
			return true
		}
		id, ok := ast.Unparen(call.Fun).(*ast.Ident)
		if !ok {
			return true
		}
		for i, lhs := range assign.Lhs {
			if blank, isIdent := lhs.(*ast.Ident); isIdent && blank.Name == "_" && fixed[id.Name][i] {
				found = true
			}
		}
		return !found
	})
	return found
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

// fixedNames returns the names a body binds to a fixed date, its own
// statements and those of its func literals alike.
func fixedNames(body *ast.BlockStmt) map[string]bool {
	names := make(map[string]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			if len(n.Lhs) == len(n.Rhs) {
				for i, lhs := range n.Lhs {
					if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" && fixedDate(n.Rhs[i]) {
						names[id.Name] = true
					}
				}
			}
		case *ast.ValueSpec:
			for i, name := range n.Names {
				if i < len(n.Values) && name.Name != "_" && fixedDate(n.Values[i]) {
					names[name.Name] = true
				}
			}
		}
		return true
	})
	return names
}

// fixedMoment reports a fixed date or a name bound to one.
func fixedMoment(e ast.Expr, bound map[string]bool) bool {
	if id, ok := ast.Unparen(e).(*ast.Ident); ok {
		return bound[id.Name]
	}
	return fixedDate(e)
}

// fixedClock reports a value that, given as a clock, stands still: a fixed
// moment or a func literal returning one.
func fixedClock(e ast.Expr, bound map[string]bool) bool {
	if lit, ok := ast.Unparen(e).(*ast.FuncLit); ok {
		return returnsFixedMoment(lit.Body, bound)
	}
	return fixedMoment(e, bound)
}

// givesFixedClock reports a body that gives the code a fixed clock: a func
// literal returning a fixed moment, or a fixed moment set as a Now or Clock
// field.
func givesFixedClock(body *ast.BlockStmt, bound map[string]bool) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncLit:
			found = found || returnsFixedMoment(n.Body, bound)
		case *ast.KeyValueExpr:
			if key, ok := n.Key.(*ast.Ident); ok && clockName(key.Name) && fixedMoment(n.Value, bound) {
				found = true
			}
		case *ast.AssignStmt:
			if len(n.Lhs) == len(n.Rhs) {
				for i, lhs := range n.Lhs {
					if sel, ok := lhs.(*ast.SelectorExpr); ok && clockName(sel.Sel.Name) && fixedMoment(n.Rhs[i], bound) {
						found = true
					}
				}
			}
		}
		return !found
	})
	return found
}

// resetsClock reports a body that sets the clock field of the code to a
// moving one, time.Now or a func literal of its own.
func resetsClock(body *ast.BlockStmt, bound map[string]bool) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if assign, ok := n.(*ast.AssignStmt); ok && len(assign.Lhs) == len(assign.Rhs) {
			for i, lhs := range assign.Lhs {
				if sel, isSel := lhs.(*ast.SelectorExpr); isSel && clockName(sel.Sel.Name) && !fixedClock(assign.Rhs[i], bound) {
					found = true
				}
			}
		}
		return !found
	})
	return found
}

// returnsFixedMoment reports a function body whose single result is a fixed
// moment.
func returnsFixedMoment(body *ast.BlockStmt, bound map[string]bool) bool {
	found := false
	patternkit.InspectOwn(body, func(n ast.Node) bool {
		if ret, ok := n.(*ast.ReturnStmt); ok && len(ret.Results) == 1 && fixedMoment(ret.Results[0], bound) {
			found = true
		}
		return !found
	})
	return found
}

// fixedResults returns the places of the results that every return of a
// function body fills with a fixed moment.
func fixedResults(body *ast.BlockStmt, bound map[string]bool) map[int]bool {
	var places map[int]bool
	patternkit.InspectOwn(body, func(n ast.Node) bool {
		ret, ok := n.(*ast.ReturnStmt)
		if !ok {
			return true
		}
		here := make(map[int]bool)
		for i, res := range ret.Results {
			if fixedMoment(res, bound) {
				here[i] = true
			}
		}
		if places == nil {
			places = here
		} else {
			places = intersect(places, here)
		}
		return true
	})
	return places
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
