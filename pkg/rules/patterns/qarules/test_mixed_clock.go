package qarules

import (
	"go/ast"
	"go/token"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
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
// test that sets the clock of the value holding the fixed one back to a moving
// one. A subtest sees the fixed clock of the test around it, not that of its
// sibling. The data are dated by time.Now().Add or time.Now().AddDate, an
// expiry among them; a deadline is no data: a moment passed to a function of a
// Deadline, kept in a variable named for a deadline, a timeout or an end, or
// in one a loop of the test holds time.Now() against, is left alone. Date
// the data from the fixed clock instead.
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
			if bound := fixedNames(whole(fn.Body)); givesFixedClock(whole(fn.Body), bound) {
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
		tests := subtests(fn.Body)
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || !datesFromNow(call) || !mixesClocks(scopeAt(fn.Body, tests, call.Pos()), fixed, call) {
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

// scope walks the part of a test a dated moment belongs to.
type scope func(visit func(ast.Node) bool)

// whole walks all of a body.
func whole(body *ast.BlockStmt) scope {
	return func(visit func(ast.Node) bool) { ast.Inspect(body, visit) }
}

// scopeAt walks a test function as the moment dated at a position sees it:
// all of it but the subtests that do not hold the position - a fixture of one
// subtest is not the clock of its sibling.
func scopeAt(body *ast.BlockStmt, tests map[*ast.BlockStmt]bool, at token.Pos) scope {
	return func(visit func(ast.Node) bool) {
		ast.Inspect(body, func(n ast.Node) bool {
			if lit, ok := n.(*ast.FuncLit); ok && tests[lit.Body] && (at < lit.Body.Pos() || at >= lit.Body.End()) {
				return false
			}
			return visit(n)
		})
	}
}

// subtests returns the bodies of the subtests of a test: func literals given
// to a Run call (t.Run, b.Run).
func subtests(body *ast.BlockStmt) map[*ast.BlockStmt]bool {
	bodies := make(map[*ast.BlockStmt]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || calledName(call) != "Run" {
			return true
		}
		for _, arg := range call.Args {
			if lit, isLit := ast.Unparen(arg).(*ast.FuncLit); isLit {
				bodies[lit.Body] = true
			}
		}
		return true
	})
	return bodies
}

// mixesClocks reports a moment dated from time.Now() in a scope that runs the
// code on a fixed clock it does not set back to a moving one, unless the
// moment bounds a wait.
func mixesClocks(s scope, fixed map[string]map[int]bool, call *ast.CallExpr) bool {
	bound := fixedNames(s)
	if !givesFixedClock(s, bound) && !dropsFixedMoment(s, fixed) {
		return false
	}
	return !resetsClock(s, bound, clockCarriers(s, bound, fixed)) && !deadlineMoments(s)[call]
}

// dropsFixedMoment reports a body that calls a function giving the code a
// fixed clock and throws the fixed moment it returns into _.
func dropsFixedMoment(s scope, fixed map[string]map[int]bool) bool {
	found := false
	s(func(n ast.Node) bool {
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
var deadlineName = regexp.MustCompile(`(?i)deadline|timeout|until|stop|end$`)

// deadlineMoments returns the moments of a scope that bound a wait: passed to
// a function of a Deadline (context.WithDeadline, conn.SetReadDeadline), kept
// in a variable named for a deadline, or in one a loop holds time.Now()
// against.
func deadlineMoments(s scope) map[*ast.CallExpr]bool {
	moments := make(map[*ast.CallExpr]bool)
	mark := func(e ast.Expr) {
		if call, ok := ast.Unparen(e).(*ast.CallExpr); ok {
			moments[call] = true
		}
	}
	waits := waitNames(s)
	limit := func(name string) bool { return waits[name] || deadlineName.MatchString(name) }
	s(func(n ast.Node) bool {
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
				if id, ok := lhs.(*ast.Ident); ok && limit(id.Name) {
					mark(n.Rhs[i])
				}
			}
		case *ast.ValueSpec:
			for i, name := range n.Names {
				if i < len(n.Values) && limit(name.Name) {
					mark(n.Values[i])
				}
			}
		}
		return true
	})
	return moments
}

// waitNames returns the names a loop of a scope compares time.Now() with:
// time.Now().Before(limit), limit.After(time.Now()), time.Until(limit). A
// comparison outside a loop checks the data, it waits for nothing.
func waitNames(s scope) map[string]bool {
	names := make(map[string]bool)
	s(func(n ast.Node) bool {
		if loop, ok := n.(*ast.ForStmt); ok {
			ast.Inspect(loop, func(m ast.Node) bool {
				if call, isCall := m.(*ast.CallExpr); isCall {
					comparedWithNow(call, names)
				}
				return true
			})
		}
		return true
	})
	return names
}

// comparedWithNow adds the name a call compares time.Now() with.
func comparedWithNow(call *ast.CallExpr, names map[string]bool) {
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || len(call.Args) != 1 {
		return
	}
	arg := ast.Unparen(call.Args[0])
	switch {
	case helpers.IsIdentNamed(sel.X, "time") && sel.Sel.Name == "Until":
		if id, isIdent := arg.(*ast.Ident); isIdent {
			names[id.Name] = true
		}
	case sel.Sel.Name == "Before" || sel.Sel.Name == "After":
		if id, isIdent := arg.(*ast.Ident); isIdent && patternkit.IsTimeNowCall(ast.Unparen(sel.X)) {
			names[id.Name] = true
		}
		if id, isIdent := ast.Unparen(sel.X).(*ast.Ident); isIdent && patternkit.IsTimeNowCall(arg) {
			names[id.Name] = true
		}
	}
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

// fixedNames returns the names a scope binds to a fixed date, or to a func
// literal returning one - a fixed clock kept under a name. Its own statements
// and those of its func literals alike.
func fixedNames(s scope) map[string]bool {
	names := make(map[string]bool)
	bind := func(fixed func(ast.Expr) bool) {
		s(func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.AssignStmt:
				if len(n.Lhs) == len(n.Rhs) {
					for i, lhs := range n.Lhs {
						if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" && fixed(n.Rhs[i]) {
							names[id.Name] = true
						}
					}
				}
			case *ast.ValueSpec:
				for i, name := range n.Names {
					if i < len(n.Values) && name.Name != "_" && fixed(n.Values[i]) {
						names[name.Name] = true
					}
				}
			}
			return true
		})
	}
	bind(fixedDate)
	bind(func(e ast.Expr) bool {
		lit, ok := ast.Unparen(e).(*ast.FuncLit)
		return ok && returnsFixedMoment(lit.Body, names)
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
func givesFixedClock(s scope, bound map[string]bool) bool {
	found := false
	s(func(n ast.Node) bool {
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

// resetsClock reports a scope that sets the clock field of a value holding
// the fixed clock back to a moving one, time.Now or a func literal of its own.
func resetsClock(s scope, bound, carriers map[string]bool) bool {
	found := false
	s(func(n ast.Node) bool {
		if assign, ok := n.(*ast.AssignStmt); ok && len(assign.Lhs) == len(assign.Rhs) {
			for i, lhs := range assign.Lhs {
				if sel, isSel := lhs.(*ast.SelectorExpr); isSel && clockName(sel.Sel.Name) &&
					carriers[rootName(sel.X)] && !fixedClock(assign.Rhs[i], bound) {
					found = true
				}
			}
		}
		return !found
	})
	return found
}

// clockCarriers returns the names of a scope that hold the fixed clock: the
// results of a function giving it, a value built with it, a value whose clock
// field is set to it.
func clockCarriers(s scope, bound map[string]bool, fixed map[string]map[int]bool) map[string]bool {
	carriers := make(map[string]bool)
	s(func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			if len(n.Rhs) == 1 && len(n.Lhs) > 1 {
				if call, ok := ast.Unparen(n.Rhs[0]).(*ast.CallExpr); ok {
					if id, isIdent := ast.Unparen(call.Fun).(*ast.Ident); isIdent && len(fixed[id.Name]) > 0 {
						markClockCarrierResults(carriers, n.Lhs)
					}
				}
			}
			if len(n.Lhs) == len(n.Rhs) {
				for i, lhs := range n.Lhs {
					sel, isSel := lhs.(*ast.SelectorExpr)
					if holdsFixedClock(n.Rhs[i], bound) || isSel && clockName(sel.Sel.Name) && fixedClock(n.Rhs[i], bound) {
						carriers[rootName(lhs)] = true
					}
				}
			}
		case *ast.ValueSpec:
			for i, name := range n.Names {
				if i < len(n.Values) && holdsFixedClock(n.Values[i], bound) {
					carriers[name.Name] = true
				}
			}
		}
		return true
	})
	delete(carriers, "_")
	delete(carriers, "")
	return carriers
}

func markClockCarrierResults(carriers map[string]bool, lhs []ast.Expr) {
	for _, expr := range lhs {
		carriers[rootName(expr)] = true
	}
}

// holdsFixedClock reports a value built with the fixed clock: a func literal
// returning a fixed moment or a fixed moment set as a Now or Clock field.
func holdsFixedClock(e ast.Expr, bound map[string]bool) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncLit:
			found = found || returnsFixedMoment(n.Body, bound)
		case *ast.KeyValueExpr:
			if key, ok := n.Key.(*ast.Ident); ok && clockName(key.Name) && fixedMoment(n.Value, bound) {
				found = true
			}
		}
		return !found
	})
	return found
}

// rootName returns the variable an expression starts from: h of h.hooks.Now.
func rootName(e ast.Expr) string {
	for {
		switch x := ast.Unparen(e).(type) {
		case *ast.Ident:
			return x.Name
		case *ast.SelectorExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		default:
			return ""
		}
	}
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
