package timerules

import (
	"go/ast"
	"go/types"
	"slices"
	"sort"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() {
	rules.Register(NewDateFromLocalClockRule())
}

// NewDateFromLocalClockRule creates date-from-local-clock: a calendar date
// cut from the process's clock lands on the neighbouring day around midnight
// depending on the zone of the host the binary runs on, and disagrees with
// the dates the rest of the system takes in UTC:
//
//	snap.Date = time.Now().Format("2006-01-02")        // "today" of the host
//	at := time.Date(d.Year(), d.Month(), d.Day(), now.Hour(), now.Minute(), 0, 0, now.Location())
//
// A time normalized with UTC() or In(loc) before the cut is not reported. A
// date cut from a timestamp scanned from the database is the session zone's
// business: sql-session-timezone reports it.
func NewDateFromLocalClockRule() *DateFromLocalClockRule {
	r := &patternkit.TypedFuncRule{
		BaseRule: rules.NewBaseRule(
			"date-from-local-clock",
			"patterns",
			"Detects a calendar date formatted from time.Now() with no UTC()/In(loc), or a moment built by time.Date in the zone of time.Now() — around midnight it is another day than in UTC, depending on the host's zone",
			core.SeverityMedium,
		),
		Suggestion: "Normalize the time first: t.UTC().Format(...) (or In(loc) with the zone the date is defined in)",
	}
	r.Check = func(scope patternkit.FuncScope, fn *ast.FuncDecl) []patternkit.FuncFinding {
		defs := helpers.VarsOf{Info: scope.Info, Fn: fn}
		parents := helpers.ParentMap(fn.Body)
		var findings []patternkit.FuncFinding
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if ok && hostZoneMoment(scope.Info, defs, call) {
				findings = append(findings, patternkit.FuncFinding{Node: call, Message: "A moment is built in the zone of time.Now() — the day it falls on depends on the host's zone"})
				return true
			}
			if !ok || len(call.Args) != 1 {
				return true
			}
			sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Format" || !patternkit.IsTimeTimeType(scope.Info.TypeOf(sel.X)) || !patternkit.DateOnlyLayout(scope.Info, call.Args[0]) {
				return true
			}
			if localClock(scope.Info, defs, sel.X, 0) && !onlyText(scope.Info, fn.Body, parents, call) {
				findings = append(findings, patternkit.FuncFinding{Node: call, Message: "A calendar date is formatted from time.Now() in the host's zone — around midnight it is another day than in UTC"})
			}
			return true
		})
		return findings
	}
	return &DateFromLocalClockRule{TypedFuncRule: r}
}

// DateFromLocalClockRule is date-from-local-clock: the typed check of
// production code, and for tests, which are not type-checked, a syntactic
// one against the project's business-day helper.
type DateFromLocalClockRule struct {
	*patternkit.TypedFuncRule
}

// AnalyzeGoProject runs the typed check, then the check of the test files.
func (r *DateFromLocalClockRule) AnalyzeGoProject(ctx *core.GoProjectContext) ([]*core.Violation, error) {
	violations, err := r.TypedFuncRule.AnalyzeGoProject(ctx)
	if err != nil {
		return nil, err
	}
	helpers := todayHelpers(ctx.Files)
	if len(helpers) == 0 {
		return violations, nil
	}
	for _, file := range ctx.Files {
		violations = append(violations, r.hostClockToday(file, helpers[0])...)
	}
	return violations, nil
}

// dateWords name a calendar day in a helper's name; the other words of the
// name are what the date is of (TodayOrderDate: orders).
var dateWords = map[string]bool{"today": true, "date": true, "day": true, "get": true, "current": true}

// helperNouns returns the words of a helper's name that are not about the day.
func helperNouns(helper string) []string {
	_, name, _ := strings.Cut(helper, ".")
	var nouns []string
	for _, word := range helpers.IdentifierWords(name) {
		if !dateWords[strings.ToLower(word)] {
			nouns = append(nouns, strings.ToLower(word))
		}
	}
	return nouns
}

// mentionsNoun reports a name with a word starting with one of the nouns:
// upsertOrderRates for rate.
func mentionsNoun(name string, nouns []string) bool {
	for _, word := range helpers.IdentifierWords(name) {
		for _, noun := range nouns {
			if strings.HasPrefix(strings.ToLower(word), noun) {
				return true
			}
		}
	}
	return false
}

// todayHelpers returns the project's functions named for today that return
// a time.Time: domain.TodayOrderDate.
func todayHelpers(files []*core.FileContext) []string {
	var found []string
	for _, file := range files {
		if !file.IsGoFile() || !file.HasGoAST() || file.IsTestFile() {
			continue
		}
		for _, decl := range file.GoAST.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !patternkit.HasWordFrom(fn.Name.Name, map[string]bool{"today": true}) {
				continue
			}
			named := patternkit.HasWordFrom(fn.Name.Name, map[string]bool{"date": true, "day": true})
			if results := fn.Type.Results; named && results != nil && len(results.List) == 1 && isTimeTimeExpr(results.List[0].Type) {
				found = append(found, file.GoAST.Name.Name+"."+fn.Name.Name)
			}
		}
	}
	sort.Strings(found)
	return found
}

// hostClockToday reports, in a test file, today's date taken from the host
// clock: time.Now() kept in a variable named for the day, or handed to a
// write (Upsert, Insert, Save).
func (r *DateFromLocalClockRule) hostClockToday(ctx *core.FileContext, helper string) []*core.Violation {
	if !ctx.IsGoFile() || !ctx.HasGoAST() || !ctx.IsTestFile() {
		return nil
	}
	var violations []*core.Violation
	report := func(node ast.Node) {
		line := ctx.LineFor(node)
		v := r.CreateViolation(ctx.RelPath, line,
			"The test takes today's date from the host clock while the project defines "+helper+"() — around midnight in the business zone the test writes another day than the code reads")
		v.WithCode(strings.TrimSpace(ctx.GetLine(line)))
		v.WithSuggestion("Take the date from " + helper + "(), the helper production uses")
		violations = append(violations, v)
	}
	// A write gets the host's today only where it writes what the helper
	// dates: upsertOrders(...) for TodayOrderDate, not a session's created_at.
	nouns := helperNouns(helper)
	for _, decl := range ctx.GoAST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.AssignStmt:
				if len(node.Lhs) == 1 && len(node.Rhs) == 1 && patternkit.IsTimeNowCall(node.Rhs[0]) {
					if id, ok := node.Lhs[0].(*ast.Ident); ok && id.Name == "today" {
						report(node)
					}
				}
			case *ast.CallExpr:
				if !helpers.IsWriteName(helpers.CalleeName(node)) || len(nouns) == 0 {
					return true
				}
				if !mentionsNoun(fn.Name.Name, nouns) && !mentionsNoun(types.ExprString(node.Fun), nouns) {
					return true
				}
				for _, arg := range node.Args {
					if patternkit.IsTimeNowCall(arg) {
						report(arg)
					}
				}
			}
			return true
		})
	}
	return violations
}

// hostZoneMoment reports time.Date(..., now.Location()) with now from the
// host clock: a date the code parsed in UTC put on the host's time of day and
// zone, so the moment moves with the zone the binary runs in.
func hostZoneMoment(info *types.Info, defs helpers.VarsOf, call *ast.CallExpr) bool {
	if len(call.Args) != 8 || !patternkit.CalleeIn(call, info, "time", "Date") {
		return false
	}
	loc, ok := ast.Unparen(call.Args[7]).(*ast.CallExpr)
	if !ok || len(loc.Args) != 0 {
		return false
	}
	sel, ok := ast.Unparen(loc.Fun).(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "Location" && localClock(info, defs, sel.X, 0)
}

// isTimeTimeExpr reports the type expression time.Time.
func isTimeTimeExpr(expr ast.Expr) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "Time" && helpers.IsIdentNamed(sel.X, "time")
}

// onlyText reports a formatted date used only as text: glued into a string
// ("REF-" + date), handed to fmt or a logger, or held in a variable used
// only so. A reference or a file name carries the host's day harmlessly.
func onlyText(info *types.Info, body *ast.BlockStmt, parents map[ast.Node]ast.Node, expr ast.Expr) bool {
	if patternkit.TextOperand(parents, expr) {
		return true
	}
	assign, ok := parents[expr].(*ast.AssignStmt)
	if !ok || len(assign.Lhs) != len(assign.Rhs) {
		return false
	}
	for i, rhs := range assign.Rhs {
		if rhs != expr {
			continue
		}
		ident, ok := assign.Lhs[i].(*ast.Ident)
		return ok && usedOnlyAsText(info, body, parents, info.ObjectOf(ident))
	}
	return false
}

// usedOnlyAsText reports a variable every use of which is text.
func usedOnlyAsText(info *types.Info, body *ast.BlockStmt, parents map[ast.Node]ast.Node, obj types.Object) bool {
	uses := 0
	text := true
	ast.Inspect(body, func(n ast.Node) bool {
		ident, ok := n.(*ast.Ident)
		if !ok || info.Uses[ident] != obj {
			return true
		}
		uses++
		text = text && onlyText(info, body, parents, ident)
		return true
	})
	return uses > 0 && text
}

// localClock reports time.Now() that no UTC() or In(loc) normalized: Add,
// AddDate, Truncate and Round keep the zone; a local variable is followed to
// what it may hold where it is read.
func localClock(info *types.Info, defs helpers.VarsOf, expr ast.Expr, depth int) bool {
	if depth > 4 {
		return false
	}
	switch e := ast.Unparen(expr).(type) {
	case *ast.CallExpr:
		sel, ok := ast.Unparen(e.Fun).(*ast.SelectorExpr)
		if !ok {
			return false
		}
		if fn, ok := info.Uses[sel.Sel].(*types.Func); ok && fn.Pkg() != nil && fn.Pkg().Path() == "time" && fn.Name() == "Now" {
			return true
		}
		switch sel.Sel.Name {
		case "Add", "AddDate", "Truncate", "Round":
			return localClock(info, defs, sel.X, depth+1)
		}
	case *ast.Ident:
		return slices.ContainsFunc(defs.Of(e).Values(), func(value ast.Expr) bool { return localClock(info, defs, value, depth+1) })
	}
	return false
}
