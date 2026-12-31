package security

import (
	"go/ast"
	"go/token"
	"go/types"
	"regexp"
	"slices"

	"golang.org/x/tools/go/ast/astutil"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
)

func init() {
	rules.Register(NewPaginationLimitUncappedRule())
}

// PaginationLimitUncappedRule detects a page size taken from the request
// with no upper bound:
//
//	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
//	    limit = v
//	}
//	rows, err := repo.List(ctx, limit, offset)
//
// limit=10000000 loads the whole table into memory and into the response:
// one request is enough to slow the database and the server for everyone. A
// comparison of the parsed value (or a variable it went into) with anything
// but 0 or 1, or min(), counts as a bound. A bound that replaces a larger
// page size by another value (limit > 500 → limit = 100) is reported too:
// the caller gets a shorter page than it asked for and takes it as complete.
type PaginationLimitUncappedRule struct {
	*rules.BaseRule
}

// NewPaginationLimitUncappedRule creates the rule
func NewPaginationLimitUncappedRule() *PaginationLimitUncappedRule {
	return &PaginationLimitUncappedRule{BaseRule: rules.NewBaseRule(
		"pagination-limit-uncapped",
		"security",
		"Detects a page size (limit, page_size, per_page) parsed from the request with no upper bound — one request loads the whole table; or one above its bound silently replaced by a smaller value",
		core.SeverityMedium,
	)}
}

var pageSizeParam = regexp.MustCompile(`(?i)^(?:limit|page_?size|per_?page|max_?results|take)$`)

// AnalyzeFile reports page sizes parsed from requests and never capped.
func (r *PaginationLimitUncappedRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if !ctx.HasGoAST() || ctx.IsTestFile() {
		return nil
	}
	lr := newLineReporter(ctx, r.BaseRule)
	for _, decl := range ctx.GoAST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		r.checkFunction(ctx, fn, lr)
		r.checkReplacedBound(fn.Body, lr)
	}
	return lr.violations
}

// checkReplacedBound reports a page size above its upper bound replaced by
// another value instead of rejected or clamped to the bound:
//
//	if limit <= 0 || limit > 500 {
//	    limit = 100
//	}
//
// A caller asking for 1000 rows gets 100 and takes the page as all of them.
func (r *PaginationLimitUncappedRule) checkReplacedBound(body *ast.BlockStmt, lr *lineReporter) {
	ast.Inspect(body, func(n ast.Node) bool {
		ifStmt, ok := n.(*ast.IfStmt)
		if !ok || len(ifStmt.Body.List) != 1 {
			return true
		}
		assign, ok := ifStmt.Body.List[0].(*ast.AssignStmt)
		if !ok || assign.Tok != token.ASSIGN || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
			return true
		}
		target, ok := assign.Lhs[0].(*ast.Ident)
		if !ok || !pageSizeParam.MatchString(target.Name) {
			return true
		}
		bound := upperBound(ifStmt.Cond, target.Name)
		if bound == nil || !constantLike(assign.Rhs[0]) || types.ExprString(bound) == types.ExprString(assign.Rhs[0]) {
			return true
		}
		lr.report(assign, "Page size above its bound is replaced by "+types.ExprString(assign.Rhs[0])+" — the caller asked for more, gets a shorter page and takes it as all of the rows",
			"Reject a page size out of range with an error, or clamp it to the bound itself", "pagination_limit_replaced")
		return true
	})
}

// upperBound returns what name is compared to as its upper bound in a
// condition (name > N, name >= N, N < name), through || and &&.
func upperBound(cond ast.Expr, name string) ast.Expr {
	switch e := ast.Unparen(cond).(type) {
	case *ast.BinaryExpr:
		switch e.Op {
		case token.LOR, token.LAND:
			if bound := upperBound(e.X, name); bound != nil {
				return bound
			}
			return upperBound(e.Y, name)
		case token.GTR, token.GEQ:
			if helpers.IsIdentNamed(e.X, name) && !lowBound(e.Y) {
				return e.Y
			}
		case token.LSS, token.LEQ:
			if helpers.IsIdentNamed(e.Y, name) && !lowBound(e.X) {
				return e.X
			}
		}
	}
	return nil
}

// constantLike reports a number or a named constant: a value someone wrote.
func constantLike(expr ast.Expr) bool {
	switch e := ast.Unparen(expr).(type) {
	case *ast.BasicLit:
		return e.Kind == token.INT
	case *ast.Ident:
		return e.Obj == nil || e.Obj.Kind == ast.Con
	case *ast.SelectorExpr:
		_, ok := e.X.(*ast.Ident)
		return ok
	}
	return false
}

func (r *PaginationLimitUncappedRule) checkFunction(ctx *core.FileContext, fn *ast.FuncDecl, lr *lineReporter) {
	body := fn.Body
	ast.Inspect(body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Rhs) != 1 || len(assign.Lhs) == 0 {
			return true
		}
		call, ok := assign.Rhs[0].(*ast.CallExpr)
		if !ok || !isIntParse(call) || len(call.Args) == 0 || !pageSizeSource(ctx, fn, call.Args[0]) {
			return true
		}
		parsed, ok := assign.Lhs[0].(*ast.Ident)
		if !ok || parsed.Name == "_" {
			return true
		}
		if !bounded(body, receivers(body, parsed.Name)) {
			lr.report(call, "Page size from the request has no upper bound — limit=10000000 loads the whole table into memory and the response",
				"Cap it (if limit > maxLimit { limit = maxLimit }) or reject values above the maximum", "pagination_limit_uncapped")
		}
		return true
	})
}

// pageSizeQuery reports X.Get("limit") or X.FormValue("limit").
func pageSizeQuery(expr ast.Expr) bool {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	name := helpers.CalleeName(call)
	return (name == "Get" || name == "FormValue" || name == "PostFormValue") && pageSizeParam.MatchString(stringLiteral(call.Args[0]))
}

// pageSizeSource reports a parse argument that is a page-size query value,
// or a variable that may hold one there: one path on which it does is enough,
// unless the text was checked and replaced on the way.
func pageSizeSource(ctx *core.FileContext, fn *ast.FuncDecl, arg ast.Expr) bool {
	ident, ok := ast.Unparen(arg).(*ast.Ident)
	if !ok {
		return pageSizeQuery(arg)
	}
	info := helpers.VarInfo(ctx)
	v, ok := info.Uses[ident].(*types.Var)
	if !ok {
		return false
	}
	defs := helpers.ReachingDefinitions(info, fn, v, arg).List
	return slices.ContainsFunc(defs, func(query helpers.Definition) bool {
		return pageSizeQuery(query.Value()) && !slices.ContainsFunc(defs, func(def helpers.Definition) bool {
			return checkedBefore(ctx.GoAST, def.Node, query.Node) &&
				slices.ContainsFunc(helpers.ReachingDefinitions(info, fn, v, def.Node).List, func(replaced helpers.Definition) bool {
					return replaced.Node == query.Node
				})
		})
	})
}

// checkedBefore reports a write made under a condition that lets only some texts
// past it: if !sizes[raw] { raw = "25" }. The nearest condition decides; one
// around the query as well says nothing of its text.
func checkedBefore(file *ast.File, write, query ast.Node) bool {
	path, _ := astutil.PathEnclosingInterval(file, write.Pos(), write.End())
	for i, parent := range path[1:] {
		child := path[i]
		if child.Pos() <= query.Pos() && query.End() <= child.End() {
			return false
		}
		switch node := parent.(type) {
		case *ast.FuncDecl, *ast.FuncLit:
			return false
		case *ast.IfStmt:
			if child == node.Body || child == node.Else {
				return !namesValue(node.Cond, child == node.Body)
			}
		case *ast.CaseClause:
			sw, ok := path[i+3].(*ast.SwitchStmt) // the block of the switch is between
			return ok && !slices.ContainsFunc(node.List, func(expr ast.Expr) bool {
				if sw.Tag != nil {
					return isLiteral(expr)
				}
				return namesValue(expr, true)
			})
		}
	}
	return false
}

// namesValue reports a condition that, where it gives holds, may single out one
// value, the empty text most often: whatever else there is goes past it.
func namesValue(cond ast.Expr, holds bool) bool {
	switch node := ast.Unparen(cond).(type) {
	case *ast.UnaryExpr:
		return node.Op == token.NOT && namesValue(node.X, !holds)
	case *ast.BinaryExpr:
		switch node.Op {
		case token.LAND, token.LOR:
			x, y := namesValue(node.X, holds), namesValue(node.Y, holds)
			if (node.Op == token.LOR) == holds { // Either side is enough.
				return x && y
			}
			return x || y
		case token.EQL, token.NEQ:
			return (node.Op == token.EQL) == holds && (isLiteral(node.X) || isLiteral(node.Y))
		}
	}
	return false
}

func isLiteral(expr ast.Expr) bool {
	_, ok := ast.Unparen(expr).(*ast.BasicLit)
	return ok
}

// isIntParse reports strconv.Atoi, ParseInt or ParseUint.
func isIntParse(call *ast.CallExpr) bool {
	pkg, ok := callPackage(call)
	name := helpers.CalleeName(call)
	return ok && pkg == "strconv" && (name == "Atoi" || name == "ParseInt" || name == "ParseUint")
}

// receivers returns the parsed variable and the variables it is assigned to,
// directly or through a conversion.
func receivers(body *ast.BlockStmt, parsed string) map[string]bool {
	names := map[string]bool{parsed: true}
	for changed := true; changed; {
		changed = false
		ast.Inspect(body, func(n ast.Node) bool {
			assign, ok := n.(*ast.AssignStmt)
			if !ok || len(assign.Lhs) != len(assign.Rhs) {
				return true
			}
			for i, rhs := range assign.Rhs {
				lhs, ok := assign.Lhs[i].(*ast.Ident)
				if ok && !names[lhs.Name] && helpers.MentionsAnyName(rhs, names) {
					names[lhs.Name] = true
					changed = true
				}
			}
			return true
		})
	}
	return names
}

// bounded reports a comparison of one of the names with a value other than
// 0 or 1, or a min() over one of them.
func bounded(body *ast.BlockStmt, names map[string]bool) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.BinaryExpr:
			switch node.Op {
			case token.GTR, token.GEQ, token.LSS, token.LEQ:
				if (helpers.MentionsAnyName(node.X, names) && !lowBound(node.Y)) || (helpers.MentionsAnyName(node.Y, names) && !lowBound(node.X)) {
					found = true
				}
			}
		case *ast.CallExpr:
			if name := helpers.CalleeName(node); (name == "min" || name == "Min") && helpers.MentionsAnyName(node, names) {
				found = true
			}
		}
		return !found
	})
	return found
}

// lowBound reports the literal 0 or 1 a positivity check compares with.
func lowBound(expr ast.Expr) bool {
	lit, ok := ast.Unparen(expr).(*ast.BasicLit)
	return ok && lit.Kind == token.INT && (lit.Value == "0" || lit.Value == "1")
}
