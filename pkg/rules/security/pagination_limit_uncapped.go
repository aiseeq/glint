package security

import (
	"go/ast"
	"go/token"
	"go/types"
	"regexp"
	"slices"
	"strconv"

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
		if !ok || !isIntParse(call) || len(call.Args) == 0 || !pageSizeSource(ctx, fn, call) {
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
// or a variable that may hold one there. One path on which it does is enough,
// even where another gives it a default after that, unless the function checks
// the text itself: the default may be what an unknown size is replaced with.
func pageSizeSource(ctx *core.FileContext, fn *ast.FuncDecl, parse *ast.CallExpr) bool {
	ident, ok := ast.Unparen(parse.Args[0]).(*ast.Ident)
	if !ok {
		return pageSizeQuery(parse.Args[0])
	}
	info := helpers.VarInfo(ctx)
	v, ok := info.Uses[ident].(*types.Var)
	if !ok {
		return false
	}
	defs := helpers.ReachingDefinitions(info, fn, v, ident).List
	query := func(def helpers.Definition) bool { return pageSizeQuery(def.Value()) }
	if !slices.ContainsFunc(defs, query) {
		return false
	}
	return query(defs[len(defs)-1]) || !textChecked(fn.Body, parse, ident.Name)
}

// textChecked reports a condition on the text of a page size, or on what is
// made of it before the parse: known sizes, a length, a pattern. Whether it is
// empty or a word of its own, such as "all", bounds nothing.
func textChecked(body *ast.BlockStmt, parse *ast.CallExpr, text string) bool {
	names := map[string]bool{text: true}
	for size := 0; size != len(names); {
		size = len(names)
		ast.Inspect(body, func(n ast.Node) bool {
			assign, ok := n.(*ast.AssignStmt)
			if !ok || assign.Pos() <= parse.Pos() && parse.End() <= assign.End() {
				return !ok
			}
			for i, lhs := range assign.Lhs {
				ident, ok := lhs.(*ast.Ident)
				if ok && ident.Name != "_" && helpers.MentionsAnyName(assign.Rhs[min(i, len(assign.Rhs)-1)], names) {
					names[ident.Name] = true
				}
			}
			return true
		})
	}
	return helpers.ContainsNode[ast.Node](body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.IfStmt:
			return checksText(node.Cond, names)
		case *ast.SwitchStmt:
			return slices.ContainsFunc(node.Body.List, func(stmt ast.Stmt) bool {
				clause, ok := stmt.(*ast.CaseClause)
				return ok && slices.ContainsFunc(clause.List, func(expr ast.Expr) bool {
					if node.Tag != nil {
						expr = &ast.BinaryExpr{X: node.Tag, Op: token.EQL, Y: expr}
					}
					return checksText(expr, names)
				})
			})
		}
		return false
	})
}

// checksText reports a condition on one of the names other than a comparison
// with an empty text or a word.
func checksText(cond ast.Expr, names map[string]bool) bool {
	switch node := ast.Unparen(cond).(type) {
	case *ast.UnaryExpr:
		return checksText(node.X, names)
	case *ast.BinaryExpr:
		if node.Op == token.LAND || node.Op == token.LOR {
			return checksText(node.X, names) || checksText(node.Y, names)
		}
		if bareText(node.X, names) && wordOrEmpty(node.Y) || bareText(node.Y, names) && wordOrEmpty(node.X) {
			return false
		}
	}
	return helpers.MentionsAnyName(cond, names)
}

// bareText reports the text itself, its length, or it without the spaces around.
func bareText(expr ast.Expr, names map[string]bool) bool {
	switch node := ast.Unparen(expr).(type) {
	case *ast.Ident:
		return names[node.Name]
	case *ast.CallExpr:
		name := helpers.CalleeName(node)
		return len(node.Args) == 1 && (name == "len" || name == "TrimSpace") && bareText(node.Args[0], names)
	}
	return false
}

// wordOrEmpty reports a literal that is no page size: "", "all", "0", the 0 or
// 1 a length is compared with.
func wordOrEmpty(expr ast.Expr) bool {
	lit, ok := ast.Unparen(expr).(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return ok && lowBound(expr)
	}
	size, err := strconv.Atoi(stringLiteral(expr))
	return err != nil || size == 0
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
