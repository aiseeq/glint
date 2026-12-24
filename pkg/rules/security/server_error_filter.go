package security

import (
	"go/ast"
	"go/token"
	"slices"
	"strconv"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/helpers"
)

// serverErrorFilter is a function that takes a status and returns some of its
// parameters below 500 only:
//
//	func publicDetails(status int, details string) string {
//		if status >= 500 {
//			return ""
//		}
//		return details
//	}
type serverErrorFilter struct {
	status   int    // the position of the status parameter
	withheld []bool // the parameters no 5xx result holds
}

// appliesTo reports a call given the status the caller answers with: its own
// status parameter, or a 5xx constant.
func (f serverErrorFilter) appliesTo(call *ast.CallExpr, status string) bool {
	if f.status >= len(call.Args) {
		return false
	}
	arg := ast.Unparen(call.Args[f.status])
	if ident, ok := arg.(*ast.Ident); ok {
		return status != "" && ident.Name == status
	}
	code, ok := statusCode(arg)
	return ok && code >= 500 && code <= 599
}

// serverErrorFilters indexes the project's filters by name. Functions sharing
// a name withhold only what each of them does.
func serverErrorFilters(files []*core.FileContext) map[string]serverErrorFilter {
	filters := make(map[string]serverErrorFilter)
	for _, ctx := range files {
		if !ctx.HasGoAST() || ctx.IsTestFile() {
			continue
		}
		for _, decl := range ctx.GoAST.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			filter := newServerErrorFilter(fn)
			if prev, seen := filters[fn.Name.Name]; seen {
				if prev.status != filter.status {
					filter.withheld = nil
				}
				filter.withheld = slices.Clone(filter.withheld[:min(len(filter.withheld), len(prev.withheld))])
				for i := range filter.withheld {
					filter.withheld[i] = filter.withheld[i] && prev.withheld[i]
				}
			}
			filters[fn.Name.Name] = filter
		}
	}
	return filters
}

func newServerErrorFilter(fn *ast.FuncDecl) serverErrorFilter {
	status := statusParameter(fn)
	if status == "" || fn.Type.Results.NumFields() == 0 {
		return serverErrorFilter{}
	}
	var filter serverErrorFilter
	for _, field := range fn.Type.Params.List {
		for _, name := range field.Names {
			if name.Name == status {
				filter.status = len(filter.withheld)
			}
			returned, _ := returnedAt5xx(fn.Body.List, status, name.Name)
			filter.withheld = append(filter.withheld, !returned)
		}
	}
	return filter
}

// statusParameter returns the name of the only int parameter of a function
// that never assigns to it, or "".
func statusParameter(fn *ast.FuncDecl) string {
	status := ""
	for _, field := range fn.Type.Params.List {
		ident, ok := field.Type.(*ast.Ident)
		if !ok || ident.Name != "int" {
			continue
		}
		if status != "" || len(field.Names) != 1 {
			return ""
		}
		status = field.Names[0].Name
	}
	changed := helpers.ContainsNode[ast.Stmt](fn.Body, func(stmt ast.Stmt) bool {
		switch s := stmt.(type) {
		case *ast.AssignStmt:
			return slices.ContainsFunc(s.Lhs, func(lhs ast.Expr) bool { return helpers.IsIdentNamed(lhs, status) })
		case *ast.IncDecStmt:
			return helpers.IsIdentNamed(s.X, status)
		}
		return false
	})
	if changed {
		return ""
	}
	return status
}

// returnedAt5xx reports whether the statements may hand the parameter to the
// result while the status is 5xx, and whether every path through them
// returns. Any use besides a condition and a call on its own (a log) counts
// as handing it over.
func returnedAt5xx(stmts []ast.Stmt, status, param string) (returned, ends bool) {
	for _, stmt := range stmts {
		switch s := stmt.(type) {
		case *ast.ReturnStmt:
			return returned || mentions(s, param), true
		case *ast.ExprStmt:
		case *ast.BlockStmt:
			inner, end := returnedAt5xx(s.List, status, param)
			if returned = returned || inner; end {
				return returned, true
			}
		case *ast.IfStmt:
			if s.Init != nil && mentions(s.Init, param) {
				return true, false
			}
			value, known := conditionAt5xx(s.Cond, status)
			thenReturned, thenEnds := false, false
			if !known || value {
				thenReturned, thenEnds = returnedAt5xx(s.Body.List, status, param)
			}
			elseReturned, elseEnds := false, false
			if s.Else != nil && (!known || !value) {
				elseReturned, elseEnds = returnedAt5xx([]ast.Stmt{s.Else}, status, param)
			}
			returned = returned || thenReturned || elseReturned
			switch {
			case known && value:
				ends = thenEnds
			case known:
				ends = elseEnds
			default:
				ends = thenEnds && elseEnds
			}
			if ends {
				return returned, true
			}
		default:
			returned = returned || mentions(s, param)
		}
	}
	return returned, false
}

// conditionAt5xx evaluates a condition knowing only that the status is 5xx.
func conditionAt5xx(cond ast.Expr, status string) (value, known bool) {
	switch e := ast.Unparen(cond).(type) {
	case *ast.UnaryExpr:
		if e.Op == token.NOT {
			value, known = conditionAt5xx(e.X, status)
			return !value, known
		}
	case *ast.BinaryExpr:
		if e.Op == token.LAND || e.Op == token.LOR {
			left, leftKnown := conditionAt5xx(e.X, status)
			right, rightKnown := conditionAt5xx(e.Y, status)
			// One operand settles && when false and || when true.
			settles := e.Op == token.LOR
			if leftKnown && left == settles || rightKnown && right == settles {
				return settles, true
			}
			return !settles, leftKnown && rightKnown
		}
		if !helpers.IsIdentNamed(e.X, status) {
			return false, false
		}
		code, ok := statusCode(ast.Unparen(e.Y))
		if !ok {
			return false, false
		}
		switch {
		case e.Op == token.GEQ && code <= 500, e.Op == token.GTR && code < 500, e.Op == token.NEQ && code < 500:
			return true, true
		case e.Op == token.LSS && code <= 500, e.Op == token.LEQ && code < 500, e.Op == token.EQL && code < 500:
			return false, true
		}
	}
	return false, false
}

// statusCode reads a literal status or a net/http constant.
func statusCode(expr ast.Expr) (int, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		code, err := strconv.Atoi(e.Value)
		return code, err == nil && e.Kind == token.INT
	case *ast.SelectorExpr:
		if !helpers.IsIdentNamed(e.X, "http") {
			return 0, false
		}
		switch e.Sel.Name {
		case "StatusBadRequest":
			return 400, true
		case "StatusInternalServerError":
			return 500, true
		}
	}
	return 0, false
}
