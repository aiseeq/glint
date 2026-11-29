package gorules

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() { rules.Register(NewDeferArgNamedResultRule()) }

// NewDeferArgNamedResultRule creates the rule for a named result passed to a
// deferred call and set after the defer.
func NewDeferArgNamedResultRule() *patternkit.TypedFuncRule {
	r := &patternkit.TypedFuncRule{BaseRule: rules.NewBaseRule(
		"defer-arg-named-result", "patterns",
		"Detects a named result passed as an argument of a deferred call and set after the defer — arguments are evaluated at the defer statement, so the call sees the old value, not the returned one",
		core.SeverityHigh,
	), Suggestion: "Read the result when the deferred call runs: defer func() { f(err) }(), or pass a pointer: defer f(&err)"}
	r.Check = func(scope patternkit.FuncScope, fn *ast.FuncDecl) []patternkit.FuncFinding {
		if fn.Body == nil || scope.Info == nil {
			return nil
		}
		out := deferredStaleResults(scope.Info, fn.Type, fn.Body)
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if lit, ok := n.(*ast.FuncLit); ok {
				out = append(out, deferredStaleResults(scope.Info, lit.Type, lit.Body)...)
			}
			return true
		})
		return out
	}
	return r
}

// deferredStaleResults reports the defers of one function body whose call
// takes a named result that the function sets after the defer.
func deferredStaleResults(info *types.Info, ftype *ast.FuncType, body *ast.BlockStmt) []patternkit.FuncFinding {
	results := namedResults(info, ftype)
	if len(results) == 0 {
		return nil
	}
	var out []patternkit.FuncFinding
	patternkit.InspectOwnBody(body, func(n ast.Node) {
		deferStmt, ok := n.(*ast.DeferStmt)
		if !ok {
			return
		}
		for _, obj := range deferredResultArgs(info, deferStmt.Call, results) {
			if resultSetAfter(info, body, obj, results, deferStmt) {
				out = append(out, patternkit.FuncFinding{Node: deferStmt,
					Message: "The deferred call takes named result " + obj.Name() + " as an argument: it is evaluated at the defer, so the call sees its value then, not the one the function returns"})
				return
			}
		}
	})
	return out
}

// namedResults returns the results of a function in their order, nil for a
// blank one, or nil if none is named.
func namedResults(info *types.Info, ftype *ast.FuncType) []types.Object {
	var out []types.Object
	if ftype.Results == nil {
		return nil
	}
	named := false
	for _, field := range ftype.Results.List {
		for _, name := range field.Names {
			var obj types.Object
			if name.Name != "_" {
				obj = info.Defs[name]
				named = named || obj != nil
			}
			out = append(out, obj) // nil keeps the place of a blank result
		}
	}
	if !named {
		return nil
	}
	return out
}

// deferredResultArgs returns the named results read by the arguments of a
// deferred call, outside a function literal and an address &result.
func deferredResultArgs(info *types.Info, call *ast.CallExpr, results []types.Object) []types.Object {
	var out []types.Object
	seen := map[types.Object]bool{}
	for _, arg := range call.Args {
		ast.Inspect(arg, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncLit:
				return false
			case *ast.UnaryExpr:
				if x.Op == token.AND {
					return false
				}
			case *ast.Ident:
				obj := info.Uses[x]
				if obj != nil && !seen[obj] && slices.Contains(results, obj) {
					seen[obj] = true
					out = append(out, obj)
				}
			}
			return true
		})
	}
	return out
}

// resultSetAfter reports whether the function sets a named result after a
// defer, or anywhere in a loop around the defer, which runs again: an
// assignment or increment of it, its address taken, or a return whose value
// for it is another expression. Closures called on the spot or deferred run
// within the function and count; their own returns do not.
func resultSetAfter(info *types.Info, body *ast.BlockStmt, obj types.Object, results []types.Object, deferStmt *ast.DeferStmt) bool {
	from := deferStmt.End()
	patternkit.InspectOwnBody(body, func(n ast.Node) {
		switch n.(type) {
		case *ast.ForStmt, *ast.RangeStmt:
			if n.Pos() < from && deferStmt.Pos() >= n.Pos() && deferStmt.End() <= n.End() {
				from = n.Pos()
			}
		}
	})
	index := slices.Index(results, obj)
	isObj := func(expr ast.Expr) bool {
		id, ok := ast.Unparen(expr).(*ast.Ident)
		return ok && info.ObjectOf(id) == obj
	}
	set := false
	inspectRunBody(body, false, func(n ast.Node, nested bool) {
		if set || n.Pos() < from {
			return
		}
		switch x := n.(type) {
		case *ast.AssignStmt:
			set = slices.ContainsFunc(x.Lhs, isObj)
		case *ast.IncDecStmt:
			set = isObj(x.X)
		case *ast.UnaryExpr:
			set = x.Op == token.AND && isObj(x.X)
		case *ast.ReturnStmt:
			if nested {
				return
			}
			if len(x.Results) != len(results) || index < 0 {
				// a call returning all results at once sets them
				set = len(x.Results) > 0
				return
			}
			set = !isObj(x.Results[index])
		}
	})
	return set
}

// inspectRunBody visits the nodes of a function body that run as part of it:
// outside function literals, except one called on the spot or deferred, whose
// nodes come with nested set. A go statement runs apart and is passed over.
func inspectRunBody(node ast.Node, nested bool, visit func(n ast.Node, nested bool)) {
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case nil:
			return false
		case *ast.GoStmt:
			return false
		case *ast.FuncLit:
			return false
		case *ast.CallExpr:
			if lit, ok := ast.Unparen(x.Fun).(*ast.FuncLit); ok {
				visit(x, nested)
				for _, arg := range x.Args {
					inspectRunBody(arg, nested, visit)
				}
				inspectRunBody(lit.Body, true, visit)
				return false
			}
		}
		visit(n, nested)
		return true
	})
}
