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
		results := namedResults(scope.Info, fn)
		if len(results) == 0 {
			return nil
		}
		var out []patternkit.FuncFinding
		inspectOwnBody(fn.Body, func(n ast.Node) {
			deferStmt, ok := n.(*ast.DeferStmt)
			if !ok {
				return
			}
			for _, obj := range deferredResultArgs(scope.Info, deferStmt.Call, results) {
				if resultSetAfter(scope.Info, fn, obj, results, deferStmt.End()) {
					out = append(out, patternkit.FuncFinding{Node: deferStmt,
						Message: "The deferred call takes named result " + obj.Name() + " as an argument: it is evaluated at the defer, so the call sees its value then, not the one the function returns"})
					return
				}
			}
		})
		return out
	}
	return r
}

// namedResults returns the results of a function in their order, nil for a
// blank one, or nil if none is named.
func namedResults(info *types.Info, fn *ast.FuncDecl) []types.Object {
	var out []types.Object
	if fn.Type.Results == nil {
		return nil
	}
	named := false
	for _, field := range fn.Type.Results.List {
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

// inspectOwnBody visits the nodes of a function body outside its function
// literals, whose defers and returns are their own.
func inspectOwnBody(body *ast.BlockStmt, visit func(ast.Node)) {
	ast.Inspect(body, func(n ast.Node) bool {
		if _, lit := n.(*ast.FuncLit); lit {
			return false
		}
		if n != nil {
			visit(n)
		}
		return true
	})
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

// resultSetAfter reports whether the function sets a named result after pos:
// an assignment or increment of it, or a return whose value for it is
// another expression.
func resultSetAfter(info *types.Info, fn *ast.FuncDecl, obj types.Object, results []types.Object, pos token.Pos) bool {
	index := slices.Index(results, obj)
	set := false
	inspectOwnBody(fn.Body, func(n ast.Node) {
		if set || n.Pos() < pos {
			return
		}
		switch x := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range x.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && info.ObjectOf(id) == obj {
					set = true
				}
			}
		case *ast.IncDecStmt:
			if id, ok := x.X.(*ast.Ident); ok && info.ObjectOf(id) == obj {
				set = true
			}
		case *ast.ReturnStmt:
			if len(x.Results) != len(results) || index < 0 {
				// a call returning all results at once sets them
				set = len(x.Results) > 0
				return
			}
			if id, ok := ast.Unparen(x.Results[index]).(*ast.Ident); !ok || info.ObjectOf(id) != obj {
				set = true
			}
		}
	})
	return set
}
