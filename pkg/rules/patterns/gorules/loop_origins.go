package gorules

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

// loopOrigins tells what the values computed in the body of a loop over a map
// are made from.
type loopOrigins struct {
	info    *types.Info
	loop    *ast.RangeStmt
	key     types.Object
	element types.Object                // nil when the loop does not name it
	sources map[types.Object][]ast.Expr // what the body puts into each variable
}

func newLoopOrigins(info *types.Info, loop *ast.RangeStmt, key types.Object) *loopOrigins {
	o := &loopOrigins{info: info, loop: loop, key: key, sources: make(map[types.Object][]ast.Expr)}
	if element, ok := loop.Value.(*ast.Ident); ok {
		o.element = info.ObjectOf(element) // nil for _
	}
	ast.Inspect(loop.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range node.Lhs {
				o.add(lhs, node.Rhs[min(i, len(node.Rhs)-1)])
			}
		case *ast.ValueSpec:
			for i, name := range node.Names {
				if len(node.Values) > 0 {
					o.add(name, node.Values[min(i, len(node.Values)-1)])
				}
			}
		case *ast.RangeStmt:
			// The members of the element are things of their own: what is
			// looked up by the id of one is not made from the key.
			if o.element != nil && patternkit.IsIdentOf(info, node.X, o.element) {
				return true
			}
			for _, target := range []ast.Expr{node.Key, node.Value} {
				if target != nil {
					o.add(target, node.X)
				}
			}
		case *ast.CallExpr:
			o.addFilled(node)
		}
		return true
	})
	return o
}

// addFilled notes the variables a call may fill: fill(k.group, &r), and the
// receiver declared in the loop, r.Load(k.group).
func (o *loopOrigins) addFilled(call *ast.CallExpr) {
	for _, arg := range call.Args {
		if ref, ok := ast.Unparen(arg).(*ast.UnaryExpr); ok && ref.Op == token.AND {
			o.add(ref.X, call)
		}
	}
	method, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return
	}
	receiver, ok := ast.Unparen(method.X).(*ast.Ident)
	if !ok {
		return
	}
	if obj := o.info.ObjectOf(receiver); obj != nil && obj.Pos() > o.loop.Body.Pos() && obj.Pos() < o.loop.Body.End() {
		o.add(receiver, call)
	}
}

// add notes a value put into a variable, one of its fields or elements.
func (o *loopOrigins) add(target, source ast.Expr) {
	for {
		switch node := ast.Unparen(target).(type) {
		case *ast.SelectorExpr:
			target = node.X
		case *ast.IndexExpr:
			target = node.X
		case *ast.Ident:
			if obj := o.info.ObjectOf(node); obj != nil {
				o.sources[obj] = append(o.sources[obj], source)
			}
			return
		default:
			return
		}
	}
}

// dependsOnKeyBeyond reports a value made from the element of the loop, from
// its whole key or from a field of the key other than the given one. A value
// made from no variable, seen[k.group] = true, only marks the key as done.
func (o *loopOrigins) dependsOnKeyBeyond(value ast.Expr, field string) bool {
	seen := make(map[types.Object]bool)
	variables := false
	var depends func(ast.Expr) bool
	depends = func(expr ast.Expr) bool {
		found := false
		ast.Inspect(expr, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.SelectorExpr:
				if patternkit.IsIdentOf(o.info, node.X, o.key) {
					variables = true
					found = found || node.Sel.Name != field
					return false
				}
			case *ast.Ident:
				obj, ok := o.info.ObjectOf(node).(*types.Var)
				if !ok || obj.IsField() || seen[obj] {
					break
				}
				seen[obj] = true
				variables = true
				found = found || obj == o.key || obj == o.element || slices.ContainsFunc(o.sources[obj], depends)
			}
			return !found
		})
		return found
	}
	return depends(value) || !variables
}
