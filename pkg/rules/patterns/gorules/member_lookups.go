package gorules

import (
	"go/ast"
	"go/token"
	"go/types"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

// memberLookups tells which values in the body of a loop over a map are
// looked up by a member of the element: items[id] for id in table[key]. Such
// a value belongs to the member, whatever the key is. A value whose origin is
// not plain to see is never taken for one. It asks of all that is put into a
// variable within the loop, its fields and elements too, and so is not
// helpers.ReachingDefinitions, which tells the assignments that reach a place.
type memberLookups struct {
	info    *types.Info
	members map[types.Object]bool       // id
	values  map[types.Object][]ast.Expr // what is put into each variable, nil when unknown
}

func newMemberLookups(info *types.Info, loop *ast.RangeStmt) *memberLookups {
	m := &memberLookups{info: info, members: make(map[types.Object]bool), values: make(map[types.Object][]ast.Expr)}
	var element types.Object
	if name, ok := loop.Value.(*ast.Ident); ok {
		element = info.ObjectOf(name)
		m.put(name, nil) // its own members do come with the key
	}
	ast.Inspect(loop.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range node.Lhs {
				if node.Tok == token.DEFINE {
					m.put(lhs, node.Rhs[min(i, len(node.Rhs)-1)])
				} else { // it may be skipped, and the value before it stays
					m.put(lhs, nil)
				}
			}
		case *ast.IncDecStmt:
			m.put(node.X, nil)
		case *ast.UnaryExpr:
			if node.Op == token.AND {
				m.put(node.X, nil)
			}
		case *ast.CallExpr:
			m.mayFill(node)
		case *ast.RangeStmt:
			ofElement := element != nil && patternkit.IsIdentOf(info, node.X, element)
			for _, target := range []ast.Expr{node.Key, node.Value} {
				if name, ok := target.(*ast.Ident); ok && ofElement {
					m.members[info.ObjectOf(name)] = true
				} else if target != nil {
					m.put(target, nil)
				}
			}
		}
		return true
	})
	return m
}

// mayFill notes the variables a call can change: the receiver of a method and
// what it gets by reference, load(k.group, items).
func (m *memberLookups) mayFill(call *ast.CallExpr) {
	if method, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok && m.info.Selections[method] != nil {
		m.put(method.X, nil)
	}
	for _, arg := range call.Args {
		switch patternkit.TypeUnder(m.info, arg).(type) {
		case *types.Map, *types.Pointer, *types.Slice:
			m.put(arg, nil)
		}
	}
}

// put notes a value put into a variable, one of its fields or elements.
func (m *memberLookups) put(target, value ast.Expr) {
	if root := assignedRoot(target); root != nil {
		variable := m.info.ObjectOf(root)
		m.values[variable] = append(m.values[variable], value)
	}
}

// has reports items[id], a field of it, or a variable that holds only it.
func (m *memberLookups) has(value ast.Expr) bool {
	switch node := ast.Unparen(value).(type) {
	case *ast.SelectorExpr:
		return m.has(node.X)
	case *ast.Ident:
		values := m.values[m.info.ObjectOf(node)]
		return len(values) == 1 && m.has(values[0])
	case *ast.IndexExpr:
		id, ok := ast.Unparen(node.Index).(*ast.Ident)
		items := patternkit.RootIdent(node.X)
		return ok && m.members[m.info.ObjectOf(id)] && items != nil && len(m.values[m.info.ObjectOf(items)]) == 0
	}
	return false
}
