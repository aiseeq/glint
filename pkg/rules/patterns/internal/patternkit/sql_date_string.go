package patternkit

import (
	"go/ast"
	"go/token"
	"go/types"
)

// SingleAssignment returns the value of a local variable assigned exactly
// once in the function, its declaration included, nil otherwise.
func SingleAssignment(info *types.Info, fn *ast.FuncDecl, v *types.Var) ast.Expr {
	var value ast.Expr
	count := 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range n.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && info.ObjectOf(id) == v {
					count++
					if len(n.Lhs) == len(n.Rhs) && (n.Tok == token.ASSIGN || n.Tok == token.DEFINE) {
						value = n.Rhs[i]
					}
				}
			}
		case *ast.ValueSpec: // var v = value; var v T alone assigns nothing
			for i, name := range n.Names {
				if info.Defs[name] == v && len(n.Values) > 0 {
					count++
					if len(n.Names) == len(n.Values) {
						value = n.Values[i]
					}
				}
			}
		}
		return true
	})
	if count != 1 {
		return nil
	}
	return value
}
