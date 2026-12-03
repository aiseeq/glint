package duplication

import (
	"go/ast"
	"go/types"
	"slices"
)

// givesError reports that the function returns the result of the call at the
// end of path as an error, at once or kept in a variable, and nothing in the
// body reads its text.
func (b *specBuilder) givesError(path []ast.Node) bool {
	obj, ok := b.errorTarget(path)
	return ok && (obj == nil || b.onlyReturned(obj))
}

// errorTarget returns the variable that keeps the expression at the end of
// path, or nil when the function returns it as an error.
func (b *specBuilder) errorTarget(path []ast.Node) (types.Object, bool) {
	at := len(path) - 1
	for {
		if _, ok := path[at-1].(*ast.ParenExpr); !ok {
			break
		}
		at--
	}
	switch x := path[at-1].(type) {
	case *ast.ReturnStmt:
		return nil, b.returnsError(path[:at+1])
	case *ast.AssignStmt:
		if len(x.Lhs) != 1 {
			return nil, false
		}
		id, ok := x.Lhs[0].(*ast.Ident)
		if !ok {
			return nil, false
		}
		obj, ok := b.info.ObjectOf(id).(*types.Var)
		return obj, ok && b.own(obj) && isErrorType(obj.Type()) && !ofLiteral(path, obj)
	}
	return nil, false
}

// ofLiteral reports a variable of a function literal around the end of path.
func ofLiteral(path []ast.Node, obj types.Object) bool {
	return slices.ContainsFunc(path, func(n ast.Node) bool {
		lit, ok := n.(*ast.FuncLit)
		return ok && obj.Pos() >= lit.Pos() && obj.Pos() < lit.End()
	})
}

// returnsError reports that the function, not a literal in it, returns the
// expression at the end of path as an error.
func (b *specBuilder) returnsError(path []ast.Node) bool {
	fn, ok := b.info.Defs[b.fd.Name].(*types.Func)
	if !ok || slices.ContainsFunc(path, isFuncLit) {
		return false
	}
	at := len(path) - 1
	ret, ok := path[at-1].(*ast.ReturnStmt)
	return ok && isErrorType(fn.Signature().Results().At(exprIndex(ret.Results, path[at])).Type())
}

func exprIndex(list []ast.Expr, n ast.Node) int {
	return slices.IndexFunc(list, func(e ast.Expr) bool { return e == n })
}

// onlyReturned reports that the body only returns a variable as an error,
// wraps it in an error it returns or keeps in the same variable, compares it
// with nil or writes it.
func (b *specBuilder) onlyReturned(obj types.Object) bool {
	for _, path := range parentsOf(b.info, b.fd.Body, obj) {
		at := len(path) - 1
		ok := false
		switch x := path[at-1].(type) {
		case *ast.ReturnStmt:
			ok = b.returnsError(path)
		case *ast.BinaryExpr:
			ok = b.info.Types[x.X].IsNil() || b.info.Types[x.Y].IsNil()
		case *ast.AssignStmt:
			ok = exprIndex(x.Lhs, path[at]) >= 0
		case *ast.CallExpr:
			message, isMessage := b.messageCall(x)
			target, given := b.errorTarget(path[:at])
			ok = isMessage && given && (target == nil || target == obj) && exprIndex(message.wrapped, path[at]) >= 0
		}
		if !ok {
			return false
		}
	}
	return true
}
