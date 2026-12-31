package errrules

import (
	"go/ast"
	"go/types"
	"slices"

	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

// branchErrorCalls returns the calls that set the checked error in the
// branches of an if/else or a switch right before the check:
//
//	if out != "" {
//		err = os.WriteFile(out, data, 0o600)
//	} else {
//		err = render(data)
//	}
//	if err != nil {
//
// Only the plain form counts: the assignment ends its branch, and the check
// does nothing but return. Any other statement may tell the branches apart or
// give the error its context, and so may a deferred call that names the error
// or the result it is returned in.
func branchErrorCalls(info *types.Info, fn *ast.FuncDecl, ifStmt *ast.IfStmt, before []ast.Stmt, errName string) []*ast.CallExpr {
	if info == nil || ifStmt.Init != nil || len(before) == 0 || len(ifStmt.Body.List) != 1 {
		return nil
	}
	if _, returns := ifStmt.Body.List[0].(*ast.ReturnStmt); !returns {
		return nil
	}
	checked := errVarObject(info, ifStmt, errName)
	if checked == nil || deferNames(info, fn, checked) {
		return nil
	}
	branches, noElse := patternkit.ForkBranches(before[len(before)-1])
	if noElse {
		return nil
	}
	var calls []*ast.CallExpr
	for _, branch := range branches {
		if call := lastErrorCall(info, branch, checked); call != nil {
			calls = append(calls, call)
		}
	}
	return calls
}

// lastErrorCall returns the call whose error the last statement of a branch
// assigns to the variable.
func lastErrorCall(info *types.Info, branch []ast.Stmt, checked types.Object) *ast.CallExpr {
	if len(branch) == 0 {
		return nil
	}
	assign, ok := branch[len(branch)-1].(*ast.AssignStmt)
	if !ok || !slices.ContainsFunc(assign.Lhs, func(lhs ast.Expr) bool {
		ident, ok := lhs.(*ast.Ident)
		return ok && info.ObjectOf(ident) == checked
	}) {
		return nil
	}
	return patternkit.AssignedCall(assign)
}

// deferNames reports a deferred call that names the variable or a named result
// of the function.
func deferNames(info *types.Info, fn *ast.FuncDecl, v types.Object) bool {
	named := map[types.Object]bool{v: true}
	if fn.Type.Results != nil {
		for _, field := range fn.Type.Results.List {
			for _, name := range field.Names {
				named[info.Defs[name]] = true
			}
		}
	}
	return helpers.ContainsNode(fn.Body, func(deferred *ast.DeferStmt) bool {
		return helpers.ContainsNode(deferred, func(ident *ast.Ident) bool { return named[info.Uses[ident]] })
	})
}
