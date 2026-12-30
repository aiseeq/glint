package patternkit

import (
	"go/ast"
	"go/types"

	"github.com/aiseeq/glint/pkg/rules/helpers"
)

// callNoReturn classifies a call that never returns to its caller.
//
// With type information the callee is resolved through its object: the
// builtin panic, the package functions above, the Fatal*/Panic* methods of
// *log.Logger and the stopping methods of testing.T/B/F/TB. Without it (info
// is nil) only what the file itself resolves is recognised: the builtin panic
// by name and the package functions through the file's imports; methods are
// left unknown and reported as returning.
func callNoReturn(call *ast.CallExpr, info *types.Info, file *ast.File) helpers.NoReturnKind {
	if call == nil {
		return helpers.CallReturns
	}
	fun := ast.Unparen(call.Fun)
	if info != nil {
		return helpers.CallNoReturn(info, call)
	}
	switch node := fun.(type) {
	case *ast.Ident:
		if node.Name == "panic" {
			return helpers.CallUnwinds
		}
	case *ast.SelectorExpr:
		qualifier, ok := node.X.(*ast.Ident)
		if !ok {
			return helpers.CallReturns
		}
		importPath, ok := FileImportPath(file, qualifier.Name)
		if !ok {
			return helpers.CallReturns
		}
		return helpers.NoReturnPackageFunc(importPath, node.Sel.Name)
	}
	return helpers.CallReturns
}

// StmtNoReturn classifies an expression statement whose call never returns.
func StmtNoReturn(stmt ast.Stmt, info *types.Info, file *ast.File) helpers.NoReturnKind {
	expr, ok := stmt.(*ast.ExprStmt)
	if !ok {
		return helpers.CallReturns
	}
	call, ok := ast.Unparen(expr.X).(*ast.CallExpr)
	if !ok {
		return helpers.CallReturns
	}
	return callNoReturn(call, info, file)
}

// FileImportPath resolves a package qualifier through the file's imports.
func FileImportPath(file *ast.File, qualifier string) (string, bool) {
	if file == nil {
		return "", false
	}
	// Only the std packages above are looked up, and their package name is
	// the last path element.
	for _, imp := range FileImports(file) {
		if imp.Name == qualifier {
			return imp.Path, true
		}
	}
	return "", false
}
