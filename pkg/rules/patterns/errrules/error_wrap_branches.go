package errrules

import (
	"go/ast"
	"go/token"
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
// Only an error certain to reach the check counts: the branch sets it in its
// own statement list, and what follows there neither names it nor leaves. A
// check that returns in several places may tell the branches apart, and a
// deferred call that names the error may add the context: neither is judged.
func branchErrorCalls(info *types.Info, fn *ast.FuncDecl, ifStmt *ast.IfStmt, before []ast.Stmt, errName string) []*ast.CallExpr {
	if info == nil || ifStmt.Init != nil || len(before) == 0 {
		return nil
	}
	checked := errVarObject(info, ifStmt, errName)
	if checked == nil || returnsUnderCondition(ifStmt.Body) || deferNames(info, fn, checked) {
		return nil
	}
	var calls []*ast.CallExpr
	for _, branch := range forkBranches(before[len(before)-1]) {
		if call := lastErrorCall(info, branch, checked); call != nil {
			calls = append(calls, call)
		}
	}
	return calls
}

// forkBranches returns the statement lists of an if/else or a switch, without
// the break a case ends with; nil for another statement.
func forkBranches(stmt ast.Stmt) [][]ast.Stmt {
	var clauses *ast.BlockStmt
	switch node := stmt.(type) {
	case *ast.IfStmt:
		switch other := node.Else.(type) {
		case *ast.BlockStmt:
			return [][]ast.Stmt{node.Body.List, other.List}
		case *ast.IfStmt:
			if rest := forkBranches(other); rest != nil {
				return append(rest, node.Body.List)
			}
		}
		return nil
	case *ast.SwitchStmt:
		clauses = node.Body
	case *ast.TypeSwitchStmt:
		clauses = node.Body
	default:
		return nil
	}
	var branches [][]ast.Stmt
	for _, stmt := range clauses.List {
		clause, ok := stmt.(*ast.CaseClause)
		if !ok {
			continue
		}
		list := clause.Body
		if len(list) > 0 {
			if last, ok := list[len(list)-1].(*ast.BranchStmt); ok && last.Tok == token.BREAK && last.Label == nil {
				list = list[:len(list)-1]
			}
		}
		branches = append(branches, list)
	}
	return branches
}

// lastErrorCall returns the call whose error the variable holds at the end of
// a branch, nil when that is not certain.
func lastErrorCall(info *types.Info, branch []ast.Stmt, checked types.Object) *ast.CallExpr {
	for i := len(branch) - 1; i >= 0; i-- {
		if assign, ok := branch[i].(*ast.AssignStmt); ok {
			for _, lhs := range assign.Lhs {
				if ident, ok := lhs.(*ast.Ident); ok && info.ObjectOf(ident) == checked {
					return patternkit.AssignedCall(assign)
				}
			}
		}
		if namesOrLeaves(info, branch[i], checked) {
			return nil
		}
	}
	return nil
}

// namesOrLeaves reports a statement that names the variable or may not go on
// to the next one.
func namesOrLeaves(info *types.Info, stmt ast.Stmt, v types.Object) bool {
	found := false
	ast.Inspect(stmt, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.Ident:
			found = found || info.ObjectOf(node) == v
		case *ast.ReturnStmt, *ast.BranchStmt:
			found = true
		case ast.Stmt:
			found = found || patternkit.StmtNoReturn(node, info, nil) != patternkit.CallReturns
		}
		return !found
	})
	return found
}

// returnsUnderCondition reports a return nested in a statement of the block.
func returnsUnderCondition(block *ast.BlockStmt) bool {
	return slices.ContainsFunc(block.List, func(stmt ast.Stmt) bool {
		_, direct := stmt.(*ast.ReturnStmt)
		return !direct && helpers.ContainsNode[*ast.ReturnStmt](stmt, func(*ast.ReturnStmt) bool { return true })
	})
}

// deferNames reports a deferred call that names the variable.
func deferNames(info *types.Info, fn *ast.FuncDecl, v types.Object) bool {
	return helpers.ContainsNode(fn.Body, func(deferred *ast.DeferStmt) bool {
		return helpers.ContainsNode(deferred, func(ident *ast.Ident) bool { return info.ObjectOf(ident) == v })
	})
}
