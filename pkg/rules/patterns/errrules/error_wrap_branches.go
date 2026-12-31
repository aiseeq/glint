package errrules

import (
	"go/ast"
	"go/token"
	"go/types"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

// errorSourceCalls returns the calls that may have produced the error the
// if-statement checks. An if/else or a switch right before the check gives
// the last call of each branch that reaches it:
//
//	if out != "" {
//		err = os.WriteFile(out, data, 0o600)
//	} else {
//		err = render(data)
//	}
//	if err != nil {
//
// A branch that leaves the error alone passes on what was in it before, and
// errorSourceCall answers for that.
func errorSourceCalls(info *types.Info, fn *ast.FuncDecl, ifStmt *ast.IfStmt, before []ast.Stmt, errName string) []*ast.CallExpr {
	var calls []*ast.CallExpr
	if info != nil && ifStmt.Init == nil && len(before) > 0 {
		if checked, ok := errVarObject(info, ifStmt, errName).(*types.Var); ok {
			branches := &errorBranches{info: info, checked: checked}
			if branches.fork(before[len(before)-1], false) {
				return branches.calls
			}
			calls = branches.calls
		}
	}
	if call := errorSourceCall(info, fn, ifStmt, before, errName); call != nil {
		calls = append(calls, call)
	}
	return calls
}

// errorBranches collects the calls whose error is in the checked variable
// after a fork.
type errorBranches struct {
	info    *types.Info
	checked *types.Var
	calls   []*ast.CallExpr
}

// fork collects the calls of an if/else or a switch and reports whether every
// branch that goes on past it sets the variable; false for another statement.
// inSwitch says that a bare break inside leads to the check: the fork is a
// part of a switch before it.
func (b *errorBranches) fork(stmt ast.Stmt, inSwitch bool) bool {
	switch node := stmt.(type) {
	case *ast.IfStmt:
		if node.Else == nil {
			return false
		}
		then := b.branch(node.Body.List, inSwitch)
		if block, ok := node.Else.(*ast.BlockStmt); ok {
			return b.branch(block.List, inSwitch) && then
		}
		return b.fork(node.Else, inSwitch) && then
	case *ast.SwitchStmt:
		return b.clauses(node.Body)
	case *ast.TypeSwitchStmt:
		return b.clauses(node.Body)
	}
	return false
}

func (b *errorBranches) clauses(body *ast.BlockStmt) bool {
	hasDefault, all := false, true
	for _, stmt := range body.List {
		clause, ok := stmt.(*ast.CaseClause)
		if !ok {
			continue
		}
		hasDefault = hasDefault || clause.List == nil
		all = b.branch(clause.Body, true) && all
	}
	return hasDefault && all
}

// branch looks for the last assignment of the variable in a branch and
// reports whether the error it had before the branch does not get past it.
func (b *errorBranches) branch(list []ast.Stmt, inSwitch bool) bool {
	if b.leaves(list, inSwitch) {
		return true
	}
	for i := len(list) - 1; i >= 0; i-- {
		stmt := list[i]
		if assign, ok := stmt.(*ast.AssignStmt); ok && b.assigns(assign) {
			if call := patternkit.AssignedCall(assign); call != nil {
				b.calls = append(b.calls, call)
			}
			return true
		}
		if check, ok := stmt.(*ast.IfStmt); ok && check.Else == nil && b.checks(check) && b.leaves(check.Body.List, inSwitch) {
			return true // only nil gets past the check
		}
		if !patternkit.MayMutateVar(b.info, stmt, b.checked) {
			continue
		}
		if b.fork(stmt, inSwitch) || !isFork(stmt) {
			return true // of a loop, a closure or a bare if nothing is known
		}
	}
	return false
}

func isFork(stmt ast.Stmt) bool {
	switch node := stmt.(type) {
	case *ast.IfStmt:
		return node.Else != nil
	case *ast.SwitchStmt, *ast.TypeSwitchStmt:
		return true
	}
	return false
}

func (b *errorBranches) assigns(assign *ast.AssignStmt) bool {
	for _, lhs := range assign.Lhs {
		if ident, ok := lhs.(*ast.Ident); ok && b.info.ObjectOf(ident) == b.checked {
			return true
		}
	}
	return false
}

// checks reports an if whose condition is that the variable is not nil.
func (b *errorBranches) checks(stmt *ast.IfStmt) bool {
	name := patternkit.ErrNilCheckName(stmt.Cond)
	return name != "" && errVarObject(b.info, stmt, name) == b.checked
}

// leaves reports statements that end elsewhere than after the fork.
func (b *errorBranches) leaves(list []ast.Stmt, inSwitch bool) bool {
	if len(list) == 0 {
		return false
	}
	switch last := list[len(list)-1].(type) {
	case *ast.ReturnStmt:
		return true
	case *ast.BranchStmt:
		return last.Tok != token.BREAK || last.Label != nil || !inSwitch
	default:
		return patternkit.StmtNoReturn(last, b.info, nil) != patternkit.CallReturns
	}
}
