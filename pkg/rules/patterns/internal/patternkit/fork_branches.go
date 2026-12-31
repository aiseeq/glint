package patternkit

import (
	"go/ast"
	"go/token"
)

// ForkBranches returns the statement lists of an if or a switch, without the
// break a case ends with; nil for another statement. noElse reports an if that
// may run none of them.
func ForkBranches(stmt ast.Stmt) (branches [][]ast.Stmt, noElse bool) {
	var clauses *ast.BlockStmt
	switch node := stmt.(type) {
	case *ast.IfStmt:
		branches = [][]ast.Stmt{node.Body.List}
		if block, ok := node.Else.(*ast.BlockStmt); ok {
			return append(branches, block.List), false
		}
		if node.Else == nil {
			return branches, true
		}
		rest, noElse := ForkBranches(node.Else)
		return append(branches, rest...), noElse
	case *ast.SwitchStmt:
		clauses = node.Body
	case *ast.TypeSwitchStmt:
		clauses = node.Body
	default:
		return nil, false
	}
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
	return branches, false
}
