package moneyrules

import (
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"slices"

	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

// branchRatios returns, for each read of a variable, the ratio a branch right
// above it may have left there:
//
//	price := token.Price
//	if price.IsZero() {
//		price = token.Value.Div(token.Amount)
//	}
//	return amount.Mul(price)
//
// Only the plain form counts: the division ends its branch, and the read
// follows the fork with nothing but simple statements between them, at most
// under a condition on the ratio itself. Any other condition may go with the
// branch that did not divide. A divisor given nothing but scales, one in each
// branch, makes no ratio.
func branchRatios(info *types.Info, body *ast.BlockStmt, isRatio func(*ast.CallExpr) bool, isScale func(ast.Expr) bool) map[*ast.Ident]*ast.CallExpr {
	writes, shared := localWrites(info, body)
	scaled := func(expr ast.Expr) bool {
		ident, ok := ast.Unparen(expr).(*ast.Ident)
		if !ok {
			return false
		}
		given := writes[info.ObjectOf(ident)]
		return len(given) > 0 && !slices.ContainsFunc(given, func(value ast.Expr) bool { return value == nil || !isScale(value) })
	}
	reads := map[*ast.Ident]*ast.CallExpr{}
	patternkit.ForEachStmtList(body, func(list []ast.Stmt) {
		for i, stmt := range list {
			ratios := map[*types.Var]*ast.CallExpr{}
			for _, branch := range branchesOf(stmt) {
				v, div := endingQuotient(info, branch)
				if div != nil && ratios[v] == nil && !shared[v] && isRatio(div) && !scaled(div.Args[0]) {
					ratios[v] = div
				}
			}
			for v, div := range ratios {
				readsBelow(info, list[i+1:], v, func(ident *ast.Ident) { reads[ident] = div })
			}
		}
	})
	return reads
}

// branchesOf returns the statement lists of an if or a switch.
func branchesOf(stmt ast.Stmt) [][]ast.Stmt {
	var clauses *ast.BlockStmt
	switch node := stmt.(type) {
	case *ast.IfStmt:
		branches := [][]ast.Stmt{node.Body.List}
		if block, ok := node.Else.(*ast.BlockStmt); ok {
			return append(branches, block.List)
		}
		return append(branches, branchesOf(node.Else)...)
	case *ast.SwitchStmt:
		clauses = node.Body
	case *ast.TypeSwitchStmt:
		clauses = node.Body
	default:
		return nil
	}
	var branches [][]ast.Stmt
	for _, stmt := range clauses.List {
		if clause, ok := stmt.(*ast.CaseClause); ok {
			branches = append(branches, clause.Body)
		}
	}
	return branches
}

// endingQuotient returns the variable the last statement of a branch assigns a
// Div call to, and the call.
func endingQuotient(info *types.Info, branch []ast.Stmt) (*types.Var, *ast.CallExpr) {
	if len(branch) == 0 {
		return nil, nil
	}
	assign, ok := branch[len(branch)-1].(*ast.AssignStmt)
	if !ok || assign.Tok != token.ASSIGN || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
		return nil, nil
	}
	ident, ok := assign.Lhs[0].(*ast.Ident)
	if !ok {
		return nil, nil
	}
	v, ok := info.ObjectOf(ident).(*types.Var)
	div, isCall := ast.Unparen(assign.Rhs[0]).(*ast.CallExpr)
	if !ok || helpers.IsPackageLevel(v) || !isCall || len(div.Args) != 1 || !decimalMethodCall(info, div, "Div") {
		return nil, nil
	}
	return v, div
}

// readsBelow visits the reads of a variable in the simple statements that
// open a list, and in the body of an if on the variable that follows them.
func readsBelow(info *types.Info, list []ast.Stmt, v *types.Var, visit func(*ast.Ident)) {
	for _, stmt := range list {
		switch node := stmt.(type) {
		case *ast.IfStmt:
			if node.Init == nil && asksOnlyAbout(info, node.Cond, v) {
				readsBelow(info, node.Body.List, v, visit)
			}
			return
		case *ast.AssignStmt, *ast.DeclStmt, *ast.ExprStmt, *ast.ReturnStmt:
			certainReads(info, node, v, visit)
			if patternkit.MayMutateVar(info, stmt, v) {
				return
			}
		default:
			return
		}
	}
}

// certainReads visits the reads of a variable that run whenever the statement
// does, or as the variable itself decides: not in a closure, nor to the right
// of an && or || on anything else.
func certainReads(info *types.Info, node ast.Node, v *types.Var, visit func(*ast.Ident)) {
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.Ident:
			if info.Uses[x] == v {
				visit(x)
			}
		case *ast.BinaryExpr:
			if (x.Op == token.LAND || x.Op == token.LOR) && !asksOnlyAbout(info, x.X, v) {
				certainReads(info, x.X, v, visit)
				return false
			}
		}
		return true
	})
}

// asksOnlyAbout reports a condition each part of which names the variable.
func asksOnlyAbout(info *types.Info, cond ast.Expr, v *types.Var) bool {
	switch e := ast.Unparen(cond).(type) {
	case *ast.UnaryExpr:
		return asksOnlyAbout(info, e.X, v)
	case *ast.BinaryExpr:
		// Conditions joined by && and ||, or compared: (paid || price.IsZero()) == false.
		if basic, ok := info.TypeOf(e.X).Underlying().(*types.Basic); ok && basic.Info()&types.IsBoolean != 0 {
			return asksOnlyAbout(info, e.X, v) && asksOnlyAbout(info, e.Y, v)
		}
	}
	return helpers.ContainsNode(cond, func(ident *ast.Ident) bool { return info.Uses[ident] == v })
}

// localWrites returns the values a body assigns to each variable, nil for one
// it cannot tell, and the variables a closure or a pointer may set as well.
func localWrites(info *types.Info, body *ast.BlockStmt) (writes map[types.Object][]ast.Expr, shared map[types.Object]bool) {
	writes, shared = map[types.Object][]ast.Expr{}, map[types.Object]bool{}
	write := func(target ast.Expr, i int, targets int, values []ast.Expr) {
		ident, ok := target.(*ast.Ident)
		if !ok || len(values) == 0 {
			return
		}
		var value ast.Expr
		if len(values) == targets {
			value = values[i]
		}
		obj := info.ObjectOf(ident)
		writes[obj] = append(writes[obj], value)
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			for i, target := range node.Lhs {
				write(target, i, len(node.Lhs), node.Rhs)
			}
		case *ast.ValueSpec:
			for i, name := range node.Names {
				write(name, i, len(node.Names), node.Values)
			}
		case *ast.UnaryExpr:
			if ident, ok := ast.Unparen(node.X).(*ast.Ident); ok && node.Op == token.AND {
				shared[info.ObjectOf(ident)] = true
			}
		case *ast.SelectorExpr:
			// price.UnmarshalText(data) and price.Scan(src) write to price.
			if ident, ok := ast.Unparen(node.X).(*ast.Ident); ok && pointerMethod(info, node.Sel) {
				shared[info.ObjectOf(ident)] = true
			}
		case *ast.FuncLit:
			inside, pointed := localWrites(info, node.Body)
			for obj, values := range inside {
				writes[obj], shared[obj] = append(writes[obj], values...), true
			}
			maps.Copy(shared, pointed)
			return false
		}
		return true
	})
	return writes, shared
}

// pointerMethod reports a method that takes its receiver by pointer.
func pointerMethod(info *types.Info, name *ast.Ident) bool {
	method, ok := info.Uses[name].(*types.Func)
	if !ok || method.Signature().Recv() == nil {
		return false
	}
	_, ok = method.Signature().Recv().Type().(*types.Pointer)
	return ok
}
