package gorules

import (
	"go/ast"
	"go/token"
	"go/types"
	"strings"

	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

// checkedMapValue follows one element of a map, m[k.group], that a loop
// stores: the value about to be stored is first compared with the kept one,
// and a difference ends the loop with an error.
//
//	if was, ok := owners[k.group]; ok && was != owner { return errTwoOwners }
//	owners[k.group] = owner
//
// Such a map answers for no key: every value is still computed.
type checkedMapValue struct {
	info      *types.Info
	isElement func(ast.Expr) bool
	stored    string                // the stored value as written
	kept      map[types.Object]bool // was
	found     map[types.Object]bool // ok
	checks    map[ast.Stmt]bool     // the checks and the branches for a missing element
	refused   bool
}

// onlyCheckedInLoop reports a map element whose every store comes after the
// check, and whose kept value and presence serve nothing else.
func onlyCheckedInLoop(info *types.Info, body *ast.BlockStmt, stored string, isElement func(ast.Expr) bool) bool {
	c := &checkedMapValue{
		info: info, isElement: isElement, stored: stored,
		kept: make(map[types.Object]bool), found: make(map[types.Object]bool), checks: make(map[ast.Stmt]bool),
	}
	reads := make(map[ast.Expr]bool)
	other := false
	ast.Inspect(body, func(n ast.Node) bool {
		if literal, ok := n.(*ast.FuncLit); ok {
			// Its return does not end the loop.
			other = other || helpers.ContainsNode(literal, func(index *ast.IndexExpr) bool { return isElement(index) })
		}
		assign, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		if assign.Tok == token.DEFINE && len(assign.Rhs) == 1 && isElement(assign.Rhs[0]) {
			reads[assign.Rhs[0]] = true
			c.name(c.kept, assign.Lhs[0])
			if len(assign.Lhs) == 2 {
				c.name(c.found, assign.Lhs[1])
			}
		}
		for _, lhs := range assign.Lhs {
			reads[lhs] = true // a store reads nothing
		}
		return true
	})
	if !c.storesChecked(body.List, false) || !c.refused {
		return false
	}
	ast.Inspect(body, func(n ast.Node) bool {
		if stmt, ok := n.(ast.Stmt); ok && c.checks[stmt] {
			return false
		}
		switch node := n.(type) {
		case *ast.Ident:
			used := info.Uses[node]
			other = other || c.kept[used] || c.found[used]
		case *ast.IndexExpr:
			other = other || isElement(node) && !reads[node]
		}
		return !other
	})
	return !other
}

func (c *checkedMapValue) name(names map[types.Object]bool, expr ast.Expr) {
	if name, ok := expr.(*ast.Ident); ok && name.Name != "_" {
		names[c.info.Defs[name]] = true
	}
}

// storesChecked reports that the check stands before every store of the
// element on its way through the statements.
func (c *checkedMapValue) storesChecked(list []ast.Stmt, checked bool) bool {
	for _, stmt := range list {
		if branch, ok := stmt.(*ast.IfStmt); ok {
			if c.refuses(branch) {
				c.checks[branch], c.refused, checked = true, true, true
				continue
			}
			if c.isMissing(branch.Cond) && branch.Else == nil && !c.fetches(branch.Body) {
				c.checks[branch] = true // the first value of the element
				continue
			}
		}
		if !c.innerStoresChecked(stmt, checked) {
			return false
		}
	}
	return true
}

func (c *checkedMapValue) innerStoresChecked(stmt ast.Stmt, checked bool) bool {
	good := true
	ast.Inspect(stmt, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.BlockStmt:
			good = good && c.storesChecked(node.List, checked)
			return false
		case *ast.CaseClause:
			good = good && c.storesChecked(node.Body, checked)
			return false
		case *ast.AssignStmt:
			for i, lhs := range node.Lhs {
				good = good && (!c.isElement(lhs) ||
					checked && len(node.Lhs) == len(node.Rhs) && types.ExprString(node.Rhs[i]) == c.stored)
			}
		}
		return good
	})
	return good
}

// refuses reports an if statement that compares the kept value with the one
// to store whenever there is a kept one, and returns an error when they
// differ. A further condition (strict && was != owner) lets a difference by.
func (c *checkedMapValue) refuses(stmt *ast.IfStmt) bool {
	if c.isMissing(stmt.Cond) {
		if c.fetches(stmt.Body) {
			return false
		}
		switch other := stmt.Else.(type) {
		case *ast.IfStmt:
			return c.refuses(other)
		case *ast.BlockStmt:
			return c.firstRefuses(other.List)
		}
		return false
	}
	differs := false
	for _, part := range patternkit.FlattenAnd(stmt.Cond) {
		switch {
		case c.isDifference(part):
			differs = true
		case !c.isPresent(part):
			return false
		}
	}
	if differs {
		return c.returnsError(stmt.Body)
	}
	return c.firstRefuses(stmt.Body.List)
}

// firstRefuses reports a block that starts with the check: nothing before it
// can leave the block.
func (c *checkedMapValue) firstRefuses(list []ast.Stmt) bool {
	if len(list) == 0 {
		return false
	}
	branch, ok := list[0].(*ast.IfStmt)
	return ok && c.refuses(branch)
}

// fetches reports a branch for a missing element that calls what may fail:
// the call is made for the first key of the group alone.
func (c *checkedMapValue) fetches(body *ast.BlockStmt) bool {
	return helpers.ContainsNode(body, func(call *ast.CallExpr) bool { return patternkit.ReturnsError(call, c.info) })
}

// returnsError reports a block that does nothing but return an error: a
// condition in it could let the difference by.
func (c *checkedMapValue) returnsError(body *ast.BlockStmt) bool {
	if len(body.List) == 0 {
		return false
	}
	for _, stmt := range body.List[:len(body.List)-1] {
		switch stmt.(type) {
		case *ast.AssignStmt, *ast.DeclStmt, *ast.ExprStmt:
		default:
			return false
		}
	}
	ret, ok := body.List[len(body.List)-1].(*ast.ReturnStmt)
	if !ok || len(ret.Results) == 0 {
		return false
	}
	last := ret.Results[len(ret.Results)-1]
	return !helpers.IsNilIdent(last) && patternkit.IsErrorType(c.info.TypeOf(last))
}

// isKept reports the kept value: was or m[k.group].
func (c *checkedMapValue) isKept(expr ast.Expr) bool {
	expr = ast.Unparen(expr)
	name, ok := expr.(*ast.Ident)
	return ok && c.kept[c.info.Uses[name]] || c.isElement(expr)
}

// isPresent reports a test that there is a kept value: ok, was != "".
func (c *checkedMapValue) isPresent(expr ast.Expr) bool {
	if name, ok := ast.Unparen(expr).(*ast.Ident); ok {
		return c.found[c.info.Uses[name]]
	}
	return c.comparesWithZero(expr, token.NEQ)
}

// isMissing reports a test that there is no kept value: !ok, was == "".
func (c *checkedMapValue) isMissing(expr ast.Expr) bool {
	if not, ok := ast.Unparen(expr).(*ast.UnaryExpr); ok && not.Op == token.NOT {
		name, ok := ast.Unparen(not.X).(*ast.Ident)
		return ok && c.found[c.info.Uses[name]]
	}
	return c.comparesWithZero(expr, token.EQL)
}

func (c *checkedMapValue) comparesWithZero(expr ast.Expr, op token.Token) bool {
	binary, ok := ast.Unparen(expr).(*ast.BinaryExpr)
	return ok && binary.Op == op && c.isKept(binary.X) && patternkit.IsZeroValueExprTyped(binary.Y, c.info)
}

// isDifference reports a test that the kept value and the stored one are not
// equal: was != owner, !was.Equal(owner), !slices.Equal(was, owner).
func (c *checkedMapValue) isDifference(expr ast.Expr) bool {
	pair := func(a, b ast.Expr) bool {
		return c.isKept(a) && types.ExprString(ast.Unparen(b)) == c.stored ||
			c.isKept(b) && types.ExprString(ast.Unparen(a)) == c.stored
	}
	switch node := ast.Unparen(expr).(type) {
	case *ast.BinaryExpr:
		return node.Op == token.NEQ && pair(node.X, node.Y)
	case *ast.UnaryExpr:
		call, ok := ast.Unparen(node.X).(*ast.CallExpr)
		if node.Op != token.NOT || !ok {
			return false
		}
		name := types.ExprString(call.Fun)
		if !strings.HasSuffix(name, "Equal") && name != "equal" {
			return false
		}
		if len(call.Args) == 2 {
			return pair(call.Args[0], call.Args[1])
		}
		method, ok := call.Fun.(*ast.SelectorExpr)
		return ok && len(call.Args) == 1 && pair(method.X, call.Args[0])
	}
	return false
}
