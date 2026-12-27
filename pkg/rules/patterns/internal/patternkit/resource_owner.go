package patternkit

import (
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/types/typeutil"
)

// handed returns the variables whose resources go where expr goes: the one
// expr carries, and those a struct literal takes into fields its Close closes.
func (c *ResourceLeakCheck) handed(expr ast.Expr) []types.Object {
	expr = ast.Unparen(expr)
	if variable := c.Carries(expr); variable != nil {
		return []types.Object{variable}
	}
	if address, ok := expr.(*ast.UnaryExpr); ok && address.Op == token.AND {
		expr = ast.Unparen(address.X)
	}
	literal, ok := expr.(*ast.CompositeLit)
	if !ok {
		return nil
	}
	owner := c.Info.TypeOf(literal)
	if owner == nil {
		return nil
	}
	fields, ok := owner.Underlying().(*types.Struct)
	if !ok {
		return nil
	}
	var variables []types.Object
	for i, element := range literal.Elts {
		field, value := i, element
		if pair, ok := element.(*ast.KeyValueExpr); ok {
			field, value = fieldIndex(fields, c.Info.ObjectOf(pair.Key.(*ast.Ident))), pair.Value
		}
		if owned := c.handed(value); len(owned) > 0 && c.ownerCloses(owner, field) {
			variables = append(variables, owned...)
		}
	}
	return variables
}

func fieldIndex(fields *types.Struct, field types.Object) int {
	for i := range fields.NumFields() {
		if fields.Field(i) == field {
			return i
		}
	}
	return -1
}

// ownerCloses reports whether Close of a struct type closes the field. A Close
// declared in another file cannot be inspected and is trusted, as a callee is.
func (c *ResourceLeakCheck) ownerCloses(owner types.Type, field int) bool {
	object, path, _ := types.LookupFieldOrMethod(owner, true, nil, "Close")
	method, ok := object.(*types.Func)
	if !ok {
		return false
	}
	if len(path) > 1 { // Close of an embedded field
		return path[0] == field
	}
	decl := c.declaration(method.Origin())
	return decl == nil || c.methodCloses(decl, field, make(map[*ast.FuncDecl]bool))
}

// methodCloses reports whether a method closes a field of its receiver, by
// itself or through another method or a function it hands the field to.
func (c *ResourceLeakCheck) methodCloses(decl *ast.FuncDecl, field int, visited map[*ast.FuncDecl]bool) bool {
	if visited[decl] || decl.Body == nil || len(decl.Recv.List[0].Names) == 0 {
		return false
	}
	visited[decl] = true
	receiver := c.Info.Defs[decl.Recv.List[0].Names[0]]
	if receiver == nil {
		return false
	}
	aliases := make(map[types.Object]bool)
	// holds reports an expression that reads the field or something in it.
	holds := func(expr ast.Expr) bool {
		for {
			switch x := ast.Unparen(expr).(type) {
			case *ast.TypeAssertExpr:
				expr = x.X
			case *ast.SelectorExpr:
				selection := c.Info.Selections[x]
				if selection != nil && VariableOf(c.Info, ast.Unparen(x.X)) == receiver {
					return selection.Index()[0] == field && (selection.Kind() == types.FieldVal || len(selection.Index()) > 1)
				}
				expr = x.X
			case *ast.Ident:
				return aliases[c.Info.ObjectOf(x)]
			default:
				return false
			}
		}
	}
	closes := false
	ast.Inspect(decl.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for i, value := range x.Rhs {
				if id, ok := x.Lhs[i].(*ast.Ident); ok && holds(value) {
					aliases[c.Info.ObjectOf(id)] = true
				}
			}
		case *ast.CallExpr:
			closes = closes || c.callCloses(x, receiver, field, holds, visited)
		}
		return !closes
	})
	return closes
}

// callCloses reports a call in a method of the owner that closes the field.
func (c *ResourceLeakCheck) callCloses(call *ast.CallExpr, receiver types.Object, field int, holds func(ast.Expr) bool, visited map[*ast.FuncDecl]bool) bool {
	if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
		if sel.Sel.Name == "Close" && holds(sel) {
			return true
		}
		if VariableOf(c.Info, ast.Unparen(sel.X)) == receiver {
			if callee := typeutil.StaticCallee(c.Info, call); callee != nil {
				if decl := c.declaration(callee.Origin()); decl != nil && decl.Recv != nil && c.methodCloses(decl, field, visited) {
					return true
				}
			}
		}
	}
	for i, arg := range call.Args {
		if holds(arg) && c.recipientReleases(call, i) {
			return true
		}
	}
	return false
}
