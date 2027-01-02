package typesafety

import (
	"go/ast"
	"go/token"
	"go/types"

	"github.com/aiseeq/glint/pkg/core"
)

// baseHolders tells the variables and unexported fields of a package that hold
// nothing but the Base of a file.
type baseHolders struct {
	info *types.Info
	// values are the expressions put into a variable; a nil one stands for a
	// write whose value is not read: a parameter, a step, a taken address.
	values map[types.Object][]ast.Expr
}

// newBaseHolders reads every write of the package with this type information.
func newBaseHolders(ctx *core.GoProjectContext, info *types.Info) *baseHolders {
	h := &baseHolders{info: info, values: map[types.Object][]ast.Expr{}}
	for _, pkg := range ctx.Packages {
		if pkg == nil || pkg.Package == nil || pkg.Package.TypesInfo != info {
			continue
		}
		for _, file := range pkg.Package.Syntax {
			ast.Inspect(file, func(n ast.Node) bool {
				h.read(n)
				return true
			})
		}
	}
	return h
}

func (h *baseHolders) read(n ast.Node) {
	switch node := n.(type) {
	case *ast.AssignStmt:
		for i, lhs := range node.Lhs {
			var value ast.Expr
			if len(node.Lhs) == len(node.Rhs) && (node.Tok == token.ASSIGN || node.Tok == token.DEFINE) {
				value = node.Rhs[i]
			}
			h.put(lhs, value)
		}
	case *ast.ValueSpec:
		if len(node.Values) == 0 {
			return // the value comes with an assignment
		}
		for i, name := range node.Names {
			var value ast.Expr
			if len(node.Names) == len(node.Values) {
				value = node.Values[i]
			}
			h.put(name, value)
		}
	case *ast.CompositeLit:
		h.readLiteral(node)
	case *ast.IncDecStmt:
		h.put(node.X, nil)
	case *ast.UnaryExpr:
		if node.Op == token.AND {
			h.put(node.X, nil)
		}
	case *ast.RangeStmt:
		h.put(node.Key, nil)
		h.put(node.Value, nil)
	case *ast.FuncType:
		for _, list := range []*ast.FieldList{node.Params, node.Results} {
			if list == nil {
				continue
			}
			for _, field := range list.List {
				for _, name := range field.Names {
					h.put(name, nil)
				}
			}
		}
	}
}

// readLiteral reads the fields a struct literal fills, by name or in order.
func (h *baseHolders) readLiteral(literal *ast.CompositeLit) {
	t := h.info.TypeOf(literal)
	if t == nil {
		return
	}
	if pointer, ok := t.Underlying().(*types.Pointer); ok {
		t = pointer.Elem() // an element &T{…} of a []*T written as {…}
	}
	structure, ok := t.Underlying().(*types.Struct)
	if !ok {
		return
	}
	for i, element := range literal.Elts {
		if pair, ok := element.(*ast.KeyValueExpr); ok {
			h.put(pair.Key, pair.Value)
		} else if i < structure.NumFields() {
			field := structure.Field(i).Origin()
			h.values[field] = append(h.values[field], element)
		}
	}
}

func (h *baseHolders) put(target, value ast.Expr) {
	if v := h.variable(target); v != nil {
		h.values[v] = append(h.values[v], value)
	}
}

// variable returns the variable or field an expression names.
func (h *baseHolders) variable(expr ast.Expr) *types.Var {
	if expr == nil {
		return nil
	}
	var name *ast.Ident
	switch e := ast.Unparen(expr).(type) {
	case *ast.Ident:
		name = e
	case *ast.SelectorExpr:
		name = e.Sel
	default:
		return nil
	}
	v, _ := h.info.ObjectOf(name).(*types.Var)
	if v == nil {
		return nil
	}
	return v.Origin()
}

// holdsBase reports a variable into which the package puts only the Base of a
// file, directly or through another such variable. Another package may write
// an exported field or package variable.
func (h *baseHolders) holdsBase(expr ast.Expr, seen map[*types.Var]bool) bool {
	v := h.variable(expr)
	if v == nil || seen[v] || len(h.values[v]) == 0 {
		return false
	}
	if v.Exported() && (v.IsField() || v.Parent() == v.Pkg().Scope()) {
		return false
	}
	seen[v] = true
	defer delete(seen, v)
	for _, value := range h.values[v] {
		if value == nil || !isFileBase(value, h.info) && !h.holdsBase(value, seen) {
			return false
		}
	}
	return true
}
