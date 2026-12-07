package deadcode

import (
	"go/ast"
	"go/types"
	"slices"
)

// mentionWalker collects the identifiers of a scanned file and the names it
// writes where a field goes: x.Name when x is a value, and Name: in a
// composite literal. The scanned files are parsed without object resolution,
// and a package imported without an alias may be named unlike its path
// (example.com/matcher/v4 is package matcher), so x is told from a package by
// scope: a value is declared in an enclosing scope, at package level, or by a
// dot-imported module package; any other x names an imported package. A value
// of a dot-imported package outside the module is not known and counts as a
// package: its field writes are missed, so the finding stays, as before the
// scope check.
type mentionWalker struct {
	names      map[string]int
	fields     map[string]bool
	fileFields map[string]bool
	values     fileValues
}

func (w *mentionWalker) field(name string) {
	w.fields[name] = true
	w.fileFields[name] = true
}

// fileValues answers whether a name is a package-level value of the file.
type fileValues struct {
	vars   map[string]bool
	scopes []*types.Scope
}

func (level fileValues) declares(name string) bool {
	if level.vars[name] {
		return true
	}
	for _, scope := range level.scopes {
		if scope.Lookup(name) != nil {
			return true
		}
	}
	return false
}

// scopedWalker walks a file with the scope of the node it visits: the names
// declared in the block so far, in source order, and the enclosing block. A
// name declared by := or var takes effect after its statement, a range
// variable and a parameter inside the body, as in the language. A name
// assigned by = is declared already, so declaring it again in the current
// scope changes no answer, and = and := are walked alike.
type scopedWalker struct {
	walker *mentionWalker
	outer  *scopedWalker
	names  []string
	// bound is the variable of a type switch whose clauses this scope holds:
	// each clause declares it for its body, after the case list.
	bound []ast.Expr
}

func (v *scopedWalker) Visit(node ast.Node) ast.Visitor {
	switch node := node.(type) {
	case *ast.Ident:
		v.walker.names[node.Name]++
	case *ast.SelectorExpr:
		if x, ok := node.X.(*ast.Ident); !ok || v.declares(x.Name) {
			v.walker.field(node.Sel.Name)
		}
	case *ast.KeyValueExpr:
		if key, ok := node.Key.(*ast.Ident); ok {
			v.walker.field(key.Name)
		}
	case *ast.BlockStmt, *ast.IfStmt, *ast.ForStmt, *ast.SwitchStmt, *ast.CommClause:
		return v.inner()
	case *ast.TypeSwitchStmt:
		v.walkTypeSwitch(node)
		return nil
	case *ast.CaseClause:
		inner := v.inner()
		walkAll(inner, node.List)
		inner.declareAll(v.bound...)
		for _, stmt := range node.Body {
			ast.Walk(inner, stmt)
		}
		return nil
	case *ast.FuncDecl:
		ast.Walk(v, node.Name)
		v.walkFunc(node.Recv, node.Type, node.Body)
		return nil
	case *ast.FuncLit:
		v.walkFunc(nil, node.Type, node.Body)
		return nil
	case *ast.AssignStmt:
		walkAll(v, node.Rhs)
		walkAll(v, node.Lhs)
		v.declareAll(node.Lhs...)
		return nil
	case *ast.RangeStmt:
		return v.walkRange(node)
	case *ast.ValueSpec:
		if node.Type != nil {
			ast.Walk(v, node.Type)
		}
		walkAll(v, node.Values)
		for _, name := range node.Names {
			ast.Walk(v, name)
			v.names = append(v.names, name.Name)
		}
		return nil
	}
	return v
}

func (v *scopedWalker) declares(name string) bool {
	for scope := v; scope != nil; scope = scope.outer {
		if slices.Contains(scope.names, name) {
			return true
		}
	}
	return v.walker.values.declares(name)
}

func (v *scopedWalker) inner() *scopedWalker {
	return &scopedWalker{walker: v.walker, outer: v}
}

func (v *scopedWalker) declareAll(exprs ...ast.Expr) {
	for _, expr := range exprs {
		if ident, ok := expr.(*ast.Ident); ok {
			v.names = append(v.names, ident.Name)
		}
	}
}

// walkFunc walks a signature in the function's scope, then declares the
// receiver, parameters and results for the body.
func (v *scopedWalker) walkFunc(recv *ast.FieldList, funcType *ast.FuncType, body *ast.BlockStmt) {
	inner := v.inner()
	if recv != nil {
		ast.Walk(inner, recv)
	}
	ast.Walk(inner, funcType)
	for _, list := range []*ast.FieldList{recv, funcType.Params, funcType.Results} {
		if list == nil {
			continue
		}
		for _, field := range list.List {
			for _, name := range field.Names {
				inner.names = append(inner.names, name.Name)
			}
		}
	}
	if body != nil {
		ast.Walk(inner, body)
	}
}

// walkTypeSwitch declares the variable of switch x := y.(type) in the body of
// each clause only: the case list still sees an outer x.
func (v *scopedWalker) walkTypeSwitch(node *ast.TypeSwitchStmt) {
	inner := v.inner()
	if node.Init != nil {
		ast.Walk(inner, node.Init)
	}
	if assign, ok := node.Assign.(*ast.AssignStmt); ok {
		walkAll(inner, assign.Rhs)
		walkAll(inner, assign.Lhs)
		inner.bound = assign.Lhs
	} else {
		ast.Walk(inner, node.Assign)
	}
	for _, stmt := range node.Body.List {
		ast.Walk(inner, stmt)
	}
}

// walkRange walks the ranged expression outside the loop scope: a range
// variable is declared for the body only.
func (v *scopedWalker) walkRange(node *ast.RangeStmt) ast.Visitor {
	ast.Walk(v, node.X)
	inner := v.inner()
	for _, expr := range []ast.Expr{node.Key, node.Value} {
		if expr != nil {
			ast.Walk(inner, expr)
		}
	}
	inner.declareAll(node.Key, node.Value)
	ast.Walk(inner, node.Body)
	return nil
}

func walkAll(v ast.Visitor, exprs []ast.Expr) {
	for _, expr := range exprs {
		ast.Walk(v, expr)
	}
}
