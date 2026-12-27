package patternkit

import (
	"go/ast"
	"go/token"
	"go/types"
	"iter"
	"slices"
)

// ResourceLeakCheck finds resources a function opens and neither releases nor
// hands on: the shared core of http-body-close and sql-rows-close. The rules
// differ only in what opens a resource, what releases it and which
// expressions carry it; the notion of "handed on" is the same for both.
//
// A resource is handed on when it is returned, or passed to a call whose
// callee takes over, by itself or in a struct whose Close closes it. A callee
// declared in the same file is inspected: when it never releases the parameter
// it received, the resource still leaks, one call away. A callee that cannot
// be inspected is trusted with it only when the parameter it takes the value
// as has a Close method.
type ResourceLeakCheck struct {
	File *ast.File
	Info *types.Info
	// Opens reports whether the value of expr is a fresh resource the caller
	// must release.
	Opens func(expr ast.Expr) bool
	// Releases returns the variable whose resource call releases, or nil.
	Releases func(call *ast.CallExpr) types.Object
	// Carries returns the variable whose resource expr carries when handed
	// to a call or returned, or nil.
	Carries func(expr ast.Expr) types.Object

	decls        map[types.Object]*ast.FuncDecl
	closedFields map[*types.Var]bool
	releases     map[*ast.BlockStmt]map[types.Object][]token.Pos
}

// openedResource is one place where a function body assigned a resource to a
// variable.
type openedResource struct {
	variable types.Object
	Name     string
	At       ast.Node
}

// Leaks returns the resources opened in every function of the file — the
// declared functions and the function literals inside them — that are
// neither released nor handed on after that, in source order.
func (c *ResourceLeakCheck) Leaks() []openedResource {
	var leaked []openedResource
	for fn := range c.functions() {
		leaked = append(leaked, c.leaksIn(fn.Body)...)
	}
	return leaked
}

// function is a function of the file with a body: a declared one, whose
// receiver is nil when it is no method, or a literal.
type function struct {
	Recv, Params, Results *ast.FieldList
	Body                  *ast.BlockStmt
}

// functions yields the functions of the file in source order, one with
// literals inside before them.
func (c *ResourceLeakCheck) functions() iter.Seq[function] {
	return func(yield func(function) bool) {
		more := true
		ast.Inspect(c.File, func(n ast.Node) bool {
			switch fn := n.(type) {
			case *ast.FuncDecl:
				if fn.Body != nil {
					more = more && yield(function{fn.Recv, fn.Type.Params, fn.Type.Results, fn.Body})
				}
			case *ast.FuncLit:
				more = more && yield(function{nil, fn.Type.Params, fn.Type.Results, fn.Body})
			}
			return more
		})
	}
}

func fieldNames(list *ast.FieldList) []*ast.Ident {
	if list == nil {
		return nil
	}
	var names []*ast.Ident
	for _, field := range list.List {
		names = append(names, field.Names...)
	}
	return names
}

// leaksIn checks the resources one function body opens on its own reachable
// statements; function literals nested in it are checked on their own.
func (c *ResourceLeakCheck) leaksIn(body *ast.BlockStmt) []openedResource {
	var opened []openedResource
	record := func(target ast.Expr, value ast.Expr, at ast.Node) {
		ident, ok := target.(*ast.Ident)
		if !ok || ident.Name == "_" || !c.Opens(value) {
			return
		}
		variable := c.Info.ObjectOf(ident)
		// A variable declared outside this body is released or handed on
		// where it lives, which this body does not show.
		if variable == nil || variable.Pos() < body.Pos() || variable.Pos() > body.End() {
			return
		}
		opened = append(opened, openedResource{variable: variable, Name: ident.Name, At: at})
	}
	walkReachableStatements(body.List, c.Info, c.File, func(n ast.Node) {
		ast.Inspect(n, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.FuncLit:
				return false
			case *ast.AssignStmt:
				if len(node.Lhs) >= 1 && len(node.Rhs) == 1 {
					record(node.Lhs[0], node.Rhs[0], node)
				}
			case *ast.ValueSpec:
				if len(node.Names) >= 1 && len(node.Values) == 1 {
					record(node.Names[0], node.Values[0], node)
				}
			}
			return true
		})
	})
	if len(opened) == 0 {
		return nil
	}

	var leaked []openedResource
	for _, resource := range opened {
		if !c.closedAfter(body, resource.variable, resource.At.Pos()) {
			leaked = append(leaked, resource)
		}
	}
	return leaked
}

// releasedIn returns the variables the reachable statements of body release
// or hand on, including inside the function literals it defers or calls, each
// with the places that do.
func (c *ResourceLeakCheck) releasedIn(body *ast.BlockStmt) map[types.Object][]token.Pos {
	if released, known := c.releases[body]; known {
		return released // a literal asks about every function around it
	}
	released := make(map[types.Object][]token.Pos)
	if c.releases == nil {
		c.releases = make(map[*ast.BlockStmt]map[types.Object][]token.Pos)
	}
	c.releases[body] = released
	release := func(at token.Pos, variables ...types.Object) {
		for _, variable := range variables {
			released[variable] = append(released[variable], at)
		}
	}
	type write struct {
		at        token.Pos
		owner     types.Object
		resources []types.Object
		itself    bool      // the resource, not an owner of it
		lostAt    token.Pos // where the variable gets another value, if it does
	}
	lost := c.lostWrites(body, c.keeps)
	deferred := make(map[*ast.CallExpr]bool)
	// owned holds the resources of the owners assigned to variables.
	var owned []write
	own := func(target, value ast.Expr) {
		variable, resources := c.receives(target, value)
		_, isName := ast.Unparen(target).(*ast.Ident)
		switch {
		case len(resources) == 0:
		case variable == nil || c.outlives(variable, !isName, body):
			release(target.Pos(), resources...)
		default:
			owned = append(owned, write{
				at: target.Pos(), owner: variable, resources: resources, lostAt: lost[target.Pos()],
				itself: isName && c.Carries(ast.Unparen(value)) != nil,
			})
		}
	}
	walkReachableStatements(body.List, c.Info, c.File, func(n ast.Node) {
		ast.Inspect(n, func(n ast.Node) bool {
			eachAssigned(n, own)
			switch node := n.(type) {
			case *ast.DeferStmt:
				deferred[node.Call] = true
			case *ast.CallExpr:
				if variable := c.Releases(node); variable != nil {
					release(node.Pos(), variable)
				}
				if sel, ok := ast.Unparen(node.Fun).(*ast.SelectorExpr); ok && sel.Sel.Name == "Close" {
					if owner := VariableOf(c.Info, ast.Unparen(sel.X)); owner != nil {
						release(node.Pos(), owner)
					}
				}
				for index, arg := range node.Args {
					if variables := c.handed(arg); len(variables) > 0 && c.recipientReleases(node, index) {
						at := node.Pos()
						if address, ok := ast.Unparen(arg).(*ast.UnaryExpr); ok && address.Op == token.AND && deferred[node] {
							at = body.End() // the call sees the last value of the variable
						}
						release(at, variables...)
					}
				}
			case *ast.ReturnStmt:
				for _, result := range node.Results {
					release(node.Pos(), c.handed(result)...)
				}
			}
			return true
		})
	})
	closes := func(w write) bool {
		switch {
		case len(released[w.owner]) == 0:
			return false
		case w.lostAt.IsValid():
			return c.closedBetween(body, w.owner, w.at, w.lostAt)
		}
		return !w.itself || c.closedAfter(body, w.owner, w.at)
	}
	// An owner may be owned in turn, and every place found may count for a
	// write that had none.
	for before := -1; before != len(owned); {
		before = len(owned)
		owned = slices.DeleteFunc(owned, func(w write) bool {
			counts := closes(w)
			if counts {
				release(w.at, w.resources...)
			}
			return counts
		})
	}
	return released
}

// receives returns the resources an assignment puts into a variable, or into a
// field of one that closes it. No variable is returned for a field some
// statement of the file closes, as the variable has no Close to be called, and
// for *p = value: whose variable p points to is not known.
func (c *ResourceLeakCheck) receives(target, value ast.Expr) (types.Object, []types.Object) {
	if value == nil {
		return nil, nil
	}
	target = ast.Unparen(target)
	if _, ok := target.(*ast.Ident); ok {
		variable := VariableOf(c.Info, target)
		if variable == nil {
			return nil, nil
		}
		return variable, c.handed(value)
	}
	root, path := c.fieldOf(target)
	if root == nil {
		return nil, nil
	}
	if len(path) == 0 {
		return nil, c.handed(value)
	}
	var owned, closed []types.Object
	for _, resource := range c.held(value) {
		switch {
		case c.typeCloses(root.Type(), append(path[:len(path):len(path)], resource.path...)):
			owned = append(owned, resource.variable)
		case len(resource.path) == 0 && c.closesField(path[len(path)-1]):
			closed = append(closed, resource.variable)
		}
	}
	if len(owned) > 0 {
		return root, owned
	}
	return nil, closed
}

// fieldOf returns the variable a chain of fields starts from, and the fields.
func (c *ResourceLeakCheck) fieldOf(expr ast.Expr) (types.Object, []*types.Var) {
	switch x := ast.Unparen(expr).(type) {
	case *ast.Ident:
		return VariableOf(c.Info, x), nil
	case *ast.StarExpr:
		return c.fieldOf(x.X)
	case *ast.SelectorExpr:
		if selection := c.Info.Selections[x]; selection != nil && selection.Kind() == types.FieldVal {
			root, path := c.fieldOf(x.X)
			return root, append(path, selectedFields(selection)...)
		}
	}
	return nil, nil
}

// closesField reports whether a statement of the file closes what a field holds.
func (c *ResourceLeakCheck) closesField(field *types.Var) bool {
	if c.closedFields == nil {
		c.closedFields = make(map[*types.Var]bool)
		ast.Inspect(c.File, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "Close" {
				_, path := c.fieldOf(sel.X)
				for _, read := range path {
					c.closedFields[read] = true
				}
			}
			return true
		})
	}
	return c.closedFields[field]
}

// outlives reports whether what body puts into a variable, or into a field of
// it, is closed after body is done. A variable of the package and a result
// with a name go on, and so does what a pointer among the parameters leads to;
// a variable of the function around a literal is for that function to close.
func (c *ResourceLeakCheck) outlives(variable types.Object, inField bool, body *ast.BlockStmt) bool {
	if variable.Parent() == variable.Pkg().Scope() {
		return true
	}
	if body.Pos() <= variable.Pos() && variable.Pos() < body.End() {
		return false
	}
	var around *ast.BlockStmt
	for fn := range c.functions() {
		for _, result := range fieldNames(fn.Results) {
			if c.Info.Defs[result] == variable {
				return true
			}
		}
		for _, param := range slices.Concat(fieldNames(fn.Recv), fieldNames(fn.Params)) {
			if c.Info.Defs[param] == variable {
				_, isPointer := variable.Type().Underlying().(*types.Pointer)
				return inField && isPointer
			}
		}
		// The functions come from the outside in.
		if fn.Body.Pos() <= variable.Pos() && variable.Pos() < fn.Body.End() {
			around = fn.Body
		}
	}
	return around != nil && len(c.releasedIn(around)[variable]) > 0
}

// keeps reports a value that takes over what the variable held before.
func (c *ResourceLeakCheck) keeps(variable types.Object, value ast.Expr) bool {
	if slices.Contains(c.handed(value), variable) {
		return true
	}
	call, ok := ast.Unparen(value).(*ast.CallExpr)
	if !ok {
		return false
	}
	for i, arg := range call.Args {
		if slices.Contains(c.handed(arg), variable) && c.recipientReleases(call, i) {
			return true
		}
	}
	return false
}

// recipientReleases reports whether the callee takes over the argIndex-th
// argument of call.
func (c *ResourceLeakCheck) recipientReleases(call *ast.CallExpr, argIndex int) bool {
	return c.argumentCloses(call, argIndex, nil, make(map[closing]bool))
}

// ParameterType returns the type of the parameter the argIndex-th argument of
// call is bound to, or nil when the callee's signature is unknown.
func ParameterType(info *types.Info, call *ast.CallExpr, argIndex int) types.Type {
	sig, ok := types.Unalias(info.TypeOf(call.Fun)).Underlying().(*types.Signature)
	if !ok || sig.Params().Len() == 0 {
		return nil
	}
	params := sig.Params()
	if sig.Variadic() && argIndex >= params.Len()-1 {
		last := params.At(params.Len() - 1).Type()
		if call.Ellipsis.IsValid() {
			return last
		}
		slice, ok := last.Underlying().(*types.Slice)
		if !ok {
			return nil
		}
		return slice.Elem()
	}
	if argIndex >= params.Len() {
		return nil
	}
	return params.At(argIndex).Type()
}

// HasCloseMethod reports whether a value of type t has a Close method.
func HasCloseMethod(t types.Type) bool {
	if t == nil {
		return false
	}
	obj, _, _ := types.LookupFieldOrMethod(t, true, nil, "Close")
	_, isMethod := obj.(*types.Func)
	return isMethod
}

// declaration returns the function or method of this file that declares fn.
func (c *ResourceLeakCheck) declaration(fn *types.Func) *ast.FuncDecl {
	if c.decls == nil {
		c.decls = make(map[types.Object]*ast.FuncDecl)
		for _, decl := range c.File.Decls {
			if fd, ok := decl.(*ast.FuncDecl); ok {
				if obj := c.Info.Defs[fd.Name]; obj != nil {
					c.decls[obj] = fd
				}
			}
		}
	}
	return c.decls[fn]
}

// isVariadicAt reports whether the index-th argument lands in the variadic
// parameter of the signature.
func isVariadicAt(funcType *ast.FuncType, index int) bool {
	if funcType == nil || funcType.Params == nil || len(funcType.Params.List) == 0 {
		return false
	}
	last := funcType.Params.List[len(funcType.Params.List)-1]
	if _, variadic := last.Type.(*ast.Ellipsis); !variadic {
		return false
	}
	return index >= funcType.Params.NumFields()-1
}

// ParamIdentAt returns the name of the index-th parameter, counting grouped
// names (a, b T) separately; nil when the parameter is unnamed, blank or
// absent.
func ParamIdentAt(funcType *ast.FuncType, index int) *ast.Ident {
	if funcType == nil || funcType.Params == nil {
		return nil
	}
	position := 0
	for _, field := range funcType.Params.List {
		names := field.Names
		if len(names) == 0 {
			if position == index {
				return nil
			}
			position++
			continue
		}
		for _, name := range names {
			if position == index {
				if name.Name == "_" {
					return nil
				}
				return name
			}
			position++
		}
	}
	return nil
}

// VariableOf returns the variable an identifier expression refers to.
func VariableOf(info *types.Info, expr ast.Expr) types.Object {
	ident, ok := expr.(*ast.Ident)
	if !ok {
		return nil
	}
	variable, ok := info.ObjectOf(ident).(*types.Var)
	if !ok {
		return nil
	}
	return variable
}

// closedAfter reports whether a variable is closed or handed on after a write
// of it: further down, in a loop around both, or in a literal.
func (c *ResourceLeakCheck) closedAfter(body *ast.BlockStmt, variable types.Object, at token.Pos) bool {
	places := c.releasedIn(body)[variable]
	if slices.ContainsFunc(places, func(place token.Pos) bool { return place >= at }) {
		return true
	}
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		runsLater := false
		switch n.(type) {
		case *ast.ForStmt, *ast.RangeStmt:
			runsLater = n.Pos() <= at && at < n.End()
		case *ast.FuncLit:
			runsLater = true
		}
		found = found || runsLater && slices.ContainsFunc(places, func(place token.Pos) bool { return n.Pos() <= place && place < n.End() })
		return !found
	})
	return found
}

// closedBetween reports whether a variable is closed or handed on between two
// writes of it. A literal there runs later and sees the second one.
func (c *ResourceLeakCheck) closedBetween(body *ast.BlockStmt, variable types.Object, first, second token.Pos) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok || found {
			return false
		}
		found = n != nil && first < n.Pos() && n.Pos() < second && slices.Contains(c.releasedIn(body)[variable], n.Pos())
		return !found
	})
	return found
}
