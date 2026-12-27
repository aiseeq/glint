package patternkit

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/types/typeutil"
)

// heldResource is a resource a value holds: the variable it was opened in, and
// the fields that lead to it from the value. No fields are left once the value
// is the resource, or closes it by its own Close.
type heldResource struct {
	variable types.Object
	path     []*types.Var
}

// listElement stands in a path for an element of a slice, an array or a map.
var listElement = types.NewField(token.NoPos, nil, "element", types.Typ[types.Invalid], false)

// held returns the resources expr holds: the one it carries, and those its
// literals take into their fields and elements.
func (c *ResourceLeakCheck) held(expr ast.Expr) []heldResource {
	expr = ast.Unparen(expr)
	if variable := c.Carries(expr); variable != nil {
		return []heldResource{{variable: variable}}
	}
	if inner := c.sameValue(expr); inner != nil {
		return c.held(inner)
	}
	literal, ok := expr.(*ast.CompositeLit)
	if !ok {
		return nil
	}
	owner := c.Info.TypeOf(literal)
	if owner == nil {
		return nil
	}
	fields, isStruct := owner.Underlying().(*types.Struct)
	var resources []heldResource
	for i, element := range literal.Elts {
		field := listElement
		pair, named := element.(*ast.KeyValueExpr)
		if named {
			element = pair.Value
		}
		switch {
		case isStruct && named:
			key, isName := pair.Key.(*ast.Ident)
			if !isName {
				continue
			}
			if field, isName = c.Info.ObjectOf(key).(*types.Var); !isName {
				continue
			}
		case isStruct:
			field = fields.Field(i)
		}
		for _, resource := range c.held(element) {
			resource.path = append([]*types.Var{field.Origin()}, resource.path...)
			if c.typeCloses(owner, resource.path) {
				resource.path = nil
			}
			resources = append(resources, resource)
		}
	}
	return resources
}

// sameValue returns the operand of an expression that is its operand in
// another type: an address, what a pointer points to, a conversion, a type
// assertion.
func (c *ResourceLeakCheck) sameValue(expr ast.Expr) ast.Expr {
	switch x := expr.(type) {
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			return x.X
		}
	case *ast.StarExpr:
		return x.X
	case *ast.TypeAssertExpr:
		return x.X
	case *ast.CallExpr:
		if len(x.Args) == 1 && c.Info.Types[x.Fun].IsType() {
			return x.Args[0]
		}
	}
	return nil
}

// handed returns the variables whose resources go where expr goes, to be
// closed as expr is.
func (c *ResourceLeakCheck) handed(expr ast.Expr) []types.Object {
	var variables []types.Object
	for _, resource := range c.held(expr) {
		if len(resource.path) == 0 {
			variables = append(variables, resource.variable)
		}
	}
	return variables
}

// typeCloses reports whether Close of a type closes what the fields of path
// lead to. A Close declared in another file cannot be inspected and is
// trusted, as a callee is.
func (c *ResourceLeakCheck) typeCloses(owner types.Type, path []*types.Var) bool {
	object, index, _ := types.LookupFieldOrMethod(owner, true, nil, "Close")
	method, ok := object.(*types.Func)
	if !ok {
		return false
	}
	embedded := fieldsAt(owner, index[:len(index)-1])
	return hasPrefix(path, embedded) && c.methodCloses(method, path[len(embedded):], make(map[closing]bool))
}

// closing is a question bodyCloses is answering: the variable, and how many
// fields are left to the resource. The fields are always the last ones of the
// path the question began with.
type closing struct {
	root types.Object
	left int
}

// methodCloses reports whether a method closes what path leads to from its
// receiver. Close of the resource itself does, whatever is in it. Of the
// methods of other files only Close is trusted to.
func (c *ResourceLeakCheck) methodCloses(method *types.Func, path []*types.Var, visited map[closing]bool) bool {
	decl := c.declaration(method.Origin())
	if decl == nil || decl.Body == nil || len(path) == 0 && method.Name() == "Close" {
		return method.Name() == "Close"
	}
	if names := decl.Recv.List[0].Names; len(names) > 0 {
		return c.bodyCloses(decl.Body, c.Info.Defs[names[0]], path, visited)
	}
	return false
}

// argumentCloses reports whether the callee closes what path leads to from the
// argIndex-th argument of call. A callee declared in this file is inspected.
// Any other callee is trusted only when the parameter it receives the value as
// can be closed at all — a function taking an io.Reader or `any` reads or
// prints the resource, it does not own it.
func (c *ResourceLeakCheck) argumentCloses(call *ast.CallExpr, argIndex int, path []*types.Var, visited map[closing]bool) bool {
	if callee := typeutil.StaticCallee(c.Info, call); callee != nil {
		if decl := c.declaration(callee.Origin()); decl != nil && decl.Body != nil && !isVariadicAt(decl.Type, argIndex) {
			param := ParamIdentAt(decl.Type, argIndex)
			return param != nil && c.bodyCloses(decl.Body, c.Info.Defs[param], path, visited)
		}
	}
	return HasCloseMethod(ParameterType(c.Info, call, argIndex))
}

// bodyCloses reports whether the body of a function closes what path leads to
// from root, its receiver or parameter: by itself, through another method, or
// in a function it hands the value to.
func (c *ResourceLeakCheck) bodyCloses(body *ast.BlockStmt, root types.Object, path []*types.Var, visited map[closing]bool) bool {
	question := closing{root: root, left: len(path)}
	if root == nil || visited[question] {
		return false
	}
	visited[question] = true
	fields := c.fieldAliases(body, root)
	closes := false
	walkReachableStatements(body.List, c.Info, c.File, func(n ast.Node) {
		ast.Inspect(n, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr: // a method, called here or handed on
				selection := c.Info.Selections[x]
				if selection == nil {
					return !closes
				}
				method, ok := selection.Obj().(*types.Func)
				if !ok {
					return !closes
				}
				for _, read := range fields.of(x) {
					switch {
					case hasPrefix(path, read):
						closes = closes || c.methodCloses(method, path[len(read):], visited)
					case insideOf(read, path):
						closes = closes || method.Name() == "Close"
					}
				}
			case *ast.CallExpr:
				for i, arg := range x.Args {
					for _, read := range fields.of(arg) {
						switch {
						case hasPrefix(path, read):
							closes = closes || c.argumentCloses(x, i, path[len(read):], visited)
						case insideOf(read, path):
							closes = closes || c.argumentCloses(x, i, nil, visited)
						}
					}
				}
			}
			return !closes
		})
	})
	return closes
}

// insideOf reports a field of the resource itself, as Body is of a response.
func insideOf(read, path []*types.Var) bool {
	return len(read) == len(path)+1 && hasPrefix(read, path)
}

func hasPrefix(path, prefix []*types.Var) bool {
	return len(path) >= len(prefix) && slices.Equal(path[:len(prefix)], prefix)
}

// fieldAliases knows the variables of a function body that stand for its root
// or for fields of it, each by the fields that lead there.
type fieldAliases struct {
	check  *ResourceLeakCheck
	writes *variableWrites
	paths  map[types.Object][]aliasPath
}

// aliasPath is the fields a variable stands for, and the place it is given
// them at.
type aliasPath struct {
	fields []*types.Var
	at     token.Pos
}

func (c *ResourceLeakCheck) fieldAliases(body *ast.BlockStmt, root types.Object) fieldAliases {
	fields := fieldAliases{
		check:  c,
		writes: c.writesIn(body),
		paths:  map[types.Object][]aliasPath{root: {{at: body.Pos()}}},
	}
	name := func(variable types.Object, at token.Pos, element []*types.Var, values ...ast.Expr) {
		for _, value := range values {
			for _, path := range fields.of(value) {
				fields.paths[variable] = append(fields.paths[variable], aliasPath{slices.Concat(path, element), at})
			}
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.TypeSwitchStmt:
			if assign, ok := x.Assign.(*ast.AssignStmt); ok {
				for _, clause := range x.Body.List {
					name(c.Info.Implicits[clause], clause.Pos(), nil, assign.Rhs[0])
				}
			}
		case *ast.RangeStmt:
			id, ok := x.Value.(*ast.Ident)
			if !ok {
				return true
			}
			if list, ok := ast.Unparen(x.X).(*ast.CompositeLit); ok {
				name(c.Info.ObjectOf(id), id.Pos(), nil, list.Elts...)
			} else {
				name(c.Info.ObjectOf(id), id.Pos(), []*types.Var{listElement}, x.X)
			}
		default:
			eachAssigned(n, func(target, value ast.Expr) {
				if id, ok := target.(*ast.Ident); ok && value != nil {
					name(c.Info.ObjectOf(id), fields.writes.at(n), nil, value)
				}
			})
		}
		return true
	})
	return fields
}

// of returns the fields expr reads, one list for each value it may be. For a
// method they are those of its receiver.
func (f fieldAliases) of(expr ast.Expr) [][]*types.Var {
	expr = ast.Unparen(expr)
	var paths [][]*types.Var
	if id, ok := expr.(*ast.Ident); ok {
		variable := f.check.Info.ObjectOf(id)
		for _, path := range f.paths[variable] {
			if f.writes.reach(variable, path.at, id.Pos()) {
				paths = append(paths, path.fields)
			}
		}
		return paths
	}
	if inner := f.check.sameValue(expr); inner != nil {
		return f.of(inner)
	}
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok || f.check.Info.Selections[sel] == nil {
		return nil
	}
	own := selectedFields(f.check.Info.Selections[sel])
	for _, path := range f.of(sel.X) {
		paths = append(paths, slices.Concat(path, own))
	}
	return paths
}

// selectedFields returns the fields a selection goes through, embedded ones
// among them. A method is no field.
func selectedFields(selection *types.Selection) []*types.Var {
	index := selection.Index()
	if selection.Kind() != types.FieldVal {
		index = index[:len(index)-1]
	}
	return fieldsAt(selection.Recv(), index)
}

func fieldsAt(owner types.Type, index []int) []*types.Var {
	var fields []*types.Var
	for _, i := range index {
		if pointer, ok := owner.Underlying().(*types.Pointer); ok {
			owner = pointer.Elem()
		}
		structure, ok := owner.Underlying().(*types.Struct)
		if !ok {
			return fields
		}
		fields = append(fields, structure.Field(i).Origin())
		owner = structure.Field(i).Type()
	}
	return fields
}

// eachAssigned hands over every target of an assignment or a declaration with
// the value it gets; the value is nil when it is one of several a call returns.
func eachAssigned(n ast.Node, visit func(target, value ast.Expr)) {
	pairs := func(targets, values []ast.Expr) {
		for i, target := range targets {
			switch {
			case len(values) == len(targets):
				visit(target, values[i])
			case len(values) == 1 && i == 0 && isCommaOK(values[0]):
				visit(target, values[0])
			case len(values) > 0:
				visit(target, nil)
			}
		}
	}
	switch x := n.(type) {
	case *ast.AssignStmt:
		pairs(x.Lhs, x.Rhs)
	case *ast.ValueSpec:
		targets := make([]ast.Expr, len(x.Names))
		for i, name := range x.Names {
			targets[i] = name
		}
		pairs(targets, x.Values)
	}
}

// isCommaOK reports closer, ok := value.(io.Closer).
func isCommaOK(value ast.Expr) bool {
	_, ok := ast.Unparen(value).(*ast.TypeAssertExpr)
	return ok
}

// variableWrites are the places a function body gives its variables a value at.
type variableWrites struct {
	body  *ast.BlockStmt
	of    map[types.Object][]token.Pos // in the order of the text
	post  map[ast.Stmt]token.Pos
	again []ast.Node // the loops and the literals of the body
}

// writesIn returns the writes of body. A variable is set to nil when what it
// held has gone elsewhere and a deferred Close is to skip it: nil is left out.
func (c *ResourceLeakCheck) writesIn(body *ast.BlockStmt) *variableWrites {
	w := &variableWrites{body: body, of: make(map[types.Object][]token.Pos), post: make(map[ast.Stmt]token.Pos)}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ForStmt:
			w.again = append(w.again, n)
			if x.Post != nil {
				w.post[x.Post] = x.Body.Rbrace
			}
		case *ast.RangeStmt, *ast.FuncLit:
			w.again = append(w.again, n)
		}
		eachAssigned(n, func(target, value ast.Expr) {
			variable := VariableOf(c.Info, ast.Unparen(target))
			if variable != nil && (value == nil || !c.Info.Types[value].IsNil()) {
				w.of[variable] = append(w.of[variable], w.at(n))
			}
		})
		return true
	})
	for _, places := range w.of {
		slices.Sort(places)
	}
	return w
}

// at is the place an assignment is done at: its end, as its value is read
// before; the end of the body for the last part of a loop's header.
func (w *variableWrites) at(n ast.Node) token.Pos {
	if stmt, ok := n.(ast.Stmt); ok && w.post[stmt].IsValid() {
		return w.post[stmt]
	}
	return n.End() - 1
}

// reach reports whether the value a variable gets at one place may be the one
// read at another: no write further down, but in another arm of one statement,
// comes between. What stands in a loop is read in its next pass as well, and
// what stands in a literal when the function is done.
func (w *variableWrites) reach(variable types.Object, at, read token.Pos) bool {
	lost := token.NoPos
	for _, next := range w.of[variable] {
		if next > at && !inOtherArms(w.body, at, next) {
			lost = next
			break
		}
	}
	within := func(read token.Pos) bool { return at < read && (!lost.IsValid() || read <= lost) }
	return within(read) || slices.ContainsFunc(w.again, func(n ast.Node) bool {
		if read < n.Pos() || n.End() <= read {
			return false
		}
		if _, literal := n.(*ast.FuncLit); literal {
			return within(w.body.End())
		}
		return within(n.End())
	})
}

// inOtherArms reports two positions in different arms of one if, switch or
// select: no pass through the statement reaches both.
func inOtherArms(body *ast.BlockStmt, first, second token.Pos) bool {
	within := func(n ast.Node, pos token.Pos) bool { return n.Pos() <= pos && pos < n.End() }
	apart := false
	ast.Inspect(body, func(n ast.Node) bool {
		if n == nil || apart || !within(n, first) || !within(n, second) {
			return false
		}
		switch x := n.(type) {
		case *ast.IfStmt:
			apart = x.Else != nil && within(x.Body, first) && within(x.Else, second)
		case *ast.BlockStmt:
			for _, stmt := range x.List {
				switch stmt.(type) {
				case *ast.CaseClause, *ast.CommClause:
					apart = apart || within(stmt, first) && !within(stmt, second)
				}
			}
		}
		return !apart
	})
	return apart
}
