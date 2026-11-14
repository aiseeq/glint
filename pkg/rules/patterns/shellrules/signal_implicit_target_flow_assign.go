package shellrules

import (
	"go/ast"
	"go/token"
	"go/types"

	"github.com/aiseeq/glint/pkg/rules/helpers"
)

// propagate carries the value through assignments, range clauses and struct
// literals of the scope until nothing new is tracked.
func (s *rangeScope) propagate() {
	for range rangeFixpointLimit {
		version, generation := s.version, s.a.generation
		ast.Inspect(s.body, s.propagateNode)
		if s.version == version && s.a.generation == generation {
			return
		}
	}
	s.escapes = true
}

func (s *rangeScope) propagateNode(n ast.Node) bool {
	switch n := n.(type) {
	case *ast.AssignStmt:
		s.assign(n.Lhs, n.Rhs, n.Tok)
	case *ast.ValueSpec:
		lhs := make([]ast.Expr, len(n.Names))
		for i, name := range n.Names {
			lhs[i] = name
		}
		s.assign(lhs, n.Values, token.DEFINE)
	case *ast.RangeStmt:
		c := s.class(n.X)
		if c == rangeNone {
			return true
		}
		s.markUses(n.X, s.propagated)
		if n.Key != nil && c == rangeWhole {
			s.assignTo(n.Key, rangeWhole)
		}
		if n.Value != nil {
			s.assignTo(n.Value, c)
		}
	case *ast.CompositeLit:
		s.registerFields(n)
	}
	return true
}

func (s *rangeScope) assign(lhs, rhs []ast.Expr, tok token.Token) {
	if len(lhs) == len(rhs) {
		for i := range lhs {
			c := s.class(rhs[i])
			if c == rangeNone {
				continue
			}
			if tok != token.ASSIGN && tok != token.DEFINE {
				c = rangeWhole
			}
			s.markUses(rhs[i], s.propagated)
			s.assignTo(lhs[i], c)
		}
		return
	}
	c := rangeNone
	for _, value := range rhs {
		c = max(c, s.class(value))
	}
	if c == rangeNone {
		return
	}
	for _, value := range rhs {
		s.markUses(value, s.propagated)
	}
	for _, target := range lhs {
		s.assignTo(target, rangeWhole)
	}
}

// assignTo stores a value of class c in lhs. A store the analysis cannot
// keep within the code it follows (a package-level variable, memory behind
// an unknown pointer, a map or slice element) makes the scope escape.
func (s *rangeScope) assignTo(lhs ast.Expr, c rangeClass) {
	switch target := ast.Unparen(lhs).(type) {
	case *ast.Ident:
		if target.Name == "_" {
			return
		}
		obj := s.info.ObjectOf(target)
		if obj == nil {
			s.escapes = true
			return
		}
		s.propagated[target] = true
		if !s.ownsName(obj) {
			s.escapes = true
			return
		}
		s.setClass(obj, c)
	case *ast.SelectorExpr:
		selection := s.info.Selections[target]
		if selection == nil || selection.Kind() != types.FieldVal {
			s.escapes = true
			return
		}
		s.registerSelection(selection, c)
		s.writeInto(target.X, selection.Indirect())
	default:
		s.escapes = true
	}
}

// ownsName reports a variable whose value stays in the code under analysis:
// a local of the body, a parameter or a named result of a reached function.
func (s *rangeScope) ownsName(obj types.Object) bool {
	if _, ok := s.params[obj]; ok {
		return true
	}
	return s.results[obj] || s.declaredInBody(obj)
}

func (s *rangeScope) declaredInBody(obj types.Object) bool {
	if obj.Parent() != nil && obj.Pkg() != nil && obj.Parent() == obj.Pkg().Scope() {
		return false
	}
	return obj.Pos().IsValid() && s.body.Pos() <= obj.Pos() && obj.Pos() < s.body.End()
}

// registerSelection marks the field a selection ends at, and every embedded
// field on its way, as holding the value.
func (s *rangeScope) registerSelection(selection *types.Selection, c rangeClass) {
	t := selection.Recv()
	index := selection.Index()
	for i, at := range index {
		st, ok := helpers.StructUnder(t)
		if !ok || at >= st.NumFields() {
			return
		}
		field := st.Field(at)
		if i == len(index)-1 {
			s.a.setField(field, c)
			return
		}
		s.a.setField(field, rangeHolder)
		t = field.Type()
	}
}

// writeInto checks where a field write through x lands: x's fields on the
// way hold the value, and the memory must be a local of the body or behind a
// parameter, which the caller then checks.
func (s *rangeScope) writeInto(x ast.Expr, indirect bool) {
	for {
		switch e := x.(type) {
		case *ast.ParenExpr:
			x = e.X
		case *ast.StarExpr:
			indirect, x = true, e.X
		case *ast.SelectorExpr:
			selection := s.info.Selections[e]
			if selection == nil || selection.Kind() != types.FieldVal {
				s.escapes = true
				return
			}
			s.registerSelection(selection, rangeHolder)
			indirect, x = indirect || selection.Indirect(), e.X
		case *ast.IndexExpr:
			if _, isArray := rangeUnder(s.info.TypeOf(e.X)).(*types.Array); !isArray {
				indirect = true
			}
			x = e.X
		case *ast.Ident:
			s.propagated[e] = true
			s.storeAt(s.info.Uses[e], indirect, rangeHolder)
			return
		default:
			s.escapes = true
			return
		}
	}
}

// storeAt checks a write of class c into the memory obj names (indirect:
// the memory obj points to).
func (s *rangeScope) storeAt(obj types.Object, indirect bool, c rangeClass) {
	if obj == nil {
		s.escapes = true
		return
	}
	if index, ok := s.params[obj]; ok {
		if indirect {
			s.addWritten(index, c)
		}
		return
	}
	if !s.declaredInBody(obj) && !(s.results[obj] && !indirect) {
		s.escapes = true
		return
	}
	if indirect && !s.freshPointer(obj) {
		s.escapes = true
	}
}

// freshPointer reports a local every assignment of which allocates: &T{},
// new(T), make(...) or a literal. Memory behind it is reached only through it.
func (s *rangeScope) freshPointer(obj types.Object) bool {
	fresh := true
	check := func(lhs, rhs []ast.Expr) {
		for i, target := range lhs {
			id, ok := ast.Unparen(target).(*ast.Ident)
			if !ok || s.info.ObjectOf(id) != obj {
				continue
			}
			if len(lhs) != len(rhs) || !s.allocates(rhs[i]) && !rangeSelfAppend(rhs[i], obj, s.info) {
				fresh = false
			}
		}
	}
	ast.Inspect(s.body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			check(n.Lhs, n.Rhs)
		case *ast.ValueSpec:
			lhs := make([]ast.Expr, len(n.Names))
			for i, name := range n.Names {
				lhs[i] = name
			}
			if len(n.Values) > 0 {
				check(lhs, n.Values)
			}
		case *ast.RangeStmt:
			for _, target := range []ast.Expr{n.Key, n.Value} {
				if id, ok := target.(*ast.Ident); ok && s.info.ObjectOf(id) == obj {
					fresh = false
				}
			}
		case *ast.UnaryExpr:
			// &p lets a callee replace the pointer.
			if id, ok := ast.Unparen(n.X).(*ast.Ident); ok && n.Op == token.AND && s.info.Uses[id] == obj {
				fresh = false
			}
		}
		return fresh
	})
	return fresh
}

func (s *rangeScope) allocates(e ast.Expr) bool {
	switch e := ast.Unparen(e).(type) {
	case *ast.CompositeLit:
		return true
	case *ast.UnaryExpr:
		_, literal := ast.Unparen(e.X).(*ast.CompositeLit)
		return e.Op == token.AND && literal
	case *ast.CallExpr:
		id, ok := ast.Unparen(e.Fun).(*ast.Ident)
		if !ok {
			return false
		}
		builtin, ok := s.info.Uses[id].(*types.Builtin)
		return ok && (builtin.Name() == "new" || builtin.Name() == "make")
	}
	return false
}

// registerFields marks the fields a struct literal fills with the value.
func (s *rangeScope) registerFields(lit *ast.CompositeLit) {
	st, ok := helpers.StructUnder(s.info.TypeOf(lit))
	if !ok {
		return
	}
	for i, element := range lit.Elts {
		value := element
		var field *types.Var
		if kv, ok := element.(*ast.KeyValueExpr); ok {
			value = kv.Value
			if id, ok := kv.Key.(*ast.Ident); ok {
				field, _ = s.info.Uses[id].(*types.Var)
			}
		} else if i < st.NumFields() {
			field = st.Field(i)
		}
		c := s.class(value)
		if c == rangeNone {
			continue
		}
		if field == nil {
			s.escapes = true
			continue
		}
		s.a.setField(field, c)
	}
}

// writeThrough records that a call stored a value of class c in the memory
// e points to: a pointer, a slice, or a value passed by address (addressed).
func (s *rangeScope) writeThrough(e ast.Expr, c rangeClass, addressed bool) {
	e = ast.Unparen(e)
	if unary, ok := e.(*ast.UnaryExpr); ok && unary.Op == token.AND {
		e, addressed = ast.Unparen(unary.X), true
	}
	if slice, ok := e.(*ast.SliceExpr); ok {
		e = ast.Unparen(slice.X)
	}
	if addressed {
		if c == rangeWhole {
			s.assignTo(e, rangeWhole)
			return
		}
		s.writeInto(e, false)
		return
	}
	switch target := e.(type) {
	case *ast.Ident:
		obj := s.info.Uses[target]
		s.propagated[target] = true
		s.storeAt(obj, true, c)
		if obj != nil && c == rangeWhole && s.ownsName(obj) {
			s.setClass(obj, rangeWhole)
		}
	case *ast.SelectorExpr:
		// The pointer is a field: the field now leads to the value.
		s.assignTo(target, c)
	default:
		s.escapes = true
	}
}

// rangeSelfAppend is append(obj, ...): the slice keeps the array it had or
// gets a new one, and its other aliases are the ones it had.
func rangeSelfAppend(e ast.Expr, obj types.Object, info *types.Info) bool {
	call, ok := ast.Unparen(e).(*ast.CallExpr)
	if !ok || len(call.Args) == 0 {
		return false
	}
	fun, ok := ast.Unparen(call.Fun).(*ast.Ident)
	if !ok {
		return false
	}
	if builtin, ok := info.Uses[fun].(*types.Builtin); !ok || builtin.Name() != "append" {
		return false
	}
	first, ok := ast.Unparen(call.Args[0]).(*ast.Ident)
	return ok && info.Uses[first] == obj
}

func rangeNilExpr(e ast.Expr, info *types.Info) bool {
	id, ok := ast.Unparen(e).(*ast.Ident)
	if !ok {
		return false
	}
	_, isNil := info.Uses[id].(*types.Nil)
	return isNil
}

// appendInto records that an append call stored the value in the array x
// refers to. A local whose array, where the call runs, is either its own or
// shared only with the slices it was cut from takes the value along with
// those slices; any other array makes the scope escape, as a write into
// memory the analysis cannot see readers of.
func (s *rangeScope) appendInto(x ast.Expr, call *ast.CallExpr, seen map[types.Object]bool) {
	x = ast.Unparen(x)
	if slice, ok := x.(*ast.SliceExpr); ok {
		x = ast.Unparen(slice.X)
	}
	id, ok := x.(*ast.Ident)
	if !ok {
		if !s.freshCall(x) {
			s.writeThrough(x, rangeWhole, false)
		}
		return
	}
	obj := s.info.Uses[id]
	if obj == nil || seen[obj] {
		return
	}
	seen[obj] = true
	if _, isParam := s.params[obj]; isParam || !s.declaredInBody(obj) {
		s.writeThrough(id, rangeWhole, false)
		return
	}
	sources, owned := s.arraySources(obj, call)
	if !owned {
		s.escapes = true
		return
	}
	s.propagated[id] = true
	s.setClass(obj, rangeWhole)
	for _, source := range sources {
		s.appendInto(source, call, seen)
	}
}

// arraySources lists the slices a local's array may come from at call: the
// right sides of its definitions that run before the call, or in a loop
// around it, or in a closure. A definition that allocates, appends to the
// local or reslices it adds nothing; one cut from another variable adds
// that variable. Any other definition (a call result, a field) is not owned.
func (s *rangeScope) arraySources(obj types.Object, call ast.Node) ([]ast.Expr, bool) {
	loops, inClosure := s.enclosingLoops(call)
	// After a goto, or from a closure, any definition may run before.
	everyDef := inClosure || rangeHasGoto(s.body)
	var sources []ast.Expr
	owned := true
	check := func(def ast.Node, rhs ast.Expr) {
		if !everyDef && def.Pos() > call.Pos() && !s.sharesLoop(def, loops) {
			return
		}
		switch {
		case rhs == nil:
			owned = false
		case s.allocates(rhs), rangeNilExpr(rhs, s.info), rangeSelfAppend(rhs, obj, s.info), rangeSelfSlice(rhs, obj, s.info), s.freshCall(rhs):
		case rangeSliceOfVar(rhs, s.info):
			sources = append(sources, rhs)
		default:
			owned = false
		}
	}
	ast.Inspect(s.body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			for i, target := range n.Lhs {
				if id, ok := ast.Unparen(target).(*ast.Ident); ok && s.info.ObjectOf(id) == obj {
					var rhs ast.Expr
					if len(n.Lhs) == len(n.Rhs) {
						rhs = n.Rhs[i]
					}
					check(n, rhs)
				}
			}
		case *ast.ValueSpec:
			for i, name := range n.Names {
				if s.info.ObjectOf(name) == obj && len(n.Values) > 0 {
					var rhs ast.Expr
					if len(n.Names) == len(n.Values) {
						rhs = n.Values[i]
					}
					check(n, rhs)
				}
			}
		case *ast.RangeStmt:
			for _, target := range []ast.Expr{n.Key, n.Value} {
				if id, ok := target.(*ast.Ident); ok && s.info.ObjectOf(id) == obj {
					check(n, nil)
				}
			}
		case *ast.UnaryExpr:
			// &x lets a callee give it any array.
			if id, ok := ast.Unparen(n.X).(*ast.Ident); ok && n.Op == token.AND && s.info.Uses[id] == obj {
				owned = false
			}
		}
		return true
	})
	return sources, owned
}

func rangeHasGoto(body ast.Node) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if branch, ok := n.(*ast.BranchStmt); ok && branch.Tok == token.GOTO {
			found = true
		}
		return !found
	})
	return found
}

// enclosingLoops are the loops around n, and whether n is in a closure.
func (s *rangeScope) enclosingLoops(n ast.Node) (map[ast.Node]bool, bool) {
	loops := make(map[ast.Node]bool)
	closure := false
	for node := s.parents[n]; node != nil; node = s.parents[node] {
		switch node.(type) {
		case *ast.ForStmt, *ast.RangeStmt:
			loops[node] = true
		case *ast.FuncLit:
			closure = true
		}
	}
	return loops, closure
}

// sharesLoop reports a definition that may run again after the call: inside
// a loop around the call, or inside a closure.
func (s *rangeScope) sharesLoop(def ast.Node, loops map[ast.Node]bool) bool {
	for node := s.parents[def]; node != nil; node = s.parents[node] {
		if _, closure := node.(*ast.FuncLit); closure || loops[node] {
			return true
		}
	}
	return false
}

// rangeSelfSlice is obj[a:b]: the same array.
func rangeSelfSlice(e ast.Expr, obj types.Object, info *types.Info) bool {
	slice, ok := ast.Unparen(e).(*ast.SliceExpr)
	if !ok {
		return false
	}
	id, ok := ast.Unparen(slice.X).(*ast.Ident)
	return ok && info.Uses[id] == obj
}

// rangeSliceOfVar is another variable or a reslice of one.
func rangeSliceOfVar(e ast.Expr, info *types.Info) bool {
	e = ast.Unparen(e)
	if slice, ok := e.(*ast.SliceExpr); ok {
		e = ast.Unparen(slice.X)
	}
	id, ok := e.(*ast.Ident)
	if !ok {
		return false
	}
	_, isVar := info.Uses[id].(*types.Var)
	return isVar
}

// freshCall reports a call of a function of the run whose result is a slice
// nothing else refers to. The rule is kept narrow so that it holds without
// following aliases: the body has no closure, go, defer or address-of, and
// every return gives an allocation (make, a literal, nil) or a local that is
// only defined by one, appended to in place (x = append(x, ...)) and
// returned.
func (s *rangeScope) freshCall(e ast.Expr) bool {
	call, ok := ast.Unparen(e).(*ast.CallExpr)
	if !ok {
		return false
	}
	fn := rangeCallFunc(call, s.info)
	if fn == nil || fn.Signature().Results().Len() != 1 {
		return false
	}
	if fresh, ok := s.a.fresh[fn]; ok {
		return fresh
	}
	fresh := false
	if decl, ok := s.pkg.rangeFunc(fn); ok && decl.decl.Body != nil {
		fresh = rangeFreshBody(decl.decl.Body, decl.info)
	}
	s.a.fresh[fn] = fresh
	return fresh
}

func rangeFreshBody(body *ast.BlockStmt, info *types.Info) bool {
	fresh, returned := true, false
	locals := make(map[types.Object]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncLit, *ast.GoStmt, *ast.DeferStmt:
			fresh = false
		case *ast.UnaryExpr:
			fresh = fresh && n.Op != token.AND
		case *ast.ReturnStmt:
			returned = true
			if len(n.Results) != 1 {
				fresh = false
				break
			}
			result := ast.Unparen(n.Results[0])
			if id, ok := result.(*ast.Ident); ok && !rangeNilExpr(id, info) {
				locals[info.Uses[id]] = true
			} else if !rangeAllocation(result, info) {
				fresh = false
			}
		}
		return fresh
	})
	if !fresh || !returned {
		return false
	}
	for obj := range locals {
		if obj == nil || !obj.Pos().IsValid() || obj.Pos() < body.Pos() || obj.Pos() >= body.End() || !rangeOnlyBuilt(body, obj, info) {
			return false
		}
	}
	return true
}

// rangeAllocation is make(...), a composite literal or nil.
func rangeAllocation(e ast.Expr, info *types.Info) bool {
	e = ast.Unparen(e)
	if _, ok := e.(*ast.CompositeLit); ok {
		return true
	}
	if rangeNilExpr(e, info) {
		return true
	}
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	fun, ok := ast.Unparen(call.Fun).(*ast.Ident)
	if !ok {
		return false
	}
	builtin, ok := info.Uses[fun].(*types.Builtin)
	return ok && builtin.Name() == "make"
}

// rangeOnlyBuilt reports a local every mention of which is its definition
// by an allocation, x = append(x, ...) or return x.
func rangeOnlyBuilt(body *ast.BlockStmt, obj types.Object, info *types.Info) bool {
	allowed := make(map[*ast.Ident]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.ValueSpec:
			for i, name := range n.Names {
				if info.Defs[name] == obj && (len(n.Values) == 0 || len(n.Values) == len(n.Names) && rangeAllocation(n.Values[i], info)) {
					allowed[name] = true
				}
			}
		case *ast.AssignStmt:
			if len(n.Lhs) != 1 || len(n.Rhs) != 1 {
				break
			}
			target, ok := ast.Unparen(n.Lhs[0]).(*ast.Ident)
			if !ok || info.ObjectOf(target) != obj {
				break
			}
			if rangeAllocation(n.Rhs[0], info) {
				allowed[target] = true
			} else if first, ok := rangeAppendTo(n.Rhs[0], obj, info); ok {
				allowed[target], allowed[first] = true, true
			}
		case *ast.ReturnStmt:
			if len(n.Results) == 1 {
				if id, ok := ast.Unparen(n.Results[0]).(*ast.Ident); ok {
					allowed[id] = true
				}
			}
		}
		return true
	})
	only := true
	ast.Inspect(body, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && info.ObjectOf(id) == obj && !allowed[id] {
			only = false
		}
		return only
	})
	return only
}

// rangeAppendTo is the first argument of append(obj, ...); rangeOnlyBuilt
// rejects obj anywhere else in the call.
func rangeAppendTo(e ast.Expr, obj types.Object, info *types.Info) (*ast.Ident, bool) {
	if !rangeSelfAppend(e, obj, info) {
		return nil, false
	}
	call, _ := ast.Unparen(e).(*ast.CallExpr)
	first, ok := ast.Unparen(call.Args[0]).(*ast.Ident)
	return first, ok
}
