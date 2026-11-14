package shellrules

import (
	"go/ast"
	"go/types"
)

// checkBoxing keeps one invariant the analysis relies on: a value carrying
// the range value enters an interface only with a dynamic type none of whose
// methods could run with it. fmt calls String and Error of what it formats,
// errors.Is calls Is, and an interface method call is taken as formatting
// (formatMethod) or reaches the implementations of a sealed interface. A
// value of a type with methods of its own, or holding one, makes the result
// unknown when it is converted to an interface or a type parameter, or to a
// type with methods.
func (s *rangeScope) checkBoxing() {
	ast.Inspect(s.body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			s.boxedCall(n)
		case *ast.AssignStmt:
			if len(n.Lhs) == len(n.Rhs) {
				for i, target := range n.Lhs {
					if id, blank := ast.Unparen(target).(*ast.Ident); blank && id.Name == "_" {
						continue
					}
					s.boxed(n.Rhs[i], s.typed(n.Lhs[i], n.Rhs[i]))
				}
			}
		case *ast.ValueSpec:
			if n.Type != nil {
				for _, value := range n.Values {
					s.boxed(value, s.typed(n.Type, value))
				}
			}
		case *ast.ReturnStmt:
			s.boxedReturn(n)
		case *ast.CompositeLit:
			s.boxedLiteral(n)
		case *ast.SendStmt:
			if ch, ok := rangeUnder(s.typed(n.Chan, n.Value)).(*types.Chan); ok {
				s.boxed(n.Value, ch.Elem())
			}
		}
		return true
	})
}

// boxed makes the result unknown when e carries the value and its type has
// methods that an interface or type parameter of type target would expose.
func (s *rangeScope) boxed(e ast.Expr, target types.Type) {
	if target == nil || !types.IsInterface(target) || s.class(e) == rangeNone {
		return
	}
	if rangeMethodBearing(s.typed(e, e), nil) {
		s.flow.unknown = true
	}
}

// typed is the type of e. Without one, nothing is proven about what value
// carries: the result is unknown when it carries the range value.
func (s *rangeScope) typed(e, value ast.Expr) types.Type {
	t := s.info.TypeOf(e)
	if t == nil && s.class(value) != rangeNone {
		s.flow.unknown = true
	}
	return t
}

// rangeUnder is the underlying type of t, or nil.
func rangeUnder(t types.Type) types.Type {
	if t == nil {
		return nil
	}
	return t.Underlying()
}

// anyCarried reports an expression of exprs that carries the range value.
func (s *rangeScope) anyCarried(exprs []ast.Expr) bool {
	for _, e := range exprs {
		if s.class(e) != rangeNone {
			return true
		}
	}
	return false
}

func (s *rangeScope) boxedCall(call *ast.CallExpr) {
	if tv, ok := s.info.Types[call.Fun]; ok && tv.IsType() {
		if len(call.Args) != 1 {
			return
		}
		if types.IsInterface(tv.Type) {
			s.boxed(call.Args[0], tv.Type)
		} else if s.class(call.Args[0]) != rangeNone && rangeMethodBearing(tv.Type, nil) {
			// A conversion gives the value methods of the new type.
			s.flow.unknown = true
		}
		return
	}
	if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok {
		if builtin, ok := s.info.Uses[id].(*types.Builtin); ok {
			if builtin.Name() == "append" && len(call.Args) > 1 && !call.Ellipsis.IsValid() {
				slice, ok := rangeUnder(s.info.TypeOf(call.Args[0])).(*types.Slice)
				if !ok && s.anyCarried(call.Args[1:]) {
					s.flow.unknown = true
				}
				if ok {
					for _, arg := range call.Args[1:] {
						s.boxed(arg, slice.Elem())
					}
				}
			}
			return
		}
	}
	signature, ok := rangeUnder(s.info.TypeOf(call.Fun)).(*types.Signature)
	if !ok {
		// Without the callee's type its parameters are not known.
		if s.anyCarried(call.Args) {
			s.flow.unknown = true
		}
		return
	}
	var origin *types.Signature
	if fn := rangeCallFunc(call, s.info); fn != nil {
		origin = fn.Origin().Signature()
	}
	for i, arg := range call.Args {
		s.boxed(arg, rangeParamType(signature, i, call.Ellipsis.IsValid()))
		if origin != nil {
			// A type parameter takes the argument's methods with it.
			s.boxed(arg, rangeParamType(origin, i, call.Ellipsis.IsValid()))
		}
	}
}

// rangeParamType is the type the i-th argument of a call is assigned to.
func rangeParamType(signature *types.Signature, i int, ellipsis bool) types.Type {
	params := signature.Params()
	if params.Len() == 0 {
		return nil
	}
	if signature.Variadic() && i >= params.Len()-1 {
		last := params.At(params.Len() - 1).Type()
		if ellipsis {
			return last
		}
		if slice, ok := last.Underlying().(*types.Slice); ok {
			return slice.Elem()
		}
		return nil
	}
	if i >= params.Len() {
		return nil
	}
	return params.At(i).Type()
}

func (s *rangeScope) boxedReturn(ret *ast.ReturnStmt) {
	signature := s.signature
	for node := s.parents[ret]; node != nil; node = s.parents[node] {
		if lit, ok := node.(*ast.FuncLit); ok {
			signature, _ = s.info.TypeOf(lit).(*types.Signature)
			break
		}
	}
	if signature == nil || signature.Results().Len() != len(ret.Results) {
		return
	}
	for i, result := range ret.Results {
		s.boxed(result, signature.Results().At(i).Type())
	}
}

func (s *rangeScope) boxedLiteral(lit *ast.CompositeLit) {
	t := s.info.TypeOf(lit)
	if t == nil {
		return
	}
	switch u := t.Underlying().(type) {
	case *types.Struct:
		for i, element := range lit.Elts {
			if kv, ok := element.(*ast.KeyValueExpr); ok {
				s.boxed(kv.Value, s.info.TypeOf(kv.Key))
			} else if i < u.NumFields() {
				s.boxed(element, u.Field(i).Type())
			}
		}
	case *types.Slice:
		s.boxedElements(lit, nil, u.Elem())
	case *types.Array:
		s.boxedElements(lit, nil, u.Elem())
	case *types.Map:
		s.boxedElements(lit, u.Key(), u.Elem())
	}
}

func (s *rangeScope) boxedElements(lit *ast.CompositeLit, key, elem types.Type) {
	for _, element := range lit.Elts {
		if kv, ok := element.(*ast.KeyValueExpr); ok {
			if key != nil {
				s.boxed(kv.Key, key)
			}
			element = kv.Value
		}
		s.boxed(element, elem)
	}
}

// rangeMethodBearing reports a type whose values have methods of their own,
// or hold such values where reflection-driven code such as fmt calls them:
// in a field, element or key, or behind a pointer fmt prints through.
// Interfaces are not: what they hold entered them through a check. Types of
// the text packages and fmt have data methods only.
func rangeMethodBearing(t types.Type, seen map[*types.Named]bool) bool {
	switch u := types.Unalias(t).(type) {
	case *types.Named:
		if seen[u] || types.IsInterface(u) {
			return false
		}
		if u.Obj().Pkg() != nil && (rangeTextPackages[u.Obj().Pkg().Path()] || u.Obj().Pkg().Path() == "fmt") {
			return false
		}
		if types.NewMethodSet(u).Len() > 0 {
			return true
		}
		if seen == nil {
			seen = make(map[*types.Named]bool)
		}
		seen[u] = true
		return rangeMethodBearing(u.Underlying(), seen)
	case *types.TypeParam:
		// Its type argument may have any methods.
		return true
	case *types.Pointer:
		if named, ok := types.Unalias(u.Elem()).(*types.Named); ok && !types.IsInterface(named) && types.NewMethodSet(u).Len() > 0 {
			if named.Obj().Pkg() == nil || !rangeTextPackages[named.Obj().Pkg().Path()] && named.Obj().Pkg().Path() != "fmt" {
				return true
			}
		}
		// fmt prints through one pointer, not through a pointer to one.
		if _, double := u.Elem().Underlying().(*types.Pointer); double {
			return false
		}
		return rangeMethodBearing(u.Elem(), seen)
	case *types.Slice:
		return rangeMethodBearing(u.Elem(), seen)
	case *types.Array:
		return rangeMethodBearing(u.Elem(), seen)
	case *types.Map:
		return rangeMethodBearing(u.Key(), seen) || rangeMethodBearing(u.Elem(), seen)
	case *types.Struct:
		for field := range u.Fields() {
			if rangeMethodBearing(field.Type(), seen) {
				return true
			}
		}
	}
	return false
}
