package deadcode

import (
	"go/types"
	"reflect"

	"github.com/aiseeq/glint/pkg/core"
)

// methodCall records what a selected method of a generic type sees in its
// receiver: in Client[Shop]{}.Load the E of func (c Client[E]) Load is Shop.
// Each method is recorded apart: a type that is only sent through Save is not
// one that Load decodes.
func (a *fieldAccess) methodCall(selection *types.Selection) {
	fn, ok := selection.Obj().(*types.Func)
	if !ok || fn.Signature().Recv() == nil {
		return
	}
	if types.IsInterface(fn.Signature().Recv().Type()) {
		if a.interfaceMethods[fn.Name()] == nil {
			a.interfaceMethods[fn.Name()] = make(map[*types.Func]bool)
		}
		a.interfaceMethods[fn.Name()][fn] = true
		return
	}
	a.receiverTypeArguments(fn)
}

func (a *fieldAccess) receiverTypeArguments(fn *types.Func) {
	receiver := types.Unalias(fn.Signature().Recv().Type())
	if ptr, ok := receiver.(*types.Pointer); ok {
		receiver = types.Unalias(ptr.Elem())
	}
	named, ok := receiver.(*types.Named)
	if !ok || named.TypeArgs().Len() == 0 {
		return
	}
	origin := core.SourceOf(a.ctx, fn.Origin())
	a.calledMethods[origin] = true
	params := origin.Signature().RecvTypeParams()
	for i := range min(params.Len(), named.TypeArgs().Len()) {
		a.typeArgs[params.At(i)] = append(a.typeArgs[params.At(i)], named.TypeArgs().At(i))
	}
}

// indirectMethodCalls records the type arguments of the methods no selector
// names on their type: the project calls such a method through an interface,
// or a library does (http.Handler), when nothing in the project calls it.
func (a *fieldAccess) indirectMethodCalls() {
	var indirect []*types.Func
	for named := range a.instances {
		for method := range named.Methods() {
			if !a.calledMethods[core.SourceOf(a.ctx, method.Origin())] || a.calledThroughInterface(method) {
				indirect = append(indirect, method)
			}
		}
	}
	for _, method := range indirect {
		a.receiverTypeArguments(method)
	}
}

// calledThroughInterface reports a call of an interface method the method
// stands for. The method of a generic interface may be called where its type
// argument is a parameter still, so there the numbers of values decide.
func (a *fieldAccess) calledThroughInterface(method *types.Func) bool {
	own := method.Signature()
	for called := range a.interfaceMethods[method.Name()] {
		signature := called.Signature()
		if types.Identical(own, signature) || called.Origin() != called &&
			own.Params().Len() == signature.Params().Len() && own.Results().Len() == signature.Results().Len() {
			return true
		}
	}
	return false
}

// codecParam is a type parameter whose values reach the named codec.
type codecParam struct {
	param *types.TypeParam
	codec string
}

// codecName names the codec a function belongs to by its package, which is
// also the key of the field tags it reads: json, yaml, toml, mapstructure.
func codecName(fn *types.Func) string {
	if fn.Pkg() == nil {
		return ""
	}
	return fn.Pkg().Name()
}

// codecParams returns the type parameters the codec reaches in a value of the type.
func codecParams(t types.Type, codec string) []codecParam {
	_, reached := codecReach(t, codec)
	params := make([]codecParam, 0, len(reached))
	for _, param := range reached {
		params = append(params, codecParam{param, codec})
	}
	return params
}

// addTypeArguments adds to the set the structs put in for the type parameters,
// also through other generic functions: in func call[T any]() { Call[T]() } the
// argument of Call is itself a type parameter.
func (a *fieldAccess) addTypeArguments(set map[*types.Named]bool, params []codecParam) {
	followed := make(map[codecParam]bool)
	for len(params) > 0 {
		next := params[len(params)-1]
		params = params[:len(params)-1]
		if followed[next] {
			continue
		}
		followed[next] = true
		for _, arg := range a.typeArgs[next.param] {
			structs, _ := codecReach(arg, next.codec)
			for _, named := range structs {
				set[named] = true
			}
			params = append(params, codecParams(arg, next.codec)...)
		}
	}
}

// codecReach returns the named structs and the type parameters a codec reaches
// in a value of the type through pointers, slices, maps and the fields it does
// not skip.
func codecReach(t types.Type, codec string) (structs []*types.Named, params []*types.TypeParam) {
	seen := make(map[types.Type]bool)
	var walk func(types.Type)
	walk = func(t types.Type) {
		t = types.Unalias(t)
		if seen[t] {
			return
		}
		seen[t] = true
		switch typ := t.(type) {
		case *types.TypeParam:
			params = append(params, typ)
		case *types.Named:
			if _, ok := typ.Underlying().(*types.Struct); ok {
				structs = append(structs, typ)
			}
			walk(typ.Underlying())
		case *types.Struct:
			for i := range typ.NumFields() {
				if !codecSkips(typ.Field(i), typ.Tag(i), codec) {
					walk(typ.Field(i).Type())
				}
			}
		case *types.Chan: // no codec carries one
		case interface{ Elem() types.Type }: // a pointer, slice, array or map
			walk(typ.Elem())
		}
	}
	walk(t)
	return structs, params
}

// codecSkips reports a field the codec leaves alone: an unexported one that is
// not embedded, and one its tag takes out ("-").
func codecSkips(field *types.Var, tag, codec string) bool {
	return !field.Exported() && !field.Embedded() || reflect.StructTag(tag).Get(codec) == "-"
}
