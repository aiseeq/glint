package deadcode

import (
	"go/ast"
	"go/types"
	"reflect"
	"slices"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/helpers"
)

// genericJSON follows JSON decoded inside generic functions to the types put
// in for their type parameters: for func Call[T any](body []byte) (T, error)
// { var out T; json.Unmarshal(body, &out) } the call Call[Shop] decodes Shop.
// The methods of generic types are left out: which of them the program calls
// is not seen behind an interface.
type genericJSON struct {
	ctx *core.GoProjectContext
	// decoded are the type parameters JSON is decoded into.
	decoded []*types.TypeParam
	// putIn are the types the calls put in for each type parameter.
	putIn map[*types.TypeParam][]types.Type
}

// instance records the types put in where a generic function is named.
func (g *genericJSON) instance(name *ast.Ident, info *types.Info) {
	instance, ok := info.Instances[name]
	if !ok {
		return
	}
	fn, ok := info.Uses[name].(*types.Func)
	if !ok {
		return
	}
	params := core.SourceOf(g.ctx, fn.Origin()).Signature().TypeParams()
	for i := range min(params.Len(), instance.TypeArgs.Len()) {
		g.putIn[params.At(i)] = append(g.putIn[params.At(i)], instance.TypeArgs.At(i))
	}
}

// call records the type parameters a JSON decoder call fills.
func (g *genericJSON) call(call *ast.CallExpr, info *types.Info) {
	fn := helpers.CalledFunc(call, info)
	if fn == nil || fn.Pkg() == nil || fn.Pkg().Name() != "json" || !slices.Contains(decodeFuncs, fn.Name()) {
		return
	}
	for i, arg := range call.Args {
		if isUntypedParam(fn.Signature(), i) {
			_, params := jsonReach(info.TypeOf(arg))
			g.decoded = append(g.decoded, params...)
		}
	}
}

// structs returns the structs put in for the decoded type parameters, also
// through other generic functions: in func call[T any]() { Call[T]() } the
// type put in for Call is itself a type parameter.
func (g *genericJSON) structs() map[*types.Named]bool {
	found := make(map[*types.Named]bool)
	followed := make(map[*types.TypeParam]bool)
	for queue := g.decoded; len(queue) > 0; queue = queue[1:] {
		if followed[queue[0]] {
			continue
		}
		followed[queue[0]] = true
		for _, arg := range g.putIn[queue[0]] {
			structs, params := jsonReach(arg)
			for _, named := range structs {
				found[named] = true
			}
			queue = append(queue, params...)
		}
	}
	return found
}

// jsonReach returns the named structs and the type parameters JSON fills in a
// value of the type: through pointers, slices, maps and fields, but not
// through an unexported field that is not embedded nor one tagged json:"-". It
// stops at a named slice or map, as addReachableStructs does for a direct call.
func jsonReach(t types.Type) (structs []*types.Named, params []*types.TypeParam) {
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
				walk(typ.Underlying())
			}
		case *types.Struct:
			for i := range typ.NumFields() {
				field := typ.Field(i)
				if (field.Exported() || field.Embedded()) && reflect.StructTag(typ.Tag(i)).Get("json") != "-" {
					walk(field.Type())
				}
			}
		case *types.Chan: // JSON has no channels
		case interface{ Elem() types.Type }: // a pointer, slice, array or map
			walk(typ.Elem())
		}
	}
	walk(t)
	return structs, params
}
