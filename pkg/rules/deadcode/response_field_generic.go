package deadcode

import (
	"go/ast"
	"go/types"
	"slices"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/helpers"
)

// typeArguments follows the types put in for the type parameters of generic
// functions. The methods of generic types are left out: which of them the
// program calls is not seen behind an interface.
type typeArguments struct {
	ctx *core.GoProjectContext
	// putIn are the types the calls put in for each type parameter.
	putIn map[*types.TypeParam][]types.Type
}

// instance records the types put in where a generic function is named.
func (a typeArguments) instance(name *ast.Ident, info *types.Info) {
	instance, ok := info.Instances[name]
	if !ok {
		return
	}
	fn, ok := info.Uses[name].(*types.Func)
	if !ok {
		return
	}
	params := core.SourceOf(a.ctx, fn.Origin()).Signature().TypeParams()
	for i := range min(params.Len(), instance.TypeArgs.Len()) {
		a.putIn[params.At(i)] = append(a.putIn[params.At(i)], instance.TypeArgs.At(i))
	}
}

// structsOf returns the structs JSON fills in the types put in for params.
// With forwarded it follows them through other generic functions: in
// func call[T any]() { Call[T]() } the type put in for Call is itself a type
// parameter.
func (a typeArguments) structsOf(params []reachedParam, forwarded bool) map[*types.Named]bool {
	reach := newStructReach()
	reach.params = slices.Clone(params)
	for i := 0; i < len(reach.params) && (forwarded || i < len(params)); i++ {
		for _, arg := range a.putIn[reach.params[i].param] {
			if reach.params[i].byValue {
				reach.addDecoded(arg, jsonDecoded)
			} else {
				reach.add(arg, jsonDecoded)
			}
		}
	}
	return reach.structs
}

// genericJSON follows JSON decoded inside generic functions to the types put
// in for their type parameters: for func Call[T any](body []byte) (T, error)
// { var out T; json.Unmarshal(body, &out) } the call Call[Shop] decodes Shop.
type genericJSON struct {
	typeArguments
	// decoded reaches the type parameters JSON is decoded into.
	decoded *structReach
}

// call records the type parameters a JSON decoder call fills.
func (g *genericJSON) call(call *ast.CallExpr, info *types.Info) {
	fn := helpers.CalledFunc(call, info)
	if fn == nil || !slices.Contains(decodeFuncs, fn.Name()) || codecFields(fn, jsonDecoded) != jsonDecoded {
		return
	}
	for i, arg := range call.Args {
		if isUntypedParam(fn.Signature(), i) {
			g.decoded.addDecoded(info.TypeOf(arg), jsonDecoded)
		}
	}
}
