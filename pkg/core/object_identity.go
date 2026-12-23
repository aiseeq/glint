package core

import (
	"fmt"
	"go/types"
	"strconv"
	"strings"
)

// ImplementsBySignature compares method sets across independent type loads.
// Named types include their package path; parameter names are immaterial.
func ImplementsBySignature(t types.Type, iface *types.Interface) bool {
	if !iface.IsMethodSet() {
		return false
	}
	set := types.NewMethodSet(t)
	for m := range iface.Methods() {
		sel := set.Lookup(m.Pkg(), m.Name())
		if sel == nil || signatureTypeKey(m.Type()) != signatureTypeKey(sel.Type()) {
			return false
		}
	}
	return true
}

// signatureTypeKey describes a type without the names of signature variables.
// The names and tags of struct fields remain part of the type.
func signatureTypeKey(t types.Type) string {
	t = types.Unalias(t)
	list := func(tuple *types.Tuple) string {
		parts := make([]string, tuple.Len())
		for i := range parts {
			parts[i] = signatureTypeKey(tuple.At(i).Type())
		}
		return strings.Join(parts, ",")
	}
	switch typ := t.(type) {
	case *types.Basic:
		// byte and uint8 differ in name only, and so do rune and int32.
		return types.Typ[typ.Kind()].Name()
	case *types.Signature:
		return fmt.Sprintf("func(%s)(%s)/%t", list(typ.Params()), list(typ.Results()), typ.Variadic())
	case *types.Named:
		obj := typ.Obj()
		name := obj.Name()
		if obj.Pkg() != nil {
			name = obj.Pkg().Path() + "." + name
		}
		args := make([]string, typ.TypeArgs().Len())
		for i := range args {
			args[i] = signatureTypeKey(typ.TypeArgs().At(i))
		}
		return "named:" + strconv.Quote(name) + "[" + strings.Join(args, ",") + "]"
	case *types.Pointer:
		return "*" + signatureTypeKey(typ.Elem())
	case *types.Slice:
		return "[]" + signatureTypeKey(typ.Elem())
	case *types.Array:
		return fmt.Sprintf("[%d]%s", typ.Len(), signatureTypeKey(typ.Elem()))
	case *types.Map:
		return "map[" + signatureTypeKey(typ.Key()) + "]" + signatureTypeKey(typ.Elem())
	case *types.Chan:
		return fmt.Sprintf("chan%d:%s", typ.Dir(), signatureTypeKey(typ.Elem()))
	case *types.Struct:
		var b strings.Builder
		b.WriteString("struct{")
		for i := 0; i < typ.NumFields(); i++ {
			field := typ.Field(i)
			fmt.Fprintf(&b, "%q:%t:%q:%s;", types.Id(field.Pkg(), field.Name()), field.Embedded(), typ.Tag(i), signatureTypeKey(field.Type()))
		}
		b.WriteByte('}')
		return b.String()
	case *types.Interface:
		if typ.IsMethodSet() {
			var b strings.Builder
			b.WriteString("interface{")
			for method := range typ.Methods() {
				fmt.Fprintf(&b, "%q:%s;", types.Id(method.Pkg(), method.Name()), signatureTypeKey(method.Type()))
			}
			b.WriteByte('}')
			return b.String()
		}
	}
	return types.TypeString(t, func(p *types.Package) string { return p.Path() })
}

// pairObjects maps the package-level objects of one load of a package, their
// methods and their fields to those of the same name and kind in another load.
func pairObjects(from, to *types.Package) map[types.Object]types.Object {
	pairs := objectPairs{}
	for _, name := range from.Scope().Names() {
		pairs.add(from.Scope().Lookup(name), to.Scope().Lookup(name))
	}
	return pairs
}

type objectPairs map[types.Object]types.Object

func (pairs objectPairs) add(from, to types.Object) {
	switch from := from.(type) {
	case *types.Const:
		if to, ok := to.(*types.Const); ok {
			pairs[from] = to
		}
	case *types.Var:
		if to, ok := to.(*types.Var); ok {
			pairs[from] = to
			pairs.types(from.Type(), to.Type())
		}
	case *types.Func:
		if to, ok := to.(*types.Func); ok {
			pairs[from] = to
			pairs.types(from.Type(), to.Type())
		}
	case *types.TypeName:
		if to, ok := to.(*types.TypeName); ok {
			pairs[from] = to
			pairs.declared(from, to)
		}
	}
}

// declared pairs what a type declaration holds.
func (pairs objectPairs) declared(from, to *types.TypeName) {
	if from.IsAlias() || to.IsAlias() {
		pairs.types(types.Unalias(from.Type()), types.Unalias(to.Type()))
		return
	}
	fromNamed, ok := from.Type().(*types.Named)
	if !ok {
		return
	}
	toNamed, ok := to.Type().(*types.Named)
	if !ok {
		return
	}
	methods := make(map[string]*types.Func, toNamed.NumMethods())
	for method := range toNamed.Methods() {
		methods[method.Name()] = method
	}
	for method := range fromNamed.Methods() {
		if same, ok := methods[method.Name()]; ok {
			pairs.add(method, same)
		}
	}
	pairs.types(fromNamed.Underlying(), toNamed.Underlying())
}

// types pairs the fields and the interface methods written out in a type. A
// named type is paired by its own declaration, which also ends the recursion.
func (pairs objectPairs) types(from, to types.Type) {
	switch from := from.(type) {
	case *types.Struct:
		if to, ok := to.(*types.Struct); ok {
			fields := make(map[string]*types.Var, to.NumFields())
			for field := range to.Fields() {
				fields[field.Name()] = field
			}
			for field := range from.Fields() {
				if same, ok := fields[field.Name()]; ok {
					pairs.add(field, same)
				}
			}
		}
	case *types.Interface:
		if to, ok := to.(*types.Interface); ok {
			methods := make(map[string]*types.Func, to.NumExplicitMethods())
			for method := range to.ExplicitMethods() {
				methods[method.Name()] = method
			}
			for method := range from.ExplicitMethods() {
				if same, ok := methods[method.Name()]; ok {
					pairs.add(method, same)
				}
			}
			for i := range min(from.NumEmbeddeds(), to.NumEmbeddeds()) {
				pairs.types(from.EmbeddedType(i), to.EmbeddedType(i))
			}
		}
	case *types.Map:
		if to, ok := to.(*types.Map); ok {
			pairs.types(from.Key(), to.Key())
			pairs.types(from.Elem(), to.Elem())
		}
	case *types.Signature:
		if to, ok := to.(*types.Signature); ok {
			pairs.tuples(from.Params(), to.Params())
			pairs.tuples(from.Results(), to.Results())
		}
	case interface{ Elem() types.Type }: // pointer, slice, array, channel
		if to, ok := to.(interface{ Elem() types.Type }); ok {
			pairs.types(from.Elem(), to.Elem())
		}
	}
}

func (pairs objectPairs) tuples(from, to *types.Tuple) {
	for i := range min(from.Len(), to.Len()) {
		pairs.types(from.At(i).Type(), to.At(i).Type())
	}
}
