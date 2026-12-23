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
