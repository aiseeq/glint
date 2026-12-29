package deadcode

import (
	"go/types"
	"maps"
	"reflect"
	"slices"
	"strings"
)

// reachedFields tells which fields of a struct a use of its value touches.
type reachedFields int

const (
	// everyField is a conversion, or a scan of unknown ways.
	everyField reachedFields = iota
	// exportedFields is a codec: an unexported field is not seen by it, unless
	// embedded, for the exported fields of its own.
	exportedFields
	// jsonDecoded and jsonEncoded are JSON: a field tagged json:"-" is left
	// alone as well, and so are the fields of a type that decodes or encodes
	// itself and one hidden by a field of the same name less deep.
	jsonDecoded
	jsonEncoded
)

// jsonOwnMethods are the methods by which a type decodes or encodes itself.
var jsonOwnMethods = map[reachedFields][]string{
	jsonDecoded: {"UnmarshalJSON", "UnmarshalText"},
	jsonEncoded: {"MarshalJSON", "MarshalText"},
}

// structReach gathers the named structs that values of some types reach
// through pointers, slices, maps and fields.
type structReach struct {
	structs map[*types.Named]bool
	// params are the type parameters met on the way, each once.
	params []reachedParam
	// walked keeps the uses apart: a type JSON has gone through is gone
	// through again for YAML, which reads the fields JSON skips.
	walked map[reachStep]bool
}

// reachedParam is a type parameter a use reaches: through a pointer or, with
// byValue, as the very type a JSON decoder is given, which must be a pointer.
type reachedParam struct {
	param   *types.TypeParam
	byValue bool
}

type reachStep struct {
	t      types.Type
	fields reachedFields
}

func newStructReach() *structReach {
	return &structReach{structs: make(map[*types.Named]bool), walked: make(map[reachStep]bool)}
}

// add records what a value of type t reaches when its fields are used so.
func (r *structReach) add(t types.Type, fields reachedFields) {
	t = types.Unalias(t)
	if t == nil || r.walked[reachStep{t, fields}] {
		return
	}
	r.walked[reachStep{t, fields}] = true
	switch typ := t.(type) {
	case *types.TypeParam:
		r.addParam(reachedParam{param: typ})
	case *types.Named:
		if _, ok := typ.Underlying().(*types.Struct); ok {
			r.structs[typ] = true
		}
		if !hasMethod(typ, jsonOwnMethods[fields]) {
			r.add(typ.Underlying(), fields)
		}
	case *types.Struct:
		if len(jsonOwnMethods[fields]) > 0 {
			r.addJSONFields(typ, fields, nil, nil)
			return
		}
		for field := range typ.Fields() {
			if fields == everyField || field.Exported() || field.Embedded() {
				r.add(field.Type(), fields)
			}
		}
	case *types.Chan: // no codec has channels
	case interface{ Elem() types.Type }: // a pointer, slice, array or map
		r.add(typ.Elem(), fields)
	}
}

// addDecoded records what a decoder given a value of type t fills. JSON
// refuses anything but a pointer: json.Unmarshal(body, reply{}) fills nothing.
func (r *structReach) addDecoded(t types.Type, fields reachedFields) {
	if t == nil {
		return
	}
	if fields == jsonDecoded {
		if param, ok := types.Unalias(t).(*types.TypeParam); ok {
			r.addParam(reachedParam{param: param, byValue: true})
			return
		}
		if _, ok := t.Underlying().(*types.Pointer); !ok {
			return
		}
	}
	r.add(t, fields)
}

func (r *structReach) addParam(param reachedParam) {
	if !slices.Contains(r.params, param) {
		r.params = append(r.params, param)
	}
}

// addJSONFields adds the fields of a struct JSON uses. An embedded struct
// without a name of its own lends its fields to the outer one, but those the
// outer one has itself (hidden). outer are the structs it is embedded in.
func (r *structReach) addJSONFields(structType *types.Struct, fields reachedFields, hidden map[string]bool, outer []*types.Struct) {
	if slices.Contains(outer, structType) {
		return
	}
	outer = append(slices.Clip(outer), structType)
	names := maps.Clone(hidden)
	if names == nil {
		names = make(map[string]bool)
	}
	var embedded []*types.Struct
	for i := range structType.NumFields() {
		name, used := jsonFieldName(structType, i)
		if !used {
			continue
		}
		if name == "" {
			if named, lent := embeddedStruct(structType.Field(i)); lent != nil {
				r.structs[named] = true
				embedded = append(embedded, lent)
				continue
			}
			name = structType.Field(i).Name()
		}
		if names[name] = true; !hidden[name] {
			r.add(structType.Field(i).Type(), fields)
		}
	}
	for _, lent := range embedded {
		r.addJSONFields(lent, fields, names, outer)
	}
}

// jsonFieldName returns the name the tag of field i gives it, "" without one,
// and whether JSON uses the field at all.
func jsonFieldName(structType *types.Struct, i int) (string, bool) {
	field := structType.Field(i)
	tag := reflect.StructTag(structType.Tag(i)).Get("json")
	name, _, _ := strings.Cut(tag, ",")
	return name, tag != "-" && (field.Exported() || field.Embedded())
}

// embeddedStruct returns the named type and the struct an embedded field
// holds, itself or by pointer, or nil.
func embeddedStruct(field *types.Var) (*types.Named, *types.Struct) {
	if !field.Embedded() {
		return nil, nil
	}
	t := types.Unalias(field.Type())
	if ptr, ok := t.(*types.Pointer); ok {
		t = types.Unalias(ptr.Elem())
	}
	named, ok := t.(*types.Named)
	if !ok {
		return nil, nil
	}
	structType, ok := named.Underlying().(*types.Struct)
	if !ok {
		return nil, nil
	}
	return named, structType
}

func hasMethod(typ *types.Named, names []string) bool {
	if len(names) == 0 {
		return false
	}
	methods := types.NewMethodSet(types.NewPointer(typ))
	return slices.ContainsFunc(names, func(name string) bool { return methods.Lookup(nil, name) != nil })
}

// codecFields returns the fields a call of a codec function uses: JSON when it
// comes from a package json.
func codecFields(fn *types.Func, json reachedFields) reachedFields {
	if fn.Pkg() != nil && fn.Pkg().Name() == "json" {
		return json
	}
	return exportedFields
}
