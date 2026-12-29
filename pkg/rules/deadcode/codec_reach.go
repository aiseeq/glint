package deadcode

import (
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
)

// codecUse tells which fields of a struct a use of its value touches.
type codecUse int

const (
	// wholeValue is a conversion, or a scan of unknown ways: every field.
	wholeValue codecUse = iota
	// byReflection is a codec: the exported fields, and those of an embedded
	// struct.
	byReflection
	// jsonDecoding and jsonEncoding are encoding/json: the fields it takes, and
	// none of a type that decodes or encodes itself.
	jsonDecoding
	jsonEncoding
)

// codecReach gathers the fields that uses of values reach through pointers,
// slices, maps and other fields. A field is known by its declaration, so that
// two types with one underlying struct share theirs.
type codecReach struct {
	ctx    *core.GoProjectContext
	fields map[token.Pos]bool
	// params are the type parameters met on the way, each once.
	params []reachedParam
	// walked keeps the uses apart: a type JSON has gone through is gone
	// through again for YAML, which takes the fields JSON skips.
	walked map[reachStep]bool
}

// reachedParam is a type parameter a use reaches: through a pointer or, with
// byValue, as the very type a JSON decoder is given, which must be a pointer.
type reachedParam struct {
	param   *types.TypeParam
	byValue bool
}

type reachStep struct {
	t   types.Type
	use codecUse
	// addressable: the methods of the pointer to the value can be called.
	addressable bool
}

func newCodecReach(ctx *core.GoProjectContext) *codecReach {
	return &codecReach{ctx: ctx, fields: make(map[token.Pos]bool), walked: make(map[reachStep]bool)}
}

// add records what a value of type t reaches when it is used so.
func (r *codecReach) add(t types.Type, use codecUse) {
	if t != nil {
		r.walk(reachStep{t: types.Unalias(t), use: use})
	}
}

// addDecoded records what a decoder given a value of type t fills. JSON
// refuses anything but a pointer: json.Unmarshal(body, reply{}) fills nothing.
func (r *codecReach) addDecoded(t types.Type, use codecUse) {
	if t == nil {
		return
	}
	if use == jsonDecoding {
		if param, ok := types.Unalias(t).(*types.TypeParam); ok {
			r.addParam(reachedParam{param: param, byValue: true})
			return
		}
		if _, ok := t.Underlying().(*types.Pointer); !ok {
			return
		}
	}
	r.add(t, use)
}

func (r *codecReach) addParam(param reachedParam) {
	if !slices.Contains(r.params, param) {
		r.params = append(r.params, param)
	}
}

func (r *codecReach) walk(step reachStep) {
	if r.walked[step] {
		return
	}
	r.walked[step] = true
	into := func(t types.Type, addressable bool) {
		r.walk(reachStep{t: types.Unalias(t), use: step.use, addressable: addressable})
	}
	switch typ := step.t.(type) {
	case *types.TypeParam:
		r.addParam(reachedParam{param: typ})
	case *types.Named:
		if !takesItself(typ, step) {
			into(typ.Underlying(), step.addressable)
		}
	case *types.Struct:
		fields, lending := usedFields(typ, step.use)
		for _, field := range fields {
			r.reach(field)
			into(field.Type(), step.addressable)
		}
		for _, field := range lending {
			r.reach(field)
		}
	case *types.Pointer:
		into(typ.Elem(), true)
	case *types.Slice:
		into(typ.Elem(), true)
	case *types.Array:
		into(typ.Elem(), step.addressable)
	case *types.Map:
		into(typ.Elem(), false)
	}
}

func (r *codecReach) reach(field *types.Var) {
	r.fields[r.ctx.SourceObject(field.Origin()).Pos()] = true
}

// takesItself reports a type JSON leaves to its own method. Decoding always has
// a pointer to call it on; encoding calls the method of a pointer only where
// the value has an address, which one in a map does not.
func takesItself(typ *types.Named, step reachStep) bool {
	switch step.use {
	case jsonDecoding:
		methods := types.NewMethodSet(types.NewPointer(typ))
		return hasMethod(methods, "UnmarshalJSON", "func([]byte) error") || hasMethod(methods, "UnmarshalText", "func([]byte) error")
	case jsonEncoding:
		var receiver types.Type = typ
		if step.addressable {
			receiver = types.NewPointer(typ)
		}
		methods := types.NewMethodSet(receiver)
		return hasMethod(methods, "MarshalJSON", "func() ([]byte, error)") || hasMethod(methods, "MarshalText", "func() ([]byte, error)")
	}
	return false
}

// hasMethod reports a method of the set with the name and the signature: one
// of another signature does not implement the interface JSON looks for.
func hasMethod(methods *types.MethodSet, name, signature string) bool {
	method := methods.Lookup(nil, name)
	if method == nil {
		return false
	}
	sig, ok := method.Type().(*types.Signature)
	if !ok {
		return false
	}
	unnamed := types.NewSignatureType(nil, nil, nil, withoutNames(sig.Params()), withoutNames(sig.Results()), sig.Variadic())
	return types.TypeString(unnamed, nil) == signature
}

func withoutNames(tuple *types.Tuple) *types.Tuple {
	vars := make([]*types.Var, tuple.Len())
	for i := range vars {
		vars[i] = types.NewParam(token.NoPos, nil, "", types.Unalias(tuple.At(i).Type()))
	}
	return types.NewTuple(vars...)
}

// usedFields returns the fields a use of a struct takes. For JSON the fields of
// embedded structs are among them, and the embedded fields that lend them are
// returned apart.
func usedFields(structType *types.Struct, use codecUse) (fields, lending []*types.Var) {
	if use == jsonDecoding || use == jsonEncoding {
		fields, lending = jsonFieldsOf(structType)
		return slices.DeleteFunc(fields, func(field *types.Var) bool {
			return use == jsonDecoding && !decodable(field.Type())
		}), lending
	}
	for field := range structType.Fields() {
		if use == wholeValue || field.Exported() || field.Embedded() && embeddedStruct(field) != nil {
			fields = append(fields, field)
		}
	}
	return fields, nil
}

// decodable reports a type JSON has values for: a function has none.
func decodable(t types.Type) bool {
	switch t.Underlying().(type) {
	case *types.Signature, *types.Chan:
		return false
	}
	return true
}

// jsonCandidate is a field competing for its JSON name.
type jsonCandidate struct {
	field  *types.Var
	depth  int
	tagged bool
}

// jsonStruct is a struct as encoding/json sees it while its fields are
// gathered, one level of embedding after another.
type jsonStruct struct {
	names      []string // in the order they are met
	candidates map[string][]jsonCandidate
	lending    []*types.Var
	// next are the structs embedded in the level at hand, with the times each
	// is: the names of one embedded twice collide.
	next  []types.Type
	times map[types.Type]int
}

// jsonFieldsOf returns the fields encoding/json takes for a struct, by its own
// rules: the fields of an embedded struct without a name of its own count as
// the outer one's; of the fields of one name the least deep wins, among those
// a tagged one, and where two are left none is taken.
func jsonFieldsOf(structType *types.Struct) (fields, lending []*types.Var) {
	gathered := &jsonStruct{
		candidates: make(map[string][]jsonCandidate),
		next:       []types.Type{structType},
		times:      map[types.Type]int{structType: 1},
	}
	visited := make(map[types.Type]bool)
	for depth := 0; len(gathered.next) > 0; depth++ {
		level, times := gathered.next, gathered.times
		gathered.next, gathered.times = nil, make(map[types.Type]int)
		for _, from := range level {
			if fromStruct, ok := from.Underlying().(*types.Struct); ok && !visited[from] {
				visited[from] = true
				gathered.addLevel(fromStruct, depth, times[from] > 1)
			}
		}
	}
	for _, name := range gathered.names {
		if field := dominantField(gathered.candidates[name]); field != nil {
			fields = append(fields, field)
		}
	}
	return fields, gathered.lending
}

// addLevel adds the fields of one struct, met at the depth.
func (s *jsonStruct) addLevel(from *types.Struct, depth int, twice bool) {
	for i := range from.NumFields() {
		field := from.Field(i)
		inner := embeddedStruct(field)
		name, skipped := jsonTagName(from.Tag(i))
		if skipped || !field.Exported() && inner == nil {
			continue
		}
		if inner != nil && name == "" {
			s.lending = append(s.lending, field)
			if s.times[inner]++; s.times[inner] == 1 {
				s.next = append(s.next, inner)
			}
			continue
		}
		candidate := jsonCandidate{field: field, depth: depth, tagged: name != ""}
		if name == "" {
			name = field.Name()
		}
		if s.candidates[name] == nil {
			s.names = append(s.names, name)
		}
		s.candidates[name] = append(s.candidates[name], candidate)
		if twice {
			s.candidates[name] = append(s.candidates[name], candidate)
		}
	}
}

// dominantField returns the field that gets the name, or nil when two have
// equal claims to it. The candidates come by depth.
func dominantField(candidates []jsonCandidate) *types.Var {
	var plain, tagged []*types.Var
	for _, candidate := range candidates {
		if candidate.depth > candidates[0].depth {
			break
		}
		if candidate.tagged {
			tagged = append(tagged, candidate.field)
		} else {
			plain = append(plain, candidate.field)
		}
	}
	claims := tagged
	if len(claims) == 0 {
		claims = plain
	}
	if len(claims) != 1 {
		return nil
	}
	return claims[0]
}

// jsonTagName returns the name a struct tag gives a field in JSON, "" without
// one, and whether it takes the field out of JSON.
func jsonTagName(tag string) (name string, skipped bool) {
	value := reflect.StructTag(tag).Get("json")
	name, _, _ = strings.Cut(value, ",")
	return name, value == "-"
}

// embeddedStruct returns the type of the struct an embedded field holds, itself
// or by pointer, or nil.
func embeddedStruct(field *types.Var) types.Type {
	if !field.Embedded() {
		return nil
	}
	t := types.Unalias(field.Type())
	if ptr, ok := t.(*types.Pointer); ok {
		t = types.Unalias(ptr.Elem())
	}
	if _, ok := t.Underlying().(*types.Struct); !ok {
		return nil
	}
	return t
}

// useBy returns the use a codec function makes of a value: that of
// encoding/json, given as json, when it comes from a package json.
func useBy(fn *types.Func, json codecUse) codecUse {
	if fn.Pkg() != nil && fn.Pkg().Name() == "json" {
		return json
	}
	return byReflection
}
