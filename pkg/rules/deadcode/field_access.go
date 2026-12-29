package deadcode

import (
	"errors"
	"go/ast"
	"go/token"
	"go/types"
	"reflect"
	"slices"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/helpers"
)

// fieldAccess records how the loaded packages touch struct fields. It is the
// one traversal unused-field, never-assigned-field and unused-config-field
// share; each rule reads the sets it needs.
//
// Fields are keyed by the position of their declaration rather than by
// *types.Var: a field reached through an instantiated generic type is a
// different object than the one its declaration defines.
type fieldAccess struct {
	ctx *core.GoProjectContext
	// read: the value is consumed — a selector that is not the target of an
	// assignment or of ++/--, including &x.f, which hands the value out.
	read map[token.Pos]bool
	// written: assigned, updated, named as a key in a composite literal, filled
	// by a positional literal, or handed out by address.
	written map[token.Pos]bool
	// valueWritten: written with something other than a provable nil — a
	// field only ever given nil or (*T)(nil) holds no value.
	valueWritten map[token.Pos]bool
	// dereferenced: a pointer or interface field used through (x.f.y,
	// x.f.M(), *x.f), or a panicking type assertion on an interface field.
	dereferenced map[token.Pos]bool
	// storedInto: a map field indexed on the left of an assignment or of
	// ++/-- (x.f[k] = v) — the one use of a nil map that panics.
	storedInto map[token.Pos]bool
	// called: a function field used as a call target (x.f(...)).
	called map[token.Pos]bool
	// hashed: the field of a struct used as a whole — compared with == or !=,
	// used as a map key, or handed out as raw memory (unsafe.Pointer,
	// encoding/binary) — which the runtime or the receiver of that memory
	// reads field by field.
	hashed map[token.Pos]bool

	// decoded and encoded are the named structs that reach a decoder or an
	// encoder, following their fields.
	decoded map[*types.Named]bool
	encoded map[*types.Named]bool
	// decodedParams and encodedParams are the type parameters whose values
	// reach a decoder or an encoder inside a generic function (var out T;
	// json.Unmarshal(body, &out)), and typeArgs the types the project puts in
	// for each type parameter: its instances reach the codec as well.
	decodedParams []*types.TypeParam
	encodedParams []*types.TypeParam
	typeArgs      map[*types.TypeParam][]types.Type
	// boxed are the named structs whose values reach an empty interface - an
	// any parameter, fixed or variadic, or an element of a literal of any -
	// following pointers, slices, maps and fields: reflection behind it
	// (templates, fmt, encoders behind a wrapper) may read every exported field.
	boxed map[*types.Named]bool
	// decoderWrappers are the functions that hand an untyped parameter to a
	// decoder (get(path string, out any) { ... Decode(out) }), with the
	// indexes of those parameters.
	decoderWrappers map[*types.Func][]int
	// requestDecoded are the named structs decoded from the body of an
	// incoming request (json.NewDecoder(r.Body).Decode(&req)): what the
	// program's own clients send to it. requestWrappers are the decoder
	// wrappers that decode a request body; requestDecoders the variables
	// holding a decoder of one.
	requestDecoded  map[*types.Named]bool
	requestWrappers map[*types.Func]bool
	requestDecoders map[types.Object]bool
}

func newFieldAccess() *fieldAccess {
	return &fieldAccess{
		read:         make(map[token.Pos]bool),
		written:      make(map[token.Pos]bool),
		valueWritten: make(map[token.Pos]bool),
		dereferenced: make(map[token.Pos]bool),
		storedInto:   make(map[token.Pos]bool),
		called:       make(map[token.Pos]bool),
		hashed:       make(map[token.Pos]bool),
		decoded:      make(map[*types.Named]bool),
		encoded:      make(map[*types.Named]bool),
		boxed:        make(map[*types.Named]bool),
		typeArgs:     make(map[*types.TypeParam][]types.Type),

		decoderWrappers: make(map[*types.Func][]int),
		requestDecoded:  make(map[*types.Named]bool),
		requestWrappers: make(map[*types.Func]bool),
		requestDecoders: make(map[types.Object]bool),
	}
}

// collectProjectFieldAccess records the field accesses of every loaded
// package: a package whose files are not analyzed still reads and writes the
// fields of the ones that are.
type fieldAccessKey struct{}

// projectFieldAccess is collectProjectFieldAccess built once per project and
// shared by the field rules.
func projectFieldAccess(ctx *core.GoProjectContext) (*fieldAccess, error) {
	return core.SharedLoad(ctx, fieldAccessKey{}, func() (*fieldAccess, error) {
		return collectProjectFieldAccess(ctx)
	})
}

func collectProjectFieldAccess(ctx *core.GoProjectContext) (*fieldAccess, error) {
	access := newFieldAccess()
	access.ctx = ctx
	for _, pkg := range ctx.Packages {
		if pkg == nil || pkg.Package == nil || pkg.Package.TypesInfo == nil {
			return nil, errors.New("package has no typed syntax")
		}
		for _, file := range pkg.Package.Syntax {
			access.findDecoderWrappers(file, pkg.Package.TypesInfo)
		}
	}
	for _, pkg := range ctx.Packages {
		for _, file := range pkg.Package.Syntax {
			access.collect(file, pkg.Package.TypesInfo)
		}
	}
	access.addTypeArguments(access.decoded, access.decodedParams)
	access.addTypeArguments(access.encoded, access.encodedParams)
	if ctx.MultipleModules() {
		addSourceTypes(ctx, access.decoded, access.encoded, access.boxed, access.requestDecoded)
	}
	return access, nil
}

// addSourceTypes adds to each set the source declarations of its types: another
// module of the project sees a type through its export data.
func addSourceTypes(ctx *core.GoProjectContext, sets ...map[*types.Named]bool) {
	for _, set := range sets {
		for named := range set {
			if obj, ok := ctx.SourceObject(named.Origin().Obj()).(*types.TypeName); ok {
				if source, ok := obj.Type().(*types.Named); ok {
					set[source] = true
				}
			}
		}
	}
}

// findDecoderWrappers records the functions of a file whose untyped
// parameter goes straight into a decoder call.
func (a *fieldAccess) findDecoderWrappers(file *ast.File, info *types.Info) {
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		obj, ok := info.Defs[fn.Name].(*types.Func)
		if !ok {
			continue
		}
		untyped := make(map[types.Object]int)
		index := 0
		for _, field := range fn.Type.Params.List {
			names := field.Names
			if len(names) == 0 {
				index++
				continue
			}
			for _, name := range names {
				if param := info.Defs[name]; param != nil && isEmptyInterface(param.Type()) {
					untyped[param] = index
				}
				index++
			}
		}
		if len(untyped) == 0 {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if assign, ok := n.(*ast.AssignStmt); ok {
				a.recordRequestDecoders(assign, info)
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			callee := helpers.CalledFunc(call, info)
			if callee == nil || !slices.Contains(decodeFuncs, callee.Name()) {
				return true
			}
			for _, arg := range call.Args {
				if id, ok := ast.Unparen(arg).(*ast.Ident); ok {
					if i, found := untyped[info.Uses[id]]; found && !slices.Contains(a.decoderWrappers[obj], i) {
						a.decoderWrappers[obj] = append(a.decoderWrappers[obj], i)
					}
					if _, found := untyped[info.Uses[id]]; found && a.decodesRequestBody(call, info) {
						a.requestWrappers[obj] = true
					}
				}
			}
			return true
		})
	}
}

// collect records the field accesses of one file in a single pass.
func (a *fieldAccess) collect(file *ast.File, info *types.Info) {
	// Inspect visits a statement before its operands, so the targets of an
	// assignment are known by the time its selectors are classified.
	targets := make(map[ast.Expr]bool)
	nilTargets := make(map[ast.Expr]bool)
	commaOKAssertions := commaOKTypeAssertions(file)

	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			a.recordRequestDecoders(node, info)
			for i, lhs := range node.Lhs {
				a.target(lhs, info, targets)
				if len(node.Lhs) == len(node.Rhs) && helpers.IsNilValue(node.Rhs[i], info) {
					nilTargets[ast.Unparen(lhs)] = true
				}
			}
		case *ast.IncDecStmt:
			a.target(node.X, info, targets)
		case *ast.SelectorExpr:
			a.selector(node, info, targets, nilTargets)
		case *ast.UnaryExpr:
			// &x.f hands the address out: assume the callee writes through it.
			if node.Op == token.AND {
				if pos, ok := a.selectedField(info, node.X); ok {
					a.markWritten(pos, true)
				}
			}
		case *ast.StarExpr:
			if pos, ok := a.selectedField(info, node.X); ok {
				a.dereferenced[pos] = true
			}
		case *ast.CompositeLit:
			a.literal(node, info)
			a.boxedElements(node, info)
		case *ast.BinaryExpr:
			if node.Op == token.EQL || node.Op == token.NEQ {
				a.markHashed(info.TypeOf(node.X))
				a.markHashed(info.TypeOf(node.Y))
			}
		case *ast.CallExpr:
			if pos, ok := a.selectedField(info, node.Fun); ok {
				a.called[pos] = true
			}
			a.serialization(node, info)
			a.emptyInterfaceArguments(node, info)
			a.rawMemory(node, info)
		case *ast.Ident:
			a.typeArguments(node, info)
		case *ast.TypeAssertExpr:
			// x.(type) of a type switch and a comma-ok assertion take a nil
			// interface without panicking.
			if node.Type != nil && !commaOKAssertions[node] {
				if pos, ok := a.selectedField(info, node.X); ok {
					a.dereferenced[pos] = true
				}
			}
		case *ast.IndexExpr:
			// m[k] of a map[any]: the key is hashed as the interface's
			// dynamic value.
			if mapType, ok := underlyingMap(info.TypeOf(node.X)); ok && isEmptyInterface(mapType.Key()) {
				a.markHashed(info.TypeOf(node.Index))
			}
		}
		if expr, ok := n.(ast.Expr); ok {
			if mapType, ok := underlyingMap(info.TypeOf(expr)); ok {
				a.markHashed(mapType.Key())
			}
		}
		return true
	})
}

// binaryLayoutFuncs are the encoding/binary functions that read or fill their
// last argument by its memory layout.
var binaryLayoutFuncs = []string{"Read", "Write", "Size", "Append", "Encode", "Decode"}

// rawMemory marks the fields of a value handed out as raw memory: converted
// to unsafe.Pointer — the kernel behind an ioctl, C code — or passed to
// encoding/binary. That memory is read by its layout, so every field of the
// struct, and of the structs and arrays nested in it, is read.
func (a *fieldAccess) rawMemory(call *ast.CallExpr, info *types.Info) {
	if len(call.Args) == 0 {
		return
	}
	if tv, ok := info.Types[call.Fun]; ok && tv.IsType() {
		if basic, ok := tv.Type.Underlying().(*types.Basic); ok && basic.Kind() == types.UnsafePointer {
			a.markHashed(layoutElem(info.TypeOf(call.Args[0])))
		}
		return
	}
	fn := helpers.CalledFunc(call, info)
	if fn == nil || fn.Pkg() == nil || fn.Pkg().Path() != "encoding/binary" || !slices.Contains(binaryLayoutFuncs, fn.Name()) {
		return
	}
	a.markHashed(layoutElem(info.TypeOf(call.Args[len(call.Args)-1])))
}

// layoutElem returns the type whose memory a pointer or a slice exposes, and
// any other type as is.
func layoutElem(t types.Type) types.Type {
	if t == nil {
		return nil
	}
	switch typ := t.Underlying().(type) {
	case *types.Pointer:
		return typ.Elem()
	case *types.Slice:
		return typ.Elem()
	}
	return t
}

// emptyInterfaceArguments marks the struct values a call hands over as an
// empty interface parameter: such a value is compared or hashed whole (a
// context key, a key of a map[any]). The variadic tail is left out: ...any
// formats or logs its arguments, and printing a field does not use it. An
// interface with methods is used through them, and the methods' own selectors
// count.
func (a *fieldAccess) emptyInterfaceArguments(call *ast.CallExpr, info *types.Info) {
	signature, ok := types.Unalias(info.TypeOf(call.Fun)).(*types.Signature)
	if !ok {
		return
	}
	fixed := signature.Params().Len()
	if signature.Variadic() {
		fixed--
	}
	for i, arg := range call.Args {
		if isUntypedParam(signature, i) && call.Ellipsis == token.NoPos {
			addReflectedStructs(a.boxed, info.TypeOf(arg))
		}
		if i >= fixed {
			continue
		}
		if isEmptyInterface(signature.Params().At(i).Type()) {
			a.markHashed(info.TypeOf(arg))
		}
	}
}

// typeArguments records the types put in for the type parameters of a generic
// function or type, and marks the ones of comparable parameters:
// slices.Contains(seen, p) compares p whole.
func (a *fieldAccess) typeArguments(name *ast.Ident, info *types.Info) {
	instance, ok := info.Instances[name]
	if !ok {
		return
	}
	var params *types.TypeParamList
	switch obj := a.ctx.SourceObject(info.Uses[name]).(type) {
	case *types.Func:
		params = obj.Signature().TypeParams()
	case *types.TypeName:
		if generic, ok := obj.Type().(interface{ TypeParams() *types.TypeParamList }); ok {
			params = generic.TypeParams()
		}
	}
	for i := range min(params.Len(), instance.TypeArgs.Len()) {
		param, arg := params.At(i), instance.TypeArgs.At(i)
		a.typeArgs[param] = append(a.typeArgs[param], arg)
		if constraint, ok := param.Constraint().Underlying().(*types.Interface); ok && constraint.IsComparable() {
			a.markHashed(arg)
		}
	}
}

// receiverTypeArguments records what a selected method of a generic type sees
// in its receiver: in Client[Shop]{}.Load the E of func (c Client[E]) Load is
// Shop. Each method is recorded apart: a type that is only sent through Save
// is not one that Load decodes.
func (a *fieldAccess) receiverTypeArguments(selection *types.Selection) {
	fn, ok := selection.Obj().(*types.Func)
	if !ok || fn.Signature().Recv() == nil {
		return
	}
	receiver := types.Unalias(fn.Signature().Recv().Type())
	if ptr, ok := receiver.(*types.Pointer); ok {
		receiver = types.Unalias(ptr.Elem())
	}
	named, ok := receiver.(*types.Named)
	if !ok {
		return
	}
	params := core.SourceOf(a.ctx, fn.Origin()).Signature().RecvTypeParams()
	for i := range min(params.Len(), named.TypeArgs().Len()) {
		a.typeArgs[params.At(i)] = append(a.typeArgs[params.At(i)], named.TypeArgs().At(i))
	}
}

// addTypeArguments adds to the set the structs put in for the type parameters,
// also through other generic functions: in func call[T any]() { Call[T]() } the
// argument of Call is itself a type parameter.
func (a *fieldAccess) addTypeArguments(set map[*types.Named]bool, params []*types.TypeParam) {
	followed := make(map[*types.TypeParam]bool)
	for len(params) > 0 {
		param := params[len(params)-1]
		params = params[:len(params)-1]
		if followed[param] {
			continue
		}
		followed[param] = true
		for _, arg := range a.typeArgs[param] {
			addReachableStructs(set, arg)
			params = append(params, reachableTypeParams(arg)...)
		}
	}
}

// reachableTypeParams returns the type parameters a codec reaches in a value
// of the type through pointers, slices, maps and the fields it does not skip.
func reachableTypeParams(t types.Type) []*types.TypeParam {
	var params []*types.TypeParam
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
			// Only an instance and a type declared inside a generic function
			// can hold a parameter: the rest of a large model is not walked.
			obj := typ.Obj()
			if typ.TypeArgs().Len() == 0 && (obj.Pkg() == nil || obj.Parent() == obj.Pkg().Scope()) {
				return
			}
			walk(typ.Underlying())
		case *types.Struct:
			for i := range typ.NumFields() {
				if !codecSkips(typ.Field(i), typ.Tag(i)) {
					walk(typ.Field(i).Type())
				}
			}
		case *types.Chan: // no codec carries one
		case interface{ Elem() types.Type }: // a pointer, slice, array or map
			walk(typ.Elem())
		}
	}
	walk(t)
	return params
}

// codecTagKeys are the tag keys by which the codecs name a field.
var codecTagKeys = []string{"json", "yaml", "toml", "xml", "mapstructure"}

// codecSkips reports a field no codec touches: an unexported one that is not
// embedded, and one its tag takes out ("-") without naming it for another codec.
func codecSkips(field *types.Var, tag string) bool {
	if !field.Exported() && !field.Embedded() {
		return true
	}
	skipped := false
	for _, key := range codecTagKeys {
		value, ok := reflect.StructTag(tag).Lookup(key)
		if ok && value != "-" {
			return false
		}
		skipped = skipped || ok
	}
	return skipped
}

// boxedElements records the values of a slice or map literal whose elements
// are an empty interface (map[string]any{"rows": rows}).
func (a *fieldAccess) boxedElements(lit *ast.CompositeLit, info *types.Info) {
	var elem types.Type
	switch typ := types.Unalias(info.TypeOf(lit)).Underlying().(type) {
	case *types.Slice:
		elem = typ.Elem()
	case *types.Array:
		elem = typ.Elem()
	case *types.Map:
		elem = typ.Elem()
	default:
		return
	}
	if !isEmptyInterface(elem) {
		return
	}
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			elt = kv.Value
		}
		addReflectedStructs(a.boxed, info.TypeOf(elt))
	}
}

// isEmptyInterface reports whether t is an interface without methods: any,
// interface{}.
func isEmptyInterface(t types.Type) bool {
	iface, ok := t.Underlying().(*types.Interface)
	return ok && iface.NumMethods() == 0
}

// commaOKTypeAssertions returns the type assertions of the file that give
// their ok result (v, ok := x.(T), and the same in = and var): they take a
// nil interface without panicking.
func commaOKTypeAssertions(file *ast.File) map[*ast.TypeAssertExpr]bool {
	assertions := make(map[*ast.TypeAssertExpr]bool)
	ast.Inspect(file, func(n ast.Node) bool {
		var lhs int
		var rhs []ast.Expr
		switch node := n.(type) {
		case *ast.AssignStmt:
			lhs, rhs = len(node.Lhs), node.Rhs
		case *ast.ValueSpec:
			lhs, rhs = len(node.Names), node.Values
		default:
			return true
		}
		if lhs != 2 || len(rhs) != 1 {
			return true
		}
		if assertion, ok := ast.Unparen(rhs[0]).(*ast.TypeAssertExpr); ok {
			assertions[assertion] = true
		}
		return true
	})
	return assertions
}

// selector classifies one field selector.
func (a *fieldAccess) selector(sel *ast.SelectorExpr, info *types.Info, targets, nilTargets map[ast.Expr]bool) {
	if selection, ok := info.Selections[sel]; ok {
		a.receiverTypeArguments(selection)
		for _, embeddedField := range embeddedSelectionFields(sel, selection, info) {
			a.dereferenced[a.ctx.SourceObject(embeddedField.Origin()).Pos()] = true
		}
	}
	if pos, ok := a.selectedField(info, sel); ok {
		if targets[sel] {
			a.markWritten(pos, !nilTargets[sel])
		} else {
			a.read[pos] = true
		}
	}
	// x.f.y / x.f.M() goes through x.f.
	if pos, ok := a.selectedField(info, sel.X); ok {
		a.dereferenced[pos] = true
	}
}

func embeddedSelectionFields(sel *ast.SelectorExpr, selection *types.Selection, info *types.Info) []*types.Var {
	if selection.Kind() == types.MethodExpr {
		return nil // selecting a method expression does not bind a receiver
	}

	index := selection.Index()
	fieldPathLen := len(index) - 1 // the last index selects the field or method itself
	if fieldPathLen <= 0 {
		return nil
	}

	methodHasPointerReceiver := false
	if selection.Kind() == types.MethodVal {
		if method, ok := selection.Obj().(*types.Func); ok {
			if signature, ok := method.Type().(*types.Signature); ok && signature.Recv() != nil {
				_, methodHasPointerReceiver = types.Unalias(signature.Recv().Type()).Underlying().(*types.Pointer)
			}
		}
	}

	current := types.Unalias(info.TypeOf(sel.X))
	structType := selectionStruct(current)
	var fields []*types.Var
	for i := range fieldPathLen {
		if structType == nil || index[i] >= structType.NumFields() {
			return fields
		}
		field := structType.Field(index[i])
		if !field.Embedded() {
			return fields
		}
		// A nil embedded pointer is passed directly to a pointer-receiver
		// method at the end of the path. Earlier pointer fields still need to
		// be dereferenced to reach that method's receiver.
		lastPointerReceiver := i == fieldPathLen-1 && methodHasPointerReceiver &&
			isPointerType(field.Type())
		if !lastPointerReceiver {
			fields = append(fields, field)
		}
		structType = selectionStruct(field.Type())
	}
	return fields
}

func selectionStruct(t types.Type) *types.Struct {
	t = types.Unalias(t)
	if pointer, ok := t.(*types.Pointer); ok {
		t = types.Unalias(pointer.Elem())
	}
	named, ok := t.(*types.Named)
	if !ok {
		return nil
	}
	structType, _ := named.Underlying().(*types.Struct)
	return structType
}

func isPointerType(t types.Type) bool {
	_, ok := types.Unalias(t).(*types.Pointer)
	return ok
}

// literal records the fields a composite literal fills. A literal without
// keys is positional and fills every field of its struct.
func (a *fieldAccess) literal(lit *ast.CompositeLit, info *types.Info) {
	structType, ok := helpers.StructUnder(info.TypeOf(lit))
	if !ok {
		return
	}
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			for field := range structType.Fields() {
				a.markWritten(a.ctx.SourceObject(field.Origin()).Pos(), true)
			}
			return
		}
		ident, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		if v, ok := info.Uses[ident].(*types.Var); ok && v.IsField() {
			a.markWritten(a.ctx.SourceObject(v.Origin()).Pos(), !helpers.IsNilValue(kv.Value, info))
		}
	}
}

// markWritten records a write of the field, and whether it gave the field a
// value rather than nil.
func (a *fieldAccess) markWritten(pos token.Pos, value bool) {
	a.written[pos] = true
	if value {
		a.valueWritten[pos] = true
	}
}

// markHashed marks every field the runtime reads to compare or hash a value
// of type t: the fields of a struct, and of the structs and arrays nested in
// it. Pointers and interfaces compare by identity or dynamic value, so the
// walk stops there.
func (a *fieldAccess) markHashed(t types.Type) {
	if t == nil {
		return
	}
	switch typ := t.Underlying().(type) {
	case *types.Struct:
		for field := range typ.Fields() {
			pos := a.ctx.SourceObject(field.Origin()).Pos()
			if a.hashed[pos] {
				continue
			}
			a.hashed[pos] = true
			a.markHashed(field.Type())
		}
	case *types.Array:
		a.markHashed(typ.Elem())
	}
}

// target records an expression a statement stores into: the left-hand side
// of an assignment or the operand of ++/--. Updating a counter keeps it
// current but consumes nothing; a read on the right-hand side is a separate
// node and still counts as a read. A store into x.f[k] with a map field f is
// the one use of a nil map that panics.
func (a *fieldAccess) target(expr ast.Expr, info *types.Info, targets map[ast.Expr]bool) {
	expr = ast.Unparen(expr)
	targets[expr] = true
	index, ok := expr.(*ast.IndexExpr)
	if !ok {
		return
	}
	pos, ok := a.selectedField(info, index.X)
	if !ok {
		return
	}
	if _, isMap := underlyingMap(info.TypeOf(index.X)); isMap {
		a.storedInto[pos] = true
	}
}

// selectedField returns the declaration position of the field an expression
// selects, or false when it is not a field selector.
func (a *fieldAccess) selectedField(info *types.Info, expr ast.Expr) (token.Pos, bool) {
	sel, ok := ast.Unparen(expr).(*ast.SelectorExpr)
	if !ok {
		return token.NoPos, false
	}
	selection, ok := info.Selections[sel]
	if !ok || selection.Kind() != types.FieldVal {
		return token.NoPos, false
	}
	v, ok := selection.Obj().(*types.Var)
	if !ok {
		return token.NoPos, false
	}
	return a.ctx.SourceObject(v.Origin()).Pos(), true
}

// underlyingMap returns the map behind a type, seeing through pointers.
func underlyingMap(t types.Type) (*types.Map, bool) {
	if t == nil {
		return nil, false
	}
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		t = ptr.Elem()
	}
	mapType, ok := t.Underlying().(*types.Map)
	return mapType, ok
}

// decodeFuncs fill a Go value from outside the program: files, payloads, the
// environment. helpers.EncodeFuncs turn a value into bytes and read every
// exported field on the program's behalf.
var decodeFuncs = []string{
	"Unmarshal", "UnmarshalStrict", "UnmarshalExact", "UnmarshalKey",
	"Decode", "DecodeFile", "DecodeReader", "WeakDecode",
	"ReadConfig", "ReadEnv", "MapTo", "StrictMapTo",
	"Parse", "ParseWithOptions", "Process", "MustProcess",
}

// serialization records the types a decoder or an encoder call receives. A
// call counts when the callee has one of the known names and the argument
// goes into an untyped parameter (any / interface{}) — the signature every
// reflection-driven codec shares. A function merely named Decode that takes a
// concrete type does not fill it from outside.
func (a *fieldAccess) serialization(call *ast.CallExpr, info *types.Info) {
	fn := helpers.CalledFunc(call, info)
	if fn == nil {
		return
	}
	fn = core.SourceOf(a.ctx, fn.Origin())
	if params, ok := a.decoderWrappers[fn]; ok {
		for _, i := range params {
			if i < len(call.Args) {
				addReachableStructs(a.decoded, info.TypeOf(call.Args[i]))
				a.decodedParams = append(a.decodedParams, reachableTypeParams(info.TypeOf(call.Args[i]))...)
				if a.requestWrappers[fn] {
					addReachableStructs(a.requestDecoded, info.TypeOf(call.Args[i]))
				}
			}
		}
		return
	}
	if fn.Name() == "Decode" && a.decodesRequestBody(call, info) {
		for _, arg := range call.Args {
			addReachableStructs(a.requestDecoded, info.TypeOf(arg))
		}
	}
	var target map[*types.Named]bool
	var params *[]*types.TypeParam
	switch {
	case slices.Contains(decodeFuncs, fn.Name()):
		target, params = a.decoded, &a.decodedParams
	case slices.Contains(helpers.EncodeFuncs, fn.Name()):
		target, params = a.encoded, &a.encodedParams
	default:
		return
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok {
		return
	}
	for i, arg := range call.Args {
		if isUntypedParam(sig, i) {
			addReachableStructs(target, info.TypeOf(arg))
			*params = append(*params, reachableTypeParams(info.TypeOf(arg))...)
		}
	}
}

// recordRequestDecoders records the variables an assignment gives a decoder
// of a request body: dec := json.NewDecoder(r.Body).
func (a *fieldAccess) recordRequestDecoders(assign *ast.AssignStmt, info *types.Info) {
	if len(assign.Lhs) != len(assign.Rhs) {
		return
	}
	for i, rhs := range assign.Rhs {
		if !isRequestBodyDecoder(rhs, info) {
			continue
		}
		if id, ok := assign.Lhs[i].(*ast.Ident); ok {
			if obj := info.ObjectOf(id); obj != nil {
				a.requestDecoders[obj] = true
			}
		}
	}
}

// decodesRequestBody reports a Decode call on a decoder of a request body:
// json.NewDecoder(r.Body).Decode(...) or dec.Decode(...) of such a decoder.
func (a *fieldAccess) decodesRequestBody(call *ast.CallExpr, info *types.Info) bool {
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Decode" {
		return false
	}
	if id, ok := ast.Unparen(sel.X).(*ast.Ident); ok {
		return a.requestDecoders[info.ObjectOf(id)]
	}
	return isRequestBodyDecoder(sel.X, info)
}

// isRequestBodyDecoder reports NewDecoder(r.Body) of an *http.Request r.
func isRequestBodyDecoder(expr ast.Expr, info *types.Info) bool {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	if fn := helpers.CalledFunc(call, info); fn == nil || fn.Name() != "NewDecoder" {
		return false
	}
	body, ok := ast.Unparen(call.Args[0]).(*ast.SelectorExpr)
	if !ok || body.Sel.Name != "Body" {
		return false
	}
	typ := info.TypeOf(body.X)
	if ptr, ok := typ.(*types.Pointer); ok {
		typ = ptr.Elem()
	}
	named, ok := types.Unalias(typ).(*types.Named)
	return ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "net/http" && named.Obj().Name() == "Request"
}

// isUntypedParam reports whether argument i of a call lands in a parameter of
// empty interface type.
func isUntypedParam(sig *types.Signature, i int) bool {
	params := sig.Params()
	if params.Len() == 0 {
		return false
	}
	var t types.Type
	switch {
	case i < params.Len()-1 || (i == params.Len()-1 && !sig.Variadic()):
		t = params.At(i).Type()
	case sig.Variadic():
		slice, ok := params.At(params.Len() - 1).Type().(*types.Slice)
		if !ok {
			return false
		}
		t = slice.Elem()
	default:
		return false
	}
	iface, ok := t.Underlying().(*types.Interface)
	return ok && iface.Empty()
}

// addReflectedStructs records what a value read by reflection reaches: the
// structs addReachableStructs finds, and the results of what a template calls
// on the way - an exported method of a reached type ({{.FormFor $row}}) and a
// function value (a FuncMap entry). Methods of standard library types are
// left out: their results are not the program's structs.
func addReflectedStructs(set map[*types.Named]bool, t types.Type) {
	seen := map[types.Type]bool{}
	var walk func(types.Type)
	walk = func(t types.Type) {
		t = types.Unalias(t)
		if seen[t] {
			return
		}
		seen[t] = true
		switch typ := t.(type) {
		case *types.Signature:
			for result := range typ.Results().Variables() {
				walk(result.Type())
			}
		case *types.Named:
			if pkg := typ.Obj().Pkg(); pkg != nil && !helpers.IsStandardLibraryPath(pkg.Path()) {
				methods := types.NewMethodSet(types.NewPointer(typ))
				for method := range methods.Methods() {
					if method := method.Obj(); method.Exported() {
						walk(method.Type())
					}
				}
			}
			if _, ok := typ.Underlying().(*types.Struct); ok {
				set[typ] = true
			}
			walk(typ.Underlying())
		case *types.Pointer:
			walk(typ.Elem())
		case *types.Slice:
			walk(typ.Elem())
		case *types.Array:
			walk(typ.Elem())
		case *types.Map:
			walk(typ.Elem())
		case *types.Struct:
			for field := range typ.Fields() {
				walk(field.Type())
			}
		}
	}
	walk(t)
}

// addReachableStructs walks a type and records every named struct it can reach
// through pointers, slices, maps and fields.
func addReachableStructs(set map[*types.Named]bool, t types.Type) {
	switch typ := types.Unalias(t).(type) {
	case *types.Pointer:
		addReachableStructs(set, typ.Elem())
	case *types.Slice:
		addReachableStructs(set, typ.Elem())
	case *types.Array:
		addReachableStructs(set, typ.Elem())
	case *types.Map:
		addReachableStructs(set, typ.Elem())
	case *types.Named:
		if set[typ] {
			return
		}
		structType, ok := typ.Underlying().(*types.Struct)
		if !ok {
			return
		}
		set[typ] = true
		for field := range structType.Fields() {
			addReachableStructs(set, field.Type())
		}
	case *types.Struct:
		for field := range typ.Fields() {
			addReachableStructs(set, field.Type())
		}
	}
}
