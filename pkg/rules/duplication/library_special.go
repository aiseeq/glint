package duplication

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"strconv"
	"strings"
)

// A special case of a library function is the body of that function with
// parameters replaced by one value each: a call of the library function with
// those values does the same. The two bodies are compared node by node, with
// no measure of likeness, in a form that prints alike what the language and
// the standard library make alike:
//
//   - a local variable of one value computed without effects is replaced by
//     its expression;
//   - utf8.RuneCountInString(s) is len([]rune(s));
//   - a range over strings.Split(s, sep) is one over strings.SplitSeq(s, sep);
//   - x := make([]T, 0, n) is var x []T, and one of another n, where nothing
//     tells an empty slice from nil and sees the room;
//   - the text of an error message the library lets its caller name.
//
// A variable of the library is one variable of the function of the same role.

// specNode is a node of a body in that form.
type specNode struct {
	Kind string `json:"k"`
	// Var numbers the variable the node is, from 1: the parameters, the
	// named results and the other variables, in their order.
	Var int `json:"v,omitempty"`
	// Empty marks a slice that starts empty, not nil.
	Empty bool `json:"e,omitempty"`
	// Room is the room such a slice is made with.
	Room *specNode `json:"r,omitempty"`
	// Shown are the variables a message of the library prints.
	Shown []int       `json:"s,omitempty"`
	Kids  []*specNode `json:"c,omitempty"`

	expr ast.Expr
	// local is the variable a slice start declares.
	local types.Object
}

type specParam struct {
	Name string `json:"n"`
	Type string `json:"t"`
	// Text marks a string that only goes into the text of error messages.
	Text bool `json:"x,omitempty"`
	// Written marks a parameter the body writes or takes the address of.
	Written bool `json:"w,omitempty"`
	// Read marks a slice the body only reads the elements of.
	Read bool `json:"r,omitempty"`
}

// specBody is the form of a function. Named counts its named results, Size
// the nodes the comparison rests on, Shape is the hash of the statements,
// Skeleton that of those in every form.
type specBody struct {
	Params   []specParam `json:"params"`
	Variadic bool        `json:"variadic,omitempty"`
	Results  []string    `json:"results"`
	Named    int         `json:"named,omitempty"`
	Size     int         `json:"size"`
	Shape    uint64      `json:"shape"`
	Skeleton uint64      `json:"skeleton"`
	Root     *specNode   `json:"root"`
}

// librarySpecialFunction is a library function in the form of the check.
type librarySpecialFunction struct {
	libraryFunction
	Body specBody `json:"body"`
}

// specBuilder prints one function in the form of the check.
type specBuilder struct {
	info *types.Info
	fd   *ast.FuncDecl
	vars map[types.Object]int
	// params are the parameters and the receiver; they and the named results
	// take the numbers up to declared.
	params   map[types.Object]bool
	declared int
	scan     *specScan
	// messages are the error messages whose text the caller names.
	messages map[*ast.CallExpr]specMessage
	typeText map[types.Type]string
}

// newSpecBuilder reads the variables of fd; nil when the form cannot hold it.
func newSpecBuilder(info *types.Info, fd *ast.FuncDecl) *specBuilder {
	if fd.Type.TypeParams != nil || fd.Body == nil || bindsTypeSwitch(fd.Body) {
		return nil
	}
	b := &specBuilder{info: info, fd: fd, vars: make(map[types.Object]int), params: make(map[types.Object]bool), typeText: make(map[types.Type]string)}
	for _, obj := range b.fieldVars(fd.Type.Params) {
		b.vars[obj] = len(b.vars) + 1
		b.params[obj] = true
	}
	for _, obj := range b.fieldVars(fd.Recv) {
		b.vars[obj] = len(b.vars) + 1
		b.params[obj] = true
	}
	for _, obj := range b.fieldVars(fd.Type.Results) {
		b.vars[obj] = len(b.vars) + 1
	}
	b.declared = len(b.vars)
	b.scan = scanSpecBody(b)
	return b
}

// bindsTypeSwitch reports a type switch with a variable: it has an object in
// every clause and none in its declaration, so it has no number.
func bindsTypeSwitch(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if x, ok := n.(*ast.TypeSwitchStmt); ok {
			_, binds := x.Assign.(*ast.AssignStmt)
			found = found || binds
		}
		return !found
	})
	return found
}

func (b *specBuilder) fieldVars(fields *ast.FieldList) []types.Object {
	var out []types.Object
	if fields == nil {
		return nil
	}
	for _, field := range fields.List {
		for _, name := range field.Names {
			if obj := b.info.Defs[name]; obj != nil {
				out = append(out, obj)
			}
		}
	}
	return out
}

func (b *specBuilder) results() []string {
	out := make([]string, 0, b.fd.Type.Results.NumFields())
	if b.fd.Type.Results == nil {
		return out
	}
	for _, field := range b.fd.Type.Results.List {
		text := b.typeString(b.info.TypeOf(field.Type))
		for range max(1, len(field.Names)) {
			out = append(out, text)
		}
	}
	return out
}

func (b *specBuilder) typeString(t types.Type) string {
	text, ok := b.typeText[t]
	if !ok {
		text = typeText(t)
		b.typeText[t] = text
	}
	return text
}

// typeText is the text of a type that tells two types apart: packages by
// their paths, function types without the names of their parameters.
func typeText(t types.Type) string {
	if t == nil {
		return "?"
	}
	return types.TypeString(withoutNames(t), nil)
}

// withoutNames returns a function type with no names of parameters, which
// tell no two types apart.
func withoutNames(t types.Type) types.Type {
	sig, ok := types.Unalias(t).(*types.Signature)
	if !ok {
		return t
	}
	bare := func(vars *types.Tuple) *types.Tuple {
		out := make([]*types.Var, 0, vars.Len())
		for v := range vars.Variables() {
			out = append(out, types.NewParam(token.NoPos, nil, "", v.Type()))
		}
		return types.NewTuple(out...)
	}
	return types.NewSignatureType(nil, nil, nil, bare(sig.Params()), bare(sig.Results()), sig.Variadic())
}

// specLibraryFunction returns the form of a library function of size nodes.
func specLibraryFunction(fd *ast.FuncDecl, info *types.Info, size int) (specBody, bool) {
	b := newSpecBuilder(info, fd)
	if b == nil {
		return specBody{}, false
	}
	body := specBody{Results: b.results(), Named: b.declared - len(b.params)}
	text := b.findMessages()
	for _, obj := range b.fieldVars(fd.Type.Params) {
		read, returned := readsElements(info, fd, obj)
		body.Params = append(body.Params, specParam{
			Name: obj.Name(), Type: b.typeString(obj.Type()), Text: text[obj], Written: b.scan.written[obj], Read: read && !returned,
		})
	}
	if fields := fd.Type.Params.List; len(fields) > 0 {
		_, body.Variadic = fields[len(fields)-1].Type.(*ast.Ellipsis)
	}
	body.Root = b.node(fd.Body)
	body.Shape = b.shape()
	body.Skeleton = skeleton(fd.Body)
	body.Size = size
	for _, message := range b.messages {
		for _, arg := range message.text {
			body.Size -= nodeCount(arg)
		}
	}
	return body, true
}

// node prints one node; nil when the form leaves it out.
func (b *specBuilder) node(n ast.Node) *specNode {
	if e, ok := n.(ast.Expr); ok {
		return b.expr(e)
	}
	if stmt, ok := n.(ast.Stmt); ok {
		if b.scan.dropped[stmt] {
			return nil
		}
		if out := b.specialStmt(stmt); out != nil {
			return out
		}
	}
	return b.withKids(nodeKind(n)+optionalParts(n), n)
}

func (b *specBuilder) withKids(kind string, n ast.Node) *specNode {
	out := &specNode{Kind: kind}
	first := true
	ast.Inspect(n, func(kid ast.Node) bool {
		if first {
			first = false
			return true
		}
		switch kid.(type) {
		case nil, *ast.CommentGroup:
			return false
		}
		if node := b.node(kid); node != nil {
			out.Kids = append(out.Kids, node)
		}
		return false
	})
	return out
}

// shape is the hash of the statements of the form. A parameter stands for an
// expression, so a special case has the statements of its library function.
func (b *specBuilder) shape() uint64 {
	hash := uint64(fnvOffset64)
	ast.Inspect(b.fd.Body, func(n ast.Node) bool {
		stmt, ok := n.(ast.Stmt)
		if !ok {
			return true
		}
		if b.scan.dropped[stmt] {
			return false
		}
		hash = fnvMix(hash, b.stmtKind(stmt))
		return true
	})
	return hash
}

// skeleton is the hash of the statements that are in every form of a body: a
// form leaves out declarations only. It is cheaper than shape.
func skeleton(body *ast.BlockStmt) uint64 {
	hash := uint64(fnvOffset64)
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.DeclStmt:
		case *ast.AssignStmt:
			if x.Tok != token.DEFINE {
				hash = fnvMix(hash, nodeKind(x))
			}
		case ast.Stmt:
			hash = fnvMix(hash, nodeKind(x))
		}
		return true
	})
	return hash
}

func (b *specBuilder) stmtKind(stmt ast.Stmt) string {
	if name, _, _ := b.sliceStart(stmt); name != nil {
		return "slice"
	}
	return nodeKind(stmt)
}

// optionalParts tells which parts a node has where the parts it has print
// alike without it: x[:n] and x[n:].
func optionalParts(n ast.Node) string {
	switch x := n.(type) {
	case *ast.SliceExpr:
		return fmt.Sprint(x.Low != nil, x.High != nil)
	case *ast.ForStmt:
		return fmt.Sprint(x.Init != nil, x.Cond != nil, x.Post != nil)
	case *ast.CommClause:
		return fmt.Sprint(x.Comm != nil)
	}
	return ""
}

// expr prints an expression: a literal by its value, a variable by
// its number, a name from outside by its package path.
func (b *specBuilder) expr(e ast.Expr) *specNode {
	e = ast.Unparen(e)
	tv := b.info.Types[e]
	if tv.IsType() {
		// No expression: a parameter does not stand for a type.
		return &specNode{Kind: "type " + b.typeString(tv.Type)}
	}
	if lit, ok := e.(*ast.BasicLit); ok && tv.Value != nil {
		return &specNode{Kind: lit.Kind.String() + " " + exactValue(tv.Value), expr: e}
	}
	if out := b.specialExpr(e); out != nil {
		if out.expr == nil {
			out.expr = e
		}
		return out
	}
	out := b.withKids(nodeKind(e)+optionalParts(e), e)
	out.expr = e
	return out
}

func exactValue(v constant.Value) string {
	if v.Kind() == constant.String {
		return strconv.Quote(constant.StringVal(v))
	}
	return v.ExactString()
}

func (b *specBuilder) specialExpr(e ast.Expr) *specNode {
	switch x := e.(type) {
	case *ast.Ident:
		return b.ident(x)
	case *ast.SelectorExpr:
		return b.selector(x)
	case *ast.CallExpr:
		if arg := b.runeCountArg(x); arg != nil {
			return &specNode{Kind: "runes", Kids: []*specNode{b.expr(arg)}}
		}
		if message, ok := b.messages[x]; ok {
			return b.message(message)
		}
	case *ast.FuncLit:
		out := &specNode{Kind: "func " + b.typeString(b.info.TypeOf(x))}
		for _, obj := range append(b.fieldVars(x.Type.Params), b.fieldVars(x.Type.Results)...) {
			out.Kids = append(out.Kids, b.variable(obj))
		}
		out.Kids = append(out.Kids, b.node(x.Body))
		return out
	case *ast.CompositeLit:
		out := &specNode{Kind: "literal " + b.typeString(b.info.TypeOf(x))}
		for _, elt := range x.Elts {
			out.Kids = append(out.Kids, b.expr(elt))
		}
		return out
	}
	return nil
}

func (b *specBuilder) variable(obj types.Object) *specNode {
	num, ok := b.vars[obj]
	if !ok {
		num = len(b.vars) + 1
		b.vars[obj] = num
	}
	return &specNode{Kind: "var", Var: num}
}

func (b *specBuilder) ident(id *ast.Ident) *specNode {
	if id.Name == "_" {
		return &specNode{Kind: "_"}
	}
	obj := b.info.ObjectOf(id)
	if def, ok := b.scan.defs[obj]; ok {
		return b.expr(def)
	}
	switch obj := obj.(type) {
	case *types.Var:
		if !obj.IsField() && b.own(obj) {
			return b.variable(obj)
		}
		return &specNode{Kind: objectText(obj)}
	case *types.Label:
		return b.variable(obj)
	}
	return &specNode{Kind: objectText(obj)}
}

// own reports a variable of the function.
func (b *specBuilder) own(obj types.Object) bool {
	return obj.Pos() >= b.fd.Pos() && obj.Pos() < b.fd.End()
}

// objectText names what is declared outside the function: a function or a
// method in full, a package value by its package, a field by its name.
func objectText(obj types.Object) string {
	switch x := obj.(type) {
	case *types.Func:
		return x.Origin().FullName()
	case *types.Var:
		if x.IsField() {
			return "." + x.Name()
		}
	}
	if obj.Pkg() == nil {
		return obj.Name()
	}
	return obj.Pkg().Path() + "." + obj.Name()
}

func (b *specBuilder) selector(sel *ast.SelectorExpr) *specNode {
	selection := b.info.Selections[sel]
	if selection == nil {
		return &specNode{Kind: objectText(b.info.ObjectOf(sel.Sel))}
	}
	return &specNode{Kind: "." + objectText(selection.Obj()), Kids: []*specNode{b.node(sel.X)}}
}

// runeCountArg returns s of utf8.RuneCountInString(s) and len([]rune(s)).
func (b *specBuilder) runeCountArg(call *ast.CallExpr) ast.Expr {
	if len(call.Args) != 1 {
		return nil
	}
	if b.calls(call, "unicode/utf8.RuneCountInString") {
		return call.Args[0]
	}
	if !b.builtin(call, "len") {
		return nil
	}
	conv, ok := b.resolve(call.Args[0]).(*ast.CallExpr)
	if !ok || len(conv.Args) != 1 || !b.info.Types[conv.Fun].IsType() || b.typeString(b.info.TypeOf(conv)) != "[]rune" || !basicType(b.info.TypeOf(conv.Args[0])) {
		return nil
	}
	return conv.Args[0]
}

// resolve returns the expression a variable the form leaves out stands for.
func (b *specBuilder) resolve(e ast.Expr) ast.Expr {
	e = ast.Unparen(e)
	if id, ok := e.(*ast.Ident); ok {
		if def, ok := b.scan.defs[b.info.ObjectOf(id)]; ok {
			return b.resolve(def)
		}
	}
	return e
}

func (b *specBuilder) callee(call *ast.CallExpr) types.Object {
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		return b.info.Uses[fun]
	case *ast.SelectorExpr:
		return b.info.Uses[fun.Sel]
	}
	return nil
}

func (b *specBuilder) calls(call *ast.CallExpr, name string) bool {
	fn, ok := b.callee(call).(*types.Func)
	return ok && fn.FullName() == name
}

func (b *specBuilder) builtin(call *ast.CallExpr, name string) bool {
	fn, ok := b.callee(call).(*types.Builtin)
	return ok && fn.Name() == name
}

// specialStmt prints a range over the parts of a string and the start of a
// slice; nil for another statement.
func (b *specBuilder) specialStmt(stmt ast.Stmt) *specNode {
	if x, ok := stmt.(*ast.RangeStmt); ok {
		part, call := b.splitRange(x)
		if call == nil {
			return nil
		}
		out := &specNode{Kind: "range parts" + x.Tok.String(), Kids: []*specNode{b.expr(part)}}
		for _, arg := range call.Args {
			out.Kids = append(out.Kids, b.expr(arg))
		}
		out.Kids = append(out.Kids, b.node(x.Body))
		return out
	}
	name, empty, room := b.sliceStart(stmt)
	if name == nil {
		return nil
	}
	obj := b.info.Defs[name]
	out := &specNode{Kind: "slice " + b.typeString(obj.Type()), Empty: empty, Kids: []*specNode{b.expr(name)}, local: obj}
	if room != nil {
		out.Room = b.expr(room)
	}
	return out
}

// splitRange returns the variable and the call of a range over the parts of
// a string: for _, part := range strings.Split(s, sep) and for part := range
// strings.SplitSeq(s, sep).
func (b *specBuilder) splitRange(stmt *ast.RangeStmt) (ast.Expr, *ast.CallExpr) {
	call, ok := b.resolve(stmt.X).(*ast.CallExpr)
	if !ok || stmt.Key == nil {
		return nil, nil
	}
	if stmt.Value == nil {
		if b.calls(call, "strings.SplitSeq") {
			return stmt.Key, call
		}
		return nil, nil
	}
	if key, ok := stmt.Key.(*ast.Ident); ok && key.Name == "_" && b.calls(call, "strings.Split") {
		return stmt.Value, call
	}
	return nil, nil
}

// sliceStart returns the variable of var x []T and x := make([]T, 0, n),
// whether it starts empty, not nil, and its room.
func (b *specBuilder) sliceStart(stmt ast.Stmt) (*ast.Ident, bool, ast.Expr) {
	var name *ast.Ident
	var room ast.Expr
	empty := false
	switch x := stmt.(type) {
	case *ast.DeclStmt:
		decl, ok := x.Decl.(*ast.GenDecl)
		if !ok || decl.Tok != token.VAR || len(decl.Specs) != 1 {
			return nil, false, nil
		}
		spec, ok := decl.Specs[0].(*ast.ValueSpec)
		if !ok || len(spec.Names) != 1 || len(spec.Values) != 0 {
			return nil, false, nil
		}
		name = spec.Names[0]
	case *ast.AssignStmt:
		if x.Tok != token.DEFINE || len(x.Lhs) != 1 || len(x.Rhs) != 1 {
			return nil, false, nil
		}
		call, ok := ast.Unparen(x.Rhs[0]).(*ast.CallExpr)
		if !ok || !b.builtin(call, "make") || !b.emptyRoom(call.Args) {
			return nil, false, nil
		}
		name, _ = x.Lhs[0].(*ast.Ident)
		empty = true
		if len(call.Args) > 2 {
			room = call.Args[2]
		}
	}
	if name == nil || b.info.Defs[name] == nil {
		return nil, false, nil
	}
	if _, ok := b.info.Defs[name].Type().Underlying().(*types.Slice); !ok {
		return nil, false, nil
	}
	return name, empty, room
}

// emptyRoom reports the arguments of make of a slice with no elements and a
// room that computing cannot fail.
func (b *specBuilder) emptyRoom(args []ast.Expr) bool {
	if len(args) < 2 || b.info.Types[args[1]].Value == nil || constant.Sign(b.info.Types[args[1]].Value) != 0 {
		return false
	}
	if len(args) == 2 || b.info.Types[args[2]].Value != nil {
		return true
	}
	room, ok := ast.Unparen(args[2]).(*ast.CallExpr)
	return ok && b.builtin(room, "len") && b.pure(room)
}

// specMessage is an error message: its call, the arguments of its text and
// the errors it wraps.
type specMessage struct {
	call    *ast.CallExpr
	text    []ast.Expr
	wrapped []ast.Expr
}

// messageCall reads a call of errors.New or of fmt.Errorf with a format of
// plain verbs, one for an argument.
func (b *specBuilder) messageCall(call *ast.CallExpr) (specMessage, bool) {
	message := specMessage{call: call}
	if b.calls(call, "errors.New") {
		message.text = call.Args
		return message, true
	}
	if !b.calls(call, "fmt.Errorf") || len(call.Args) == 0 || call.Ellipsis.IsValid() {
		return message, false
	}
	format := b.info.Types[call.Args[0]].Value
	if format == nil {
		return message, false
	}
	verbs, ok := formatVerbs(constant.StringVal(format))
	if !ok || len(verbs) != len(call.Args)-1 {
		return message, false
	}
	message.text = append(message.text, call.Args[0])
	for i, arg := range call.Args[1:] {
		if verbs[i] == 'w' {
			message.wrapped = append(message.wrapped, arg)
		} else {
			message.text = append(message.text, arg)
		}
	}
	return message, true
}

// formatVerbs lists the verbs of a format; not ok when a verb names its
// argument by number.
func formatVerbs(format string) ([]rune, bool) {
	var verbs []rune
	inVerb := false
	for _, c := range format {
		switch {
		case !inVerb:
			inVerb = c == '%'
		case c == '[':
			return nil, false
		case c == '%':
			inVerb = false
		case strings.ContainsRune("+-# 0123456789.", c):
		default:
			verbs = append(verbs, c)
			inVerb = false
		}
	}
	return verbs, true
}

// findMessages finds the messages whose text the caller of a library function
// names: those the function returns as an error and that print a string
// parameter which goes nowhere but into such texts. It returns those
// parameters.
func (b *specBuilder) findMessages() map[types.Object]bool {
	var found []specMessage
	inText := make(map[types.Object]int)
	inspectPath(b.fd.Body, func(path []ast.Node) bool {
		call, ok := path[len(path)-1].(*ast.CallExpr)
		if !ok {
			return true
		}
		message, ok := b.messageCall(call)
		if !ok || !b.plainText(message) || !b.givesError(path) {
			return true
		}
		found = append(found, message)
		for _, arg := range message.text {
			b.eachUse(arg, func(obj types.Object) { inText[obj]++ })
		}
		return true
	})
	if len(found) == 0 {
		return nil
	}
	uses := make(map[types.Object]int)
	b.eachUse(b.fd.Body, func(obj types.Object) { uses[obj]++ })
	text := make(map[types.Object]bool)
	for obj, count := range inText {
		if b.params[obj] && count == uses[obj] && types.Identical(obj.Type(), types.Typ[types.String]) {
			text[obj] = true
		}
	}
	b.messages = make(map[*ast.CallExpr]specMessage)
	for _, message := range found {
		named := false
		for _, arg := range message.text {
			b.eachUse(arg, func(obj types.Object) { named = named || text[obj] })
		}
		if named {
			b.messages[message.call] = message
		}
	}
	return text
}

// plainText reports a message whose text leaves nothing undone when it is
// not compared.
func (b *specBuilder) plainText(message specMessage) bool {
	for _, arg := range message.text {
		if id, ok := ast.Unparen(arg).(*ast.Ident); ok && b.info.Uses[id] != nil {
			continue
		}
		if !b.pure(arg) {
			return false
		}
	}
	return true
}

func (b *specBuilder) eachUse(n ast.Node, visit func(types.Object)) {
	ast.Inspect(n, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			if obj := b.info.Uses[id]; obj != nil {
				visit(obj)
			}
		}
		return true
	})
}

func messageKind(callee types.Object) string { return "message " + objectText(callee) }

func (b *specBuilder) message(message specMessage) *specNode {
	out := &specNode{Kind: messageKind(b.callee(message.call))}
	for _, arg := range message.wrapped {
		out.Kids = append(out.Kids, b.expr(arg))
	}
	for _, arg := range message.text {
		b.eachUse(arg, func(obj types.Object) {
			if _, ok := obj.(*types.Var); ok {
				out.Shown = append(out.Shown, b.variable(obj).Var)
			}
		})
	}
	return out
}
