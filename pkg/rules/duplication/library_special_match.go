package duplication

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"golang.org/x/tools/go/packages"
)

type specCandidate struct {
	fn   librarySpecialFunction
	dep  string
	body *specBody
}

func (lib *moduleLibrary) addSpecial(fn librarySpecialFunction, dep string) {
	if lib.special == nil {
		lib.special, lib.skeletons = make(map[uint64][]specCandidate), make(map[uint64]bool)
	}
	lib.skeletons[fn.Body.Skeleton] = true
	lib.special[fn.Body.Shape] = append(lib.special[fn.Body.Shape], specCandidate{fn: fn, dep: dep, body: &fn.Body})
}

// specialDuplicates reports a function that is a library function with
// parameters replaced by one value each.
func (r *DuplicateFuncOfLibraryRule) specialDuplicates(ctx *core.GoProjectContext, file *core.FileContext, info *types.Info, fd *ast.FuncDecl, lib *moduleLibrary) []*core.Violation {
	if fd.Body == nil || !lib.skeletons[skeleton(fd.Body)] {
		return nil
	}
	b := newSpecBuilder(info, fd)
	if b == nil {
		return nil
	}
	candidates := lib.special[b.shape()]
	if len(candidates) == 0 {
		return nil
	}
	root := b.node(fd.Body)
	project := &specProject{ctx: ctx, pkg: packageOfInfo(ctx, info)}
	var best *specCandidate
	var call string
	for i := range candidates {
		candidate := &candidates[i]
		if best != nil && !libraryMatchLess(candidate.match(), best.match()) {
			continue
		}
		m := newSpecMatch(b, candidate.body, project)
		if m.matches(root) && m.sameNil() {
			best, call = candidate, m.call()
		}
	}
	line := ctx.FileSet.Position(fd.Pos()).Line
	if best == nil || file.IsSuppressed(line, r.Name()) {
		return nil
	}
	return []*core.Violation{r.specialViolation(file, fd, line, best.match(), call)}
}

func (c *specCandidate) match() libraryMatch {
	return libraryMatch{name: c.fn.Name, module: c.dep, packageName: c.fn.Package, importPath: c.fn.ImportPath}
}

// specMatch compares the body of a function with one library function.
type specMatch struct {
	b       *specBuilder
	lib     *specBody
	project *specProject
	// values are the expressions the parameters of the library stand for.
	values []*specNode
	// ours numbers the other variables of the library in the body, taken holds
	// the variables of the body so numbered.
	ours  map[int]int
	taken map[int]bool
	// late marks the parameters a function literal, a deferred call or a
	// goroutine reads; later counts those around the place compared.
	late  []bool
	later int
	// replaced counts the places where a parameter stands for another
	// expression than a variable.
	replaced int
	// empty are the slices that start empty where the library has nil, or with
	// another room; rooms are the slices made with a room in both, the library
	// first.
	empty []types.Object
	rooms [][2]*specNode
}

func newSpecMatch(b *specBuilder, lib *specBody, project *specProject) *specMatch {
	return &specMatch{
		b: b, lib: lib, project: project, values: make([]*specNode, len(lib.Params)),
		ours: make(map[int]int), taken: make(map[int]bool), late: make([]bool, len(lib.Params)),
	}
}

// matches reports that a call of the library function does what the body
// does, whatever nil and an empty slice are to its callers.
func (m *specMatch) matches(root *specNode) bool {
	if !slices.Equal(m.b.results(), m.lib.Results) {
		return false
	}
	if !m.same(m.lib.Root, root) {
		return false
	}
	for _, pair := range m.rooms {
		if !m.same(pair[0].Room, pair[1].Room) {
			m.empty = append(m.empty, pair[1].local)
		}
	}
	special := false
	for i := range m.lib.Params {
		if !m.passable(i) {
			return false
		}
		special = special || m.values[i] == nil || m.values[i].Var == 0 || !m.alone(i, m.values[i].Var)
	}
	if !special || m.lib.Size-m.replaced < minimumDuplicateBodyNodes {
		return false
	}
	n := newFunctionBlockNormalizer(m.b.info, m.b.fd)
	n.walk(m.b.fd.Body)
	return n.nodes >= minimumDuplicateBodyNodes
}

// sameVar reports that the body uses one variable of its own wherever the
// library function uses the variable lib, and nowhere else: a local for a
// local, the named result of the same place for a named result.
func (m *specMatch) sameVar(lib, own int) bool {
	if result := lib - len(m.lib.Params); result <= m.lib.Named {
		return own == len(m.b.params)+result && own <= m.b.declared
	}
	ours, seen := m.ours[lib]
	if !seen {
		if own <= m.b.declared || m.taken[own] {
			return false
		}
		m.ours[lib], m.taken[own] = own, true
		return true
	}
	return ours == own
}

func (m *specMatch) same(lib, own *specNode) bool {
	if lib.Var > 0 {
		if lib.Var <= len(m.lib.Params) {
			return m.value(lib.Var-1, own)
		}
		return m.sameVar(lib.Var, own.Var)
	}
	if strings.HasPrefix(lib.Kind, "message ") {
		return m.sameMessage(lib, own)
	}
	if lib.Kind != own.Kind || len(lib.Kids) != len(own.Kids) {
		return false
	}
	if lib.Room != nil && own.Room != nil {
		m.rooms = append(m.rooms, [2]*specNode{lib, own})
	} else if lib.Empty != own.Empty || lib.Room != own.Room {
		m.empty = append(m.empty, own.local)
	}
	if strings.HasPrefix(lib.Kind, "func ") || lib.Kind == "DeferStmt" || lib.Kind == "GoStmt" {
		m.later++
		defer func() { m.later-- }()
	}
	replaced := m.replaced
	for i := range lib.Kids {
		if !m.same(lib.Kids[i], own.Kids[i]) {
			return false
		}
	}
	return m.replaced == replaced || !m.constant(own)
}

// constant reports an expression the compiler computes, exactly and without
// a size: with a parameter in it, it is another expression.
func (m *specMatch) constant(n *specNode) bool {
	return n.expr != nil && m.b.info.Types[n.expr].Value != nil
}

func (m *specMatch) isParam(num int) bool {
	for obj := range m.b.params {
		if m.b.vars[obj] == num {
			return true
		}
	}
	return false
}

// value makes a parameter of the library stand for an expression: the same
// one, of the type of the parameter, in every place.
func (m *specMatch) value(param int, own *specNode) bool {
	if own.expr == nil || m.b.typeString(m.b.info.TypeOf(own.expr)) != m.lib.Params[param].Type {
		return false
	}
	if own.Var == 0 {
		m.replaced++
	}
	m.late[param] = m.late[param] || m.later > 0
	if m.values[param] == nil {
		m.values[param] = own
		return true
	}
	return sameSpecNode(m.values[param], own)
}

func sameSpecNode(a, b *specNode) bool {
	return a.Kind == b.Kind && a.Var == b.Var && slices.EqualFunc(a.Kids, b.Kids, sameSpecNode)
}

// sameMessage compares an error message whose text the caller of the library
// function names: the function builds it the same way, wraps the same errors
// in the same order and prints what it can tell the library function, that
// is nothing of its own body the library message does not print too.
func (m *specMatch) sameMessage(lib, own *specNode) bool {
	call, ok := own.expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	message, ok := m.b.messageCall(call)
	if !ok || messageKind(m.b.callee(call)) != lib.Kind || len(message.wrapped) != len(lib.Kids) {
		return false
	}
	for i, arg := range message.wrapped {
		if !m.same(lib.Kids[i], m.b.expr(arg)) {
			return false
		}
	}
	shown := make(map[int]bool)
	for _, num := range lib.Shown {
		shown[m.ours[num]] = true
	}
	text := specEager{b: m.b, shown: shown, text: true, value: func(*types.Var) bool { return true }}
	for _, arg := range message.text {
		if !text.expr(arg) {
			return false
		}
	}
	return true
}

// passable reports that a parameter is an argument the caller of the library
// function can pass: one value during the whole body, computed before it.
func (m *specMatch) passable(param int) bool {
	value, declared := m.values[param], m.lib.Params[param]
	if value == nil {
		return declared.Text
	}
	if declared.Written {
		return m.isParam(value.Var) && m.alone(param, value.Var)
	}
	if _, call := value.expr.(*ast.CallExpr); call && !declared.Read && !basicType(m.b.info.TypeOf(value.expr)) {
		return false
	}
	argument := specEager{b: m.b, value: func(v *types.Var) bool { return !m.late[param] && m.project.steady(v) }}
	return argument.expr(value.expr)
}

// alone reports that no other parameter of the library stands for the
// variable.
func (m *specMatch) alone(param, num int) bool {
	for i, value := range m.values {
		if i != param && value != nil && value.Var == num {
			return false
		}
	}
	return true
}

// specEager tells an expression over the parameters of the function,
// constants and package values that has one value during the whole body and
// can be computed before it. What a pointer points at may change, and the
// pointer may be nil: only the text of a message reads it. The text also
// prints the variables in shown.
type specEager struct {
	b     *specBuilder
	shown map[int]bool
	text  bool
	// value reports a package variable that has one value.
	value func(*types.Var) bool
}

func (s *specEager) expr(e ast.Expr) bool {
	e = ast.Unparen(e)
	if tv := s.b.info.Types[e]; tv.Value != nil || tv.IsType() {
		return true
	}
	switch x := e.(type) {
	case *ast.Ident:
		return s.name(x)
	case *ast.SelectorExpr:
		selection := s.b.info.Selections[x]
		if selection == nil {
			return s.name(x.Sel)
		}
		return selection.Kind() == types.FieldVal && s.expr(x.X) && (!selection.Indirect() || s.text)
	case *ast.UnaryExpr:
		return x.Op != token.ARROW && s.expr(x.X)
	case *ast.BinaryExpr:
		return s.b.pureOperator(x) && s.expr(x.X) && s.expr(x.Y)
	case *ast.CallExpr:
		return s.b.pureCall(x, s.expr)
	}
	return false
}

func (s *specEager) name(id *ast.Ident) bool {
	obj := s.b.info.ObjectOf(id)
	if def, ok := s.b.scan.defs[obj]; ok {
		return s.expr(def)
	}
	if s.b.scan.written[obj] {
		return false
	}
	switch obj := obj.(type) {
	case *types.Func:
		return true
	case *types.Var:
		if !s.b.own(obj) {
			return s.value(obj)
		}
		return s.b.params[obj] || s.shown[s.b.vars[obj]]
	}
	return false
}

// sameNil reports that nothing tells the empty slices of the function from
// the nil ones of the library and sees the room of the others: the function
// only appends to them, reads their elements and returns them, and it is not
// exported and whoever calls it only reads the elements.
func (m *specMatch) sameNil() bool {
	returned := false
	for _, obj := range m.empty {
		read, ret := readsElements(m.b.info, m.b.fd, obj)
		if !read {
			return false
		}
		returned = returned || ret
	}
	if !returned {
		return true
	}
	fn, ok := m.b.info.Defs[m.b.fd.Name].(*types.Func)
	if !ok || fn.Exported() || fn.Signature().Recv() != nil {
		return false
	}
	pkg := m.project.pkg
	return pkg != nil && callersReadElements(pkg, fn) && !namedInUnreadFile(pkg, fn.Name())
}

func packageOfInfo(ctx *core.GoProjectContext, info *types.Info) *packages.Package {
	for _, pkg := range ctx.Packages {
		if pkg != nil && pkg.Package != nil && pkg.Package.TypesInfo == info {
			return pkg.Package
		}
	}
	return nil
}

// inspectPath visits the nodes of root with the nodes around them, the
// innermost last.
func inspectPath(root ast.Node, visit func(path []ast.Node) bool) {
	var path []ast.Node
	ast.Inspect(root, func(n ast.Node) bool {
		if n == nil {
			path = path[:len(path)-1]
			return true
		}
		path = append(path, n)
		return visit(path)
	})
}

// parentsOf lists the nodes around every identifier of root that uses obj,
// the innermost last.
func parentsOf(info *types.Info, root ast.Node, obj types.Object) [][]ast.Node {
	var out [][]ast.Node
	inspectPath(root, func(path []ast.Node) bool {
		if id, ok := path[len(path)-1].(*ast.Ident); ok && info.Uses[id] == obj {
			out = append(out, slices.Clone(path))
		}
		return true
	})
	return out
}

// readsElements reports that the function only appends to a slice, reads its
// elements or returns it, and whether it returns it.
func readsElements(info *types.Info, fd *ast.FuncDecl, obj types.Object) (bool, bool) {
	returned := false
	for _, path := range parentsOf(info, fd.Body, obj) {
		at := len(path) - 1
		if slices.ContainsFunc(path, isFuncLit) {
			return false, false
		}
		switch x := path[at-1].(type) {
		case *ast.ReturnStmt:
			returned = true
			continue
		case *ast.AssignStmt:
			if appendsTo(info, x, obj) {
				continue
			}
		case *ast.CallExpr:
			if assign, ok := path[at-2].(*ast.AssignStmt); ok && appendsTo(info, assign, obj) && x.Args[0] == path[at] {
				continue
			}
		}
		if !elementRead(info, path[at-1]) || elementAddress(info, path, obj) {
			return false, false
		}
	}
	return true, returned
}

func isFuncLit(n ast.Node) bool {
	_, ok := n.(*ast.FuncLit)
	return ok
}

// appendsTo reports obj = append(obj, ...).
func appendsTo(info *types.Info, assign *ast.AssignStmt, obj types.Object) bool {
	if len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
		return false
	}
	call, ok := ast.Unparen(assign.Rhs[0]).(*ast.CallExpr)
	if !ok || !isBuiltin(info, call, "append") {
		return false
	}
	return helpers.IsObjectIdent(info, assign.Lhs[0], obj) && helpers.IsObjectIdent(info, call.Args[0], obj)
}

func isBuiltin(info *types.Info, call *ast.CallExpr, name string) bool {
	id, ok := ast.Unparen(call.Fun).(*ast.Ident)
	if !ok {
		return false
	}
	fn, ok := info.Uses[id].(*types.Builtin)
	return ok && fn.Name() == name
}

// elementRead reports a use of a slice that is the same for nil and for an
// empty slice: range x, x[i], len(x), strings.Join(x, sep).
func elementRead(info *types.Info, parent ast.Node) bool {
	switch x := parent.(type) {
	case *ast.RangeStmt, *ast.IndexExpr:
		return true
	case *ast.CallExpr:
		if isBuiltin(info, x, "len") {
			return true
		}
		sel, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr)
		if !ok {
			return false
		}
		fn, ok := info.Uses[sel.Sel].(*types.Func)
		return ok && fn.FullName() == "strings.Join"
	}
	return false
}

// elementAddress reports an address of an element of the slice, or of a part
// of it, taken by the nodes of path.
func elementAddress(info *types.Info, path []ast.Node, obj types.Object) bool {
	writes := writeScan{info: info, written: make(map[types.Object]bool)}
	for _, n := range path {
		switch n.(type) {
		case *ast.UnaryExpr, *ast.SliceExpr, *ast.SelectorExpr:
			writes.visit(n)
		}
	}
	return writes.written[obj]
}

// callersReadElements reports that whoever names a function calls it and only
// reads the elements of what it returns.
func callersReadElements(pkg *packages.Package, fn *types.Func) bool {
	for _, file := range pkg.Syntax {
		for _, path := range parentsOf(pkg.TypesInfo, file, fn) {
			if !callReadsElements(pkg.TypesInfo, path) {
				return false
			}
		}
	}
	return true
}

// callReadsElements reports that the use of a function at the end of path is
// a call whose result only gives its elements.
func callReadsElements(info *types.Info, path []ast.Node) bool {
	at := len(path) - 1
	call, ok := path[at-1].(*ast.CallExpr)
	if !ok || call.Fun != path[at] {
		return false
	}
	assign, ok := path[at-2].(*ast.AssignStmt)
	if !ok {
		return elementRead(info, path[at-2])
	}
	if assign.Tok != token.DEFINE || len(assign.Lhs) != 1 {
		return false
	}
	id, ok := assign.Lhs[0].(*ast.Ident)
	if !ok {
		return false
	}
	obj := info.Defs[id]
	for _, use := range parentsOf(info, path[0], obj) {
		if !elementRead(info, use[len(use)-2]) {
			return false
		}
	}
	return true
}

// call prints the call of the library function that does what the function
// does, without the package.
func (m *specMatch) call() string {
	args := make([]string, len(m.values))
	for i, value := range m.values {
		args[i] = "<" + m.lib.Params[i].Name + ">"
		if value != nil {
			if arg, ok := m.b.expand(value.expr); ok {
				args[i] = types.ExprString(arg)
			}
		}
	}
	text := strings.Join(args, ", ")
	if m.lib.Variadic {
		text += "..."
	}
	return "(" + text + ")"
}

// expand returns an expression over what the function is given for one over
// the variables the form leaves out; not ok when it names something else the
// body declares.
func (b *specBuilder) expand(e ast.Expr) (ast.Expr, bool) {
	switch x := e.(type) {
	case *ast.Ident:
		obj := b.info.ObjectOf(x)
		if def, ok := b.scan.defs[obj]; ok {
			return b.expandDef(def)
		}
		return x, !b.own(obj) || b.params[obj]
	case *ast.ParenExpr:
		inner, ok := b.expand(x.X)
		return &ast.ParenExpr{X: inner}, ok
	case *ast.SelectorExpr:
		inner, ok := b.expand(x.X)
		return &ast.SelectorExpr{X: inner, Sel: x.Sel}, ok
	case *ast.UnaryExpr:
		inner, ok := b.expand(x.X)
		return &ast.UnaryExpr{Op: x.Op, X: inner}, ok
	case *ast.BinaryExpr:
		left, ok := b.expand(x.X)
		right, also := b.expand(x.Y)
		return &ast.BinaryExpr{X: left, Op: x.Op, Y: right}, ok && also
	case *ast.CallExpr:
		fun, ok := b.expand(x.Fun)
		out := &ast.CallExpr{Fun: fun, Ellipsis: x.Ellipsis}
		for _, arg := range x.Args {
			inner, also := b.expand(arg)
			out.Args, ok = append(out.Args, inner), ok && also
		}
		return out, ok
	}
	return e, b.namesOutside(e)
}

func (b *specBuilder) expandDef(def ast.Expr) (ast.Expr, bool) {
	out, ok := b.expand(def)
	switch out.(type) {
	case *ast.UnaryExpr, *ast.BinaryExpr:
		return &ast.ParenExpr{X: out}, ok
	}
	return out, ok
}

// namesOutside reports an expression that names nothing the function
// declares.
func (b *specBuilder) namesOutside(e ast.Expr) bool {
	outside := true
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			obj := b.info.ObjectOf(id)
			outside = outside && (obj == nil || !b.own(obj))
		}
		return outside
	})
	return outside
}
