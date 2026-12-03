package duplication

import (
	"go/ast"
	"go/token"
	"go/types"
)

// specScan is what one pass over a body tells about its variables.
type specScan struct {
	// written holds what the body writes after its declaration, whose
	// address it takes, or whose elements or fields it writes.
	written map[types.Object]bool
	// defs are the local variables the form replaces by their expressions,
	// dropped the statements that declare them.
	defs    map[types.Object]ast.Expr
	dropped map[ast.Stmt]bool
}

// specDef is a local variable declared by x := e.
type specDef struct {
	obj  types.Object
	stmt ast.Stmt
	expr ast.Expr
}

// writeScan collects the variables code writes after their declaration.
type writeScan struct {
	info    *types.Info
	written map[types.Object]bool
}

func (w *writeScan) visit(n ast.Node) {
	switch x := n.(type) {
	case *ast.AssignStmt:
		for _, lhs := range x.Lhs {
			// := also writes the variables it does not declare.
			id, ok := lhs.(*ast.Ident)
			if !ok || w.info.Defs[id] == nil {
				w.write(lhs)
			}
		}
	case *ast.IncDecStmt:
		w.write(x.X)
	case *ast.RangeStmt:
		if x.Tok == token.ASSIGN {
			w.write(x.Key)
			w.write(x.Value)
		}
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			w.write(x.X)
		}
	case *ast.SliceExpr:
		if t := w.info.TypeOf(x.X); t != nil {
			if _, ok := t.Underlying().(*types.Array); ok {
				w.write(x.X)
			}
		}
	case *ast.SelectorExpr:
		w.method(x)
	}
}

type specScanner struct {
	b      *specBuilder
	scan   *specScan
	writes writeScan
	stack  []ast.Node
	lits   []*ast.FuncLit
	found  []specDef
	// byObj is the function literal that holds the declaration.
	byObj map[types.Object]*ast.FuncLit
	// kept are the variables the form keeps, fresh those of a new slice.
	kept  map[types.Object]bool
	fresh map[types.Object]bool
}

func scanSpecBody(b *specBuilder) *specScan {
	s := &specScanner{b: b, scan: &specScan{
		written: make(map[types.Object]bool), defs: make(map[types.Object]ast.Expr), dropped: make(map[ast.Stmt]bool),
	}, byObj: make(map[types.Object]*ast.FuncLit), kept: make(map[types.Object]bool), fresh: make(map[types.Object]bool)}
	b.scan = s.scan
	s.writes = writeScan{info: b.info, written: s.scan.written}
	ast.Inspect(b.fd.Body, s.visit)
	for _, def := range s.found {
		if s.kept[def.obj] || s.scan.written[def.obj] || !b.pure(def.expr) || s.constant(def.expr) || s.readsDef(def.expr) {
			continue
		}
		s.scan.defs[def.obj] = def.expr
		s.scan.dropped[def.stmt] = true
	}
	return s.scan
}

// constant reports an expression the compiler computes: a variable of it is
// no constant, so what stands in its place is computed otherwise.
func (s *specScanner) constant(e ast.Expr) bool { return s.b.info.Types[e].Value != nil }

// readsDef reports an expression over a variable the form leaves out: a chain
// of them would double at every link.
func (s *specScanner) readsDef(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			_, isDef := s.scan.defs[s.b.info.Uses[id]]
			found = found || isDef
		}
		return !found
	})
	return found
}

func (s *specScanner) visit(n ast.Node) bool {
	if n == nil {
		last := s.stack[len(s.stack)-1]
		s.stack = s.stack[:len(s.stack)-1]
		if _, ok := last.(*ast.FuncLit); ok {
			s.lits = s.lits[:len(s.lits)-1]
		}
		return true
	}
	switch x := n.(type) {
	case *ast.FuncLit:
		s.lits = append(s.lits, x)
	case *ast.Ident:
		s.use(x)
	case *ast.AssignStmt:
		s.assign(x)
	}
	s.writes.visit(n)
	s.stack = append(s.stack, n)
	return true
}

func (s *specScanner) lit() *ast.FuncLit {
	if len(s.lits) == 0 {
		return nil
	}
	return s.lits[len(s.lits)-1]
}

// assign notes a declaration of one variable.
func (s *specScanner) assign(x *ast.AssignStmt) {
	if x.Tok != token.DEFINE || len(x.Lhs) != 1 || len(x.Rhs) != 1 {
		return
	}
	id, ok := x.Lhs[0].(*ast.Ident)
	if !ok || s.b.info.Defs[id] == nil {
		return
	}
	obj := s.b.info.Defs[id]
	s.found = append(s.found, specDef{obj: obj, stmt: x, expr: x.Rhs[0]})
	s.byObj[obj] = s.lit()
	if _, alias := ast.Unparen(x.Rhs[0]).(*ast.Ident); !alias && !basicType(obj.Type()) {
		s.fresh[obj] = true
	}
}

// use keeps a declaration whose variable a function literal reads from
// outside, or whose fresh slice the body does more with than read it.
func (s *specScanner) use(id *ast.Ident) {
	obj := s.b.info.Uses[id]
	lit, ok := s.byObj[obj]
	if !ok {
		return
	}
	if lit != s.lit() || s.fresh[obj] && !s.reads() {
		s.kept[obj] = true
	}
}

// reads reports a use of a slice as len(x), range x, string(x) or
// string(x[a:b]).
func (s *specScanner) reads() bool {
	parent := s.stack[len(s.stack)-1]
	switch x := parent.(type) {
	case *ast.SliceExpr:
		return s.toString(s.stack[len(s.stack)-2])
	case *ast.RangeStmt:
		return true
	case *ast.CallExpr:
		return s.b.builtin(x, "len") || s.toString(x)
	}
	return false
}

func (s *specScanner) toString(n ast.Node) bool {
	call, ok := n.(*ast.CallExpr)
	return ok && s.b.info.Types[call.Fun].IsType() && basicType(s.b.info.TypeOf(call))
}

// write marks the variable an expression writes, or whose element or field
// it writes.
func (w *writeScan) write(e ast.Expr) {
	for e != nil {
		switch x := e.(type) {
		case *ast.Ident:
			if obj := w.info.ObjectOf(x); obj != nil {
				w.written[obj] = true
			}
			return
		case *ast.ParenExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.SelectorExpr:
			if w.info.Selections[x] == nil {
				e = x.Sel
			} else {
				e = x.X
			}
		default:
			return
		}
	}
}

// method marks a variable whose address a method call takes.
func (w *writeScan) method(sel *ast.SelectorExpr) {
	selection := w.info.Selections[sel]
	if selection == nil || selection.Kind() != types.MethodVal {
		return
	}
	fn, ok := selection.Obj().(*types.Func)
	if !ok || fn.Signature().Recv() == nil {
		return
	}
	if _, pointer := fn.Signature().Recv().Type().(*types.Pointer); !pointer {
		return
	}
	if _, pointer := selection.Recv().Underlying().(*types.Pointer); !pointer {
		w.write(sel.X)
	}
}

func basicType(t types.Type) bool {
	if t == nil {
		return false
	}
	_, ok := t.Underlying().(*types.Basic)
	return ok
}

// pure reports an expression that has one value wherever the function reads
// it: it calls nothing but conversions and functions of strings over values,
// cannot panic and reads only variables the body does not write.
func (b *specBuilder) pure(e ast.Expr) bool {
	e = ast.Unparen(e)
	if tv := b.info.Types[e]; tv.Value != nil || tv.IsType() {
		return true
	}
	switch x := e.(type) {
	case *ast.Ident:
		obj, ok := b.info.ObjectOf(x).(*types.Var)
		return ok && !obj.IsField() && b.own(obj) && !b.scan.written[obj]
	case *ast.UnaryExpr:
		return x.Op != token.ARROW && b.pure(x.X)
	case *ast.BinaryExpr:
		return b.pureOperator(x) && b.pure(x.X) && b.pure(x.Y)
	case *ast.CallExpr:
		return b.pureCall(x, b.pure)
	}
	return false
}

// pureOperator reports an operator that cannot panic.
func (b *specBuilder) pureOperator(x *ast.BinaryExpr) bool {
	switch x.Op {
	case token.QUO, token.REM, token.SHL, token.SHR:
		return false
	}
	return basicType(b.info.TypeOf(x.X)) && basicType(b.info.TypeOf(x.Y))
}

func (b *specBuilder) pureCall(call *ast.CallExpr, pure func(ast.Expr) bool) bool {
	if !b.pureCallee(call) {
		return false
	}
	for _, arg := range call.Args {
		if !pure(arg) {
			return false
		}
	}
	return true
}

func (b *specBuilder) pureCallee(call *ast.CallExpr) bool {
	if b.info.Types[call.Fun].IsType() {
		return basicType(b.info.TypeOf(call.Args[0]))
	}
	if b.builtin(call, "len") {
		return !mapType(b.info.TypeOf(call.Args[0]))
	}
	fn, ok := b.callee(call).(*types.Func)
	if !ok || fn.Pkg() == nil || fn.Signature().Recv() != nil || fn.Name() == "Repeat" {
		return false
	}
	if path := fn.Pkg().Path(); path != "strings" && path != "unicode/utf8" {
		return false
	}
	return valueSignature(fn.Signature())
}

// valueSignature reports a function from values to a value or a slice of
// values.
func valueSignature(sig *types.Signature) bool {
	if sig.Results().Len() != 1 || !valueOrSlice(sig.Results().At(0).Type()) {
		return false
	}
	for param := range sig.Params().Variables() {
		if !basicType(param.Type()) {
			return false
		}
	}
	return true
}

func valueOrSlice(t types.Type) bool {
	if t == nil {
		return false
	}
	if slice, ok := t.Underlying().(*types.Slice); ok {
		return basicType(slice.Elem())
	}
	return basicType(t)
}

func mapType(t types.Type) bool {
	if t == nil {
		return true
	}
	switch t.Underlying().(type) {
	case *types.Map, *types.Chan, *types.Pointer, *types.TypeParam:
		return true
	}
	return false
}
