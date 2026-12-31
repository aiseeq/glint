package helpers

import (
	"cmp"
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"slices"

	"golang.org/x/tools/go/cfg"
)

type defKey struct {
	node  ast.Node
	index int
}

// defsWalk finds the writes of a variable that reach a place.
type defsWalk struct {
	info *types.Info
	v    *types.Var
	// flows holds the functions around the place, the one that declares the
	// variable first - the outermost for a package variable - and the one the
	// place is in last.
	flows  []*flow
	seen   map[defKey]bool
	list   []Definition
	hidden bool
}

// flow is the control flow of one function around the place.
type flow struct {
	fn    ast.Node
	graph *cfg.CFG
	preds map[*cfg.Block][]*cfg.Block
	// received holds the statements of the cases of a select: the graph lists
	// them before the select chooses, where only their channels are evaluated.
	received map[ast.Node]bool
	// at is the place, or the closure that holds it, and node what the graph
	// evaluates with it: the node at index in block or, where left is set, the
	// left side of the range or of the case of a select the block is of.
	at    ast.Node
	node  ast.Node
	block *cfg.Block
	index int
	left  bool
	// waits is set by reaching: between a write and the place the function
	// calls another or waits for one.
	waits bool
}

func (w *defsWalk) answer(fn, at ast.Node) Definitions {
	if !w.enter(fn, at) {
		return Definitions{}
	}
	home := w.flows[0]
	entered := w.collect()
	outside := w.v.Pos() < home.fn.Pos() || w.v.Pos() >= home.fn.End()
	entry := entered && (outside || declaresInSignature(w.info, home.fn, w.v))
	if len(w.flows) > 1 || IsPackageLevel(w.v) {
		w.scan(home.fn, token.NoPos, false) // When a closure runs is not known.
	} else {
		w.scanBefore(home)
	}
	slices.SortFunc(w.list, func(x, y Definition) int {
		return cmp.Or(cmp.Compare(x.Node.Pos(), y.Node.Pos()), cmp.Compare(x.Index, y.Index))
	})
	complete := !w.hidden && !IsPackageLevel(w.v) && !outside && (entry || !entered && len(w.list) > 0)
	return Definitions{List: w.list, Entry: entry, Complete: complete}
}

// collect adds the writes that reach the place through the functions around it
// and reports that what the variable held where the first of them began may too.
func (w *defsWalk) collect() bool {
	last := w.flows[len(w.flows)-1]
	entered := w.reaching(last)
	if len(w.flows) == 1 {
		return entered
	}
	if entered || w.callsItself() {
		for _, f := range w.flows[1:] {
			w.addAll(f) // An earlier run of the closure wrote them.
		}
	}
	if !entered && last.waits && w.writtenByOthers() {
		w.hidden = true
	}
	fromOutside := entered
	for _, f := range slices.Backward(w.flows[:len(w.flows)-1]) {
		if fromOutside {
			w.addAfter(f)
		}
		entered = entered && w.reaching(f)
	}
	return entered
}

// writtenByOthers reports a write that another run of the closures around the
// place, or the code that goes on after they are made, may do while the one with
// the place waits.
func (w *defsWalk) writtenByOthers() bool {
	others := &defsWalk{info: w.info, v: w.v, flows: w.flows, seen: maps.Clone(w.seen)}
	for _, f := range w.flows[1:] {
		others.addAll(f)
	}
	for _, f := range w.flows[:len(w.flows)-1] {
		others.addAfter(f)
	}
	return len(others.list) > 0
}

// enter fills flows. It reports false for a place that is no code a function
// runs: a type, a break.
func (w *defsWalk) enter(fn, at ast.Node) bool {
	var fns []ast.Node
	ast.Inspect(fn, func(n ast.Node) bool {
		if n == nil || n.Pos() > at.Pos() || n.End() < at.End() {
			return false
		}
		if _, lit := n.(*ast.FuncLit); lit && n != at || n == fn {
			if !IsPackageLevel(w.v) && n.Pos() <= w.v.Pos() && w.v.Pos() < n.End() {
				fns = nil
			}
			fns = append(fns, n)
		}
		if stmt, ok := n.(*ast.AssignStmt); ok && discardsClosure(stmt) {
			w.hidden = true // The place never runs.
		}
		return true
	})
	for i, n := range fns {
		inside := at
		if i+1 < len(fns) {
			inside = fns[i+1]
		}
		f := w.flowOf(n, inside)
		if f == nil {
			return false
		}
		w.hidden = w.hidden || !f.block.Live
		w.flows = append(w.flows, f)
	}
	return len(w.flows) > 0
}

func bodyOf(fn ast.Node) *ast.BlockStmt {
	switch node := fn.(type) {
	case *ast.FuncDecl:
		return node.Body
	case *ast.FuncLit:
		return node.Body
	case *ast.BlockStmt:
		return node
	}
	return nil
}

// flowOf returns the flow of a function with the place in it, nil where the
// graph has no node for the place.
func (w *defsWalk) flowOf(fn, at ast.Node) *flow {
	body := bodyOf(fn)
	if body == nil {
		return nil
	}
	f := &flow{fn: fn, at: at, preds: map[*cfg.Block][]*cfg.Block{}, received: map[ast.Node]bool{}}
	f.graph = cfg.New(body, func(call *ast.CallExpr) bool { return CallNoReturn(w.info, call) == CallReturns })
	for _, block := range f.graph.Blocks {
		if clause, ok := block.Stmt.(*ast.CommClause); ok && clause.Comm != nil {
			f.received[clause.Comm] = true
		}
		if left := leftSide(block, at); left != nil {
			f.node, f.block, f.index, f.left = left, block, 0, true
		}
		if block.Live {
			for _, next := range block.Succs {
				f.preds[next] = append(f.preds[next], block)
			}
		}
		for i, n := range block.Nodes {
			holds := n.Pos() <= at.Pos() && at.End() <= n.End()
			inside := at.Pos() <= n.Pos() && n.End() <= at.End()
			if (holds || inside) && !f.left && (f.node == nil || n.Pos() < f.node.Pos()) {
				f.node, f.block, f.index = n, block, i // the first node inside of the place
			}
		}
	}
	if f.node == nil {
		return nil
	}
	return f
}

// leftSide returns the operand on the left of a range or of a case of a select
// that holds the place, where the block is what they run: the operand is
// evaluated there, each time before the block stores in it. The graph lists it
// earlier, before the loop and before the channels of the select.
func leftSide(block *cfg.Block, at ast.Node) ast.Node {
	var left []ast.Expr
	switch stmt := block.Stmt.(type) {
	case *ast.RangeStmt:
		if block.Kind == cfg.KindRangeBody {
			left = []ast.Expr{stmt.Key, stmt.Value}
		}
	case *ast.CommClause:
		if assign, ok := stmt.Comm.(*ast.AssignStmt); ok && block.Kind == cfg.KindSelectCaseBody {
			left = assign.Lhs
		}
	}
	for _, operand := range left {
		if operand != nil && operand.Pos() <= at.Pos() && at.End() <= operand.End() {
			return operand
		}
	}
	return nil
}

func (w *defsWalk) add(defs ...Definition) {
	for _, def := range defs {
		if key := (defKey{def.Node, def.Index}); !w.seen[key] {
			w.seen[key] = true
			w.list = append(w.list, def)
		}
	}
}

// ends reports a write that leaves nothing of the value before it.
func ends(defs []Definition) bool {
	return slices.ContainsFunc(defs, func(def Definition) bool { return !def.Updates() })
}

// declares reports writes one of which declares the variable: no code before
// it knows the variable, a loop makes a new one each time.
func (w *defsWalk) declares(defs []Definition) bool {
	return slices.ContainsFunc(defs, func(def Definition) bool {
		_, result := def.Node.(*ast.ReturnStmt) // Its LHS holds the declared names.
		return !result && def.LHS[def.Index].Pos() == w.v.Pos()
	})
}

// backward visits what runs before the place: each node after those that
// follow it. A true of visit ends the way there. At the head of a block, where a
// range and a case of a select write, n is the block's statement and head is
// set. It reports a way from the entry of the function.
func (f *flow) backward(w *defsWalk, visit func(n ast.Node, head bool, defs []Definition) bool) bool {
	entered := false
	seen := map[*cfg.Block]bool{}
	var queue []*cfg.Block
	leave := func(block *cfg.Block) {
		if block == f.graph.Blocks[0] {
			entered = true
		}
		for _, pred := range f.preds[block] {
			if !seen[pred] {
				seen[pred] = true
				queue = append(queue, pred)
			}
		}
	}
	walk := func(block *cfg.Block, nodes []ast.Node) {
		for _, n := range slices.Backward(nodes) {
			if visit(n, false, w.written(f, n)) {
				return
			}
		}
		if !visit(block.Stmt, true, w.writtenAtHead(block)) {
			leave(block)
		}
	}
	if f.left {
		leave(f.block)
	} else {
		walk(f.block, f.block.Nodes[:f.index])
	}
	for len(queue) > 0 {
		block := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		walk(block, block.Nodes)
	}
	return entered
}

// reaching adds the writes of a function that reach the place in it and
// reports that the value the variable had at its entry may too.
func (w *defsWalk) reaching(f *flow) bool {
	f.waits = w.waits(f.node, f.at)
	return f.backward(w, func(n ast.Node, head bool, defs []Definition) bool {
		w.add(defs...)
		if ends(defs) {
			return true
		}
		if rng, ok := n.(*ast.RangeStmt); ok && head {
			f.waits = f.waits || w.pulls(rng)
		} else if !head {
			f.waits = f.waits || w.waits(n, nil)
		}
		return false
	})
}

// waits reports a node that lets other code run: a call, a send, a receive. The
// calls around the place run after it.
func (w *defsWalk) waits(root, at ast.Node) bool {
	found := false
	ast.Inspect(root, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.DeferStmt: // The call itself runs when the function returns.
			for _, part := range append([]ast.Expr{node.Call.Fun}, node.Call.Args...) {
				found = found || w.waits(part, at)
			}
			return false
		case *ast.SendStmt:
			found = true
		case *ast.UnaryExpr:
			found = found || node.Op == token.ARROW
		case *ast.CallExpr:
			around := at != nil && node.Pos() <= at.Pos() && at.End() <= node.End()
			found = found || !around && !w.computes(node)
		}
		return !found
	})
	return found
}

// computes reports a conversion and a call of a builtin: they run no other code.
func (w *defsWalk) computes(call *ast.CallExpr) bool {
	switch w.named(call.Fun).(type) {
	case *types.TypeName, *types.Builtin:
		return true
	}
	switch ast.Unparen(call.Fun).(type) {
	case *ast.ArrayType, *ast.MapType, *ast.ChanType, *ast.FuncType, *ast.InterfaceType:
		return true
	}
	return false
}

// pulls reports a range that may wait at each turn: over anything but a type
// known to hold its elements. A channel and a function wait, and a type parameter
// may stand for one.
func (w *defsWalk) pulls(stmt *ast.RangeStmt) bool {
	typ := w.info.TypeOf(stmt.X)
	if typ == nil {
		return true
	}
	switch typ.Underlying().(type) {
	case *types.Array, *types.Slice, *types.Map, *types.Basic, *types.Pointer:
		return false
	}
	return true
}

// scanBefore scans the code that may run before the place while the variable
// is there.
func (w *defsWalk) scanBefore(f *flow) {
	w.scan(f.node, f.at.Pos(), false)
	w.scanBeside(f.node, f.at)
	f.backward(w, func(n ast.Node, head bool, defs []Definition) bool {
		if !head {
			w.scan(n, token.NoPos, false)
		}
		return w.declares(defs)
	})
}

// scanBeside scans the calls that stand after the place in one statement with
// it: the order of a call and the read of a variable is not specified. Not those
// around the place, which wait for it, nor the other side of a condition.
func (w *defsWalk) scanBeside(root, at ast.Node) {
	ast.Inspect(root, func(n ast.Node) bool {
		if n == nil || n.End() <= at.Pos() {
			return false
		}
		switch node := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.BinaryExpr:
			if (node.Op == token.LAND || node.Op == token.LOR) && at.End() <= node.X.End() {
				w.scanBeside(node.X, at)
				return false
			}
		case *ast.CallExpr:
			if node.Pos() >= at.End() {
				w.scan(node, token.NoPos, false)
				return false
			}
		}
		return true
	})
}

// addAll adds every write of a function.
func (w *defsWalk) addAll(f *flow) {
	for _, block := range f.graph.Blocks {
		if !block.Live {
			continue
		}
		w.add(w.writtenAtHead(block)...)
		for _, n := range block.Nodes {
			w.add(w.written(f, n)...)
		}
	}
}

// addAfter adds the writes that may follow the making of the closure that holds
// the place.
func (w *defsWalk) addAfter(f *flow) {
	seen := map[*cfg.Block]bool{}
	queue := []*cfg.Block{}
	walk := func(block *cfg.Block, nodes []ast.Node) {
		for _, n := range nodes {
			defs := w.written(f, n)
			if w.declares(defs) {
				return // A new variable, not the one the closure holds.
			}
			w.add(defs...)
		}
		for _, next := range block.Succs {
			if !seen[next] {
				seen[next] = true
				queue = append(queue, next)
			}
		}
	}
	if f.left {
		queue = append(queue, f.block)
	} else {
		walk(f.block, f.block.Nodes[f.index:])
	}
	for len(queue) > 0 {
		block := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		defs := w.writtenAtHead(block)
		if w.declares(defs) {
			continue
		}
		w.add(defs...)
		walk(block, block.Nodes)
	}
}

// callsItself reports a closure around the place that may run again before the
// place is reached: the place is in a function that names it.
func (w *defsWalk) callsItself() bool {
	named := map[types.Object][]*ast.FuncLit{}
	name := func(lhs, rhs []ast.Expr) {
		for i, value := range rhs {
			if lit, ok := ast.Unparen(value).(*ast.FuncLit); ok && len(lhs) == len(rhs) {
				if obj := w.named(lhs[i]); obj != nil {
					named[obj] = append(named[obj], lit)
				}
			}
		}
	}
	ast.Inspect(w.flows[0].fn, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			name(node.Lhs, node.Rhs)
		case *ast.ValueSpec:
			name(identExprs(node.Names), node.Values)
		}
		return true
	})
	if len(named) == 0 {
		return false
	}
	around := map[*ast.FuncLit]bool{}
	for _, f := range w.flows[1:] {
		if lit, ok := f.fn.(*ast.FuncLit); ok {
			around[lit] = true
		}
	}
	seen := map[*ast.FuncLit]bool{}
	var calls func(root ast.Node) bool
	calls = func(root ast.Node) bool {
		return ContainsNode[*ast.Ident](root, func(id *ast.Ident) bool {
			return slices.ContainsFunc(named[w.info.Uses[id]], func(lit *ast.FuncLit) bool {
				if around[lit] {
					return true
				}
				if seen[lit] {
					return false
				}
				seen[lit] = true
				return calls(lit.Body)
			})
		})
	}
	return calls(w.flows[len(w.flows)-1].fn)
}

// named returns the variable or the field an expression names.
func (w *defsWalk) named(expr ast.Expr) types.Object {
	switch node := ast.Unparen(expr).(type) {
	case *ast.Ident:
		return w.info.ObjectOf(node)
	case *ast.SelectorExpr:
		return w.info.ObjectOf(node.Sel)
	}
	return nil
}

func identExprs(idents []*ast.Ident) []ast.Expr {
	exprs := make([]ast.Expr, len(idents))
	for i, ident := range idents {
		exprs[i] = ident
	}
	return exprs
}

// scan marks the answer incomplete where the code of a node before a position,
// all of it for token.NoPos, writes the variable out of sight, and adds the
// writes of closures there. foreign is set inside a closure the place is not
// in.
func (w *defsWalk) scan(root ast.Node, until token.Pos, foreign bool) {
	ast.Inspect(root, func(n ast.Node) bool {
		if n == nil || until.IsValid() && n.Pos() >= until {
			return false
		}
		switch node := n.(type) {
		case *ast.FuncLit:
			if !foreign && !w.around(node) {
				w.scan(node.Body, token.NoPos, true)
				return false
			}
		case *ast.DeferStmt:
			if !foreign && len(w.flows) == 1 {
				w.scanDefer(node, until)
				return false
			}
		case *ast.AssignStmt:
			if discardsClosure(node) {
				return false
			}
		}
		w.hidden = w.hidden || w.handsOut(n)
		if foreign {
			if defs := w.closureWrites(n); len(defs) > 0 {
				for i := range defs {
					defs[i].Elsewhere = true
				}
				w.add(defs...)
				w.hidden = true
			}
		}
		return true
	})
}

// discardsClosure reports _ = func() {...}: nothing runs it.
func discardsClosure(stmt *ast.AssignStmt) bool {
	if len(stmt.Lhs) != 1 || len(stmt.Rhs) != 1 || !IsIdentNamed(stmt.Lhs[0], "_") {
		return false
	}
	_, ok := ast.Unparen(stmt.Rhs[0]).(*ast.FuncLit)
	return ok
}

// around reports a closure that holds the place.
func (w *defsWalk) around(lit *ast.FuncLit) bool {
	return slices.ContainsFunc(w.flows, func(f *flow) bool { return f.fn == lit })
}

// handsOut reports a node that gives the address of the variable away.
func (w *defsWalk) handsOut(n ast.Node) bool {
	switch node := n.(type) {
	case *ast.UnaryExpr:
		return node.Op == token.AND && w.is(node.X)
	case *ast.SelectorExpr:
		return w.is(node.X) && w.takesAddress(node)
	case *ast.CallExpr:
		// Of a type FileScopes does not know, any method may be one with a
		// pointer receiver.
		sel, ok := ast.Unparen(node.Fun).(*ast.SelectorExpr)
		return ok && w.is(sel.X) && w.v.Type() == types.Typ[types.Invalid]
	}
	return false
}

// scanDefer scans what a defer statement runs at once: the calls that make the
// deferred function or its arguments, defer track(&x)(). The deferred call runs
// when the function returns and does not reach the place.
func (w *defsWalk) scanDefer(stmt *ast.DeferStmt, until token.Pos) {
	for _, part := range append([]ast.Expr{stmt.Call.Fun}, stmt.Call.Args...) {
		ast.Inspect(part, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.FuncLit:
				return false
			case *ast.CallExpr:
				w.scan(node, until, false)
				return false
			}
			return true
		})
	}
}

// writtenAtHead returns the writes at the head of a block: of a range to its
// key and element, of a case of a select to what it received.
func (w *defsWalk) writtenAtHead(block *cfg.Block) []Definition {
	switch block.Kind {
	case cfg.KindRangeBody:
		if stmt, ok := block.Stmt.(*ast.RangeStmt); ok {
			if def, ok := w.ranged(stmt); ok {
				return []Definition{def}
			}
		}
	case cfg.KindSelectCaseBody:
		if clause, ok := block.Stmt.(*ast.CommClause); ok && clause.Comm != nil {
			return w.direct(clause.Comm)
		}
	}
	return nil
}

// written returns the writes a node of a graph makes.
func (w *defsWalk) written(f *flow, n ast.Node) []Definition {
	if f.received[n] {
		return nil
	}
	if stmt, ok := n.(*ast.ReturnStmt); ok {
		if f == w.flows[0] {
			return w.returned(stmt)
		}
		return nil
	}
	return w.direct(n)
}

// closureWrites returns the writes of a node, a range among them.
func (w *defsWalk) closureWrites(n ast.Node) []Definition {
	if stmt, ok := n.(*ast.RangeStmt); ok {
		if def, ok := w.ranged(stmt); ok {
			return []Definition{def}
		}
		return nil
	}
	return w.direct(n)
}

// direct returns the writes an assignment, x++ or a declaration makes.
func (w *defsWalk) direct(n ast.Node) []Definition {
	var defs []Definition
	switch node := n.(type) {
	case *ast.AssignStmt:
		for i, lhs := range node.Lhs {
			if w.is(lhs) || w.switched(lhs) {
				defs = append(defs, Definition{Node: node, LHS: node.Lhs, RHS: node.Rhs, Index: i})
			}
		}
	case *ast.IncDecStmt:
		if w.is(node.X) {
			defs = append(defs, Definition{Node: node, LHS: []ast.Expr{node.X}})
		}
	case *ast.ValueSpec:
		return w.declared(node)
	}
	return defs
}

// returned returns the write of a named result by a return of the function that
// declares it: a closure it defers reads the result after that.
func (w *defsWalk) returned(stmt *ast.ReturnStmt) []Definition {
	results := signatureOf(w.flows[0].fn).Results
	if len(w.flows) == 1 || results == nil || len(stmt.Results) == 0 {
		return nil
	}
	var names []*ast.Ident
	for _, field := range results.List {
		names = append(names, field.Names...)
	}
	index := slices.IndexFunc(names, func(name *ast.Ident) bool { return w.info.Defs[name] == w.v })
	if index < 0 {
		return nil
	}
	return []Definition{{Node: stmt, LHS: identExprs(names), RHS: stmt.Results, Index: index}}
}

// signatureOf returns the parameters and results of a function, none of them
// for a body alone.
func signatureOf(fn ast.Node) *ast.FuncType {
	switch node := fn.(type) {
	case *ast.FuncDecl:
		return node.Type
	case *ast.FuncLit:
		return node.Type
	}
	return &ast.FuncType{}
}

func (w *defsWalk) is(expr ast.Expr) bool {
	ident, ok := ast.Unparen(expr).(*ast.Ident)
	return ok && w.info.ObjectOf(ident) == w.v
}

// takesAddress reports a method of the variable that gets its address: one with
// a pointer receiver, where the variable is not a pointer itself.
func (w *defsWalk) takesAddress(sel *ast.SelectorExpr) bool {
	selection := w.info.Selections[sel]
	if selection == nil || selection.Kind() != types.MethodVal {
		return false
	}
	if _, pointer := w.v.Type().Underlying().(*types.Pointer); pointer {
		return false
	}
	sig, ok := selection.Obj().Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return false
	}
	_, pointer := types.Unalias(sig.Recv().Type()).(*types.Pointer)
	return pointer
}

// switched reports the name of a type switch, x := y.(type): each case has a
// variable of its own, declared at the name.
func (w *defsWalk) switched(lhs ast.Expr) bool {
	ident, ok := lhs.(*ast.Ident)
	return ok && w.info.Defs[ident] == nil && ident.Pos() == w.v.Pos()
}

func (w *defsWalk) declared(spec *ast.ValueSpec) []Definition {
	var defs []Definition
	for i, name := range spec.Names {
		if w.info.Defs[name] != w.v {
			continue
		}
		defs = append(defs, Definition{Node: spec, LHS: identExprs(spec.Names), RHS: spec.Values, Index: i})
	}
	return defs
}

// ranged returns the write of a range statement that stores its keys or
// elements in the variable.
func (w *defsWalk) ranged(stmt *ast.RangeStmt) (Definition, bool) {
	targets := []ast.Expr{stmt.Key, stmt.Value}
	for i, target := range slices.Backward(targets) { // for x, x = range leaves the element
		if target != nil && w.is(target) {
			return Definition{Node: stmt, LHS: targets, RHS: []ast.Expr{stmt.X}, Index: i, Range: true}, true
		}
	}
	return Definition{}, false
}

// declaresInSignature reports a parameter, a receiver or a named result.
func declaresInSignature(info *types.Info, fn ast.Node, v *types.Var) bool {
	signature := signatureOf(fn)
	lists := []*ast.FieldList{signature.Params, signature.Results}
	if decl, ok := fn.(*ast.FuncDecl); ok {
		lists = append(lists, decl.Recv)
	}
	for _, list := range lists {
		if list == nil {
			continue
		}
		for _, field := range list.List {
			if slices.ContainsFunc(field.Names, func(name *ast.Ident) bool { return info.Defs[name] == v }) {
				return true
			}
		}
	}
	return false
}
