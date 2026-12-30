package helpers

import (
	"cmp"
	"go/ast"
	"go/token"
	"go/types"
	"slices"
)

// Definition is one write of a variable: the element at Index of LHS is the
// variable. A write of a field or of an element of the variable is not one.
type Definition struct {
	// Node is the *ast.AssignStmt, *ast.IncDecStmt, *ast.ValueSpec or
	// *ast.RangeStmt that writes, or the *ast.ReturnStmt that gives a named
	// result the value a deferred closure reads.
	Node ast.Node
	LHS  []ast.Expr
	// RHS holds the values: one per variable, or the one call, receive, index
	// or assertion that gives them all. It is empty for var x T, which stores
	// the zero value, and for x++. Of a range it is the collection.
	RHS   []ast.Expr
	Index int
	// Range marks a variable a range stores its keys (Index 0) or elements
	// (Index 1) in.
	Range bool
}

// Value returns the expression whose value the variable gets, nil where there
// is no such expression: one result of several, an element of a range, the
// zero value, or x += y, which adds to what the variable held.
func (d Definition) Value() ast.Expr {
	if d.Range || d.Updates() || len(d.RHS) != len(d.LHS) {
		return nil
	}
	return d.RHS[d.Index]
}

// Updates reports a write that builds on the value before it: x += y, x++.
func (d Definition) Updates() bool {
	switch node := d.Node.(type) {
	case *ast.IncDecStmt:
		return true
	case *ast.AssignStmt:
		return node.Tok != token.ASSIGN && node.Tok != token.DEFINE
	}
	return false
}

// Definitions is what a variable may hold at a place.
type Definitions struct {
	// List holds the writes that may reach the place, in the order of the
	// source.
	List []Definition
	// Entry tells that the value the variable came into the function with may
	// reach the place: of a parameter, a receiver, a named result or a package
	// variable.
	Entry bool
	// Complete tells that nothing but List and Entry reaches the place. It is
	// false where the variable may be written out of sight: by a closure, whose
	// writes are in List all the same, through its address, or by a goto.
	Complete bool
}

// Sole returns the one value the variable holds at the place, nil where it may
// hold another: a parameter, two assignments, a write out of sight.
func (d Definitions) Sole() ast.Expr {
	if !d.Complete || d.Entry || len(d.List) != 1 {
		return nil
	}
	return d.List[0].Value()
}

// Always reports a variable that holds, on every path to the place, what a
// write match accepts gave it.
func (d Definitions) Always(match func(Definition) bool) bool {
	return d.Complete && !d.Entry && len(d.List) > 0 && !slices.ContainsFunc(d.List, func(def Definition) bool { return !match(def) })
}

// Values returns the values the variable may hold at the place, of the writes
// that have one.
func (d Definitions) Values() []ast.Expr {
	var values []ast.Expr
	for _, def := range d.List {
		if value := def.Value(); value != nil {
			values = append(values, value)
		}
	}
	return values
}

// Origins returns Values and the calls whose first result the variable may get:
// rows, err := db.Query(q).
func (d Definitions) Origins() []ast.Expr {
	var origins []ast.Expr
	for _, def := range d.List {
		if origin := def.Source(); origin != nil && !def.Range && !def.Updates() && (def.Index == 0 || len(def.RHS) == len(def.LHS)) {
			origins = append(origins, origin)
		}
	}
	return origins
}

// Before returns the writes that stand before the place, the nearest first:
// what a reader takes the value from. A loop also brings writes from below.
func (d Definitions) Before(at ast.Node) []Definition {
	var before []Definition
	for _, def := range slices.Backward(d.List) {
		if def.Node.Pos() < at.Pos() {
			before = append(before, def)
		}
	}
	return before
}

// Source returns what a write takes the value from: Value, the call or the
// receive that gives several, the collection of a range, y of x += y. It is
// nil for the zero value and for x++.
func (d Definition) Source() ast.Expr {
	if len(d.RHS) == len(d.LHS) {
		return d.RHS[d.Index]
	}
	if len(d.RHS) > 0 {
		return d.RHS[0]
	}
	return nil
}

// VarsOf tells what the variables of a function may hold.
type VarsOf struct {
	Info *types.Info
	Fn   ast.Node // see ReachingDefinitions
}

// Of returns what a variable may hold where an identifier reads it.
func (f VarsOf) Of(ident *ast.Ident) Definitions {
	return ReachingDefinitionsOf(f.Info, f.Fn, ident)
}

// ReachingDefinitionsOf is ReachingDefinitions for the variable an identifier
// names, at the identifier. The answer is empty, and not complete, for any
// other name.
func ReachingDefinitionsOf(info *types.Info, fn ast.Node, ident *ast.Ident) Definitions {
	if info == nil {
		return Definitions{}
	}
	v, ok := info.Uses[ident].(*types.Var)
	if !ok {
		return Definitions{}
	}
	return ReachingDefinitions(info, fn, v, ident)
}

// ReachingDefinitions returns the writes of a variable that may reach a node
// of fn: a function outside of any other, or its body, where what a variable
// declared outside of the body holds is not complete. A write
// that cannot reach the node may be listed - where both branches of an if write
// after it, say - but none that can is left out of a complete answer.
func ReachingDefinitions(info *types.Info, fn ast.Node, v *types.Var, at ast.Node) Definitions {
	if info == nil || fn == nil || v == nil || at == nil || at.Pos() < fn.Pos() || at.End() > fn.End() {
		return Definitions{}
	}
	w := &defsWalk{info: info, v: v, at: at, seen: map[defKey]bool{}, path: enclosingNodes(fn, at)}
	w.findHome()
	reached := w.outward()
	complete := reached || w.entry
	w.scan(w.home, false)
	w.hidden = w.hidden || w.jumps()
	slices.SortFunc(w.list, func(x, y Definition) int {
		return cmp.Or(cmp.Compare(x.Node.Pos(), y.Node.Pos()), cmp.Compare(x.Index, y.Index))
	})
	return Definitions{List: w.list, Entry: w.entry, Complete: complete && !w.hidden && !IsPackageLevel(v)}
}

type defKey struct {
	node  ast.Node
	index int
}

type defsWalk struct {
	info *types.Info
	v    *types.Var
	at   ast.Node
	// path holds the nodes around the place, the innermost first.
	path []ast.Node
	// home is the function on the path that declares the variable, the
	// outermost for a package variable; homeAt its index in path.
	home   ast.Node
	homeAt int
	// crossed is set when the place is in a closure home makes: when it runs
	// is not known, so every write of home after it may come first.
	crossed bool
	// until ends the code that may run before the place.
	until  token.Pos
	seen   map[defKey]bool
	list   []Definition
	entry  bool
	hidden bool
}

// enclosingNodes returns the nodes of root that hold the place, the innermost
// first.
func enclosingNodes(root, at ast.Node) []ast.Node {
	var path []ast.Node
	ast.Inspect(root, func(n ast.Node) bool {
		if n == nil || n.Pos() > at.Pos() || n.End() < at.End() {
			return false
		}
		path = append(path, n)
		return true
	})
	slices.Reverse(path)
	return path
}

func (w *defsWalk) findHome() {
	w.homeAt = len(w.path) - 1
	if !IsPackageLevel(w.v) {
		for i, n := range w.path {
			if isFunc(n) && n.Pos() <= w.v.Pos() && w.v.Pos() < n.End() {
				w.homeAt = i
				break
			}
		}
	}
	w.home = w.path[w.homeAt]
	w.until = w.at.Pos()
	for _, n := range w.path[min(1, w.homeAt):w.homeAt] {
		switch n.(type) {
		case *ast.FuncLit:
			w.crossed = true
		case *ast.ForStmt, *ast.RangeStmt:
			// The next iteration runs the rest of the loop before the place.
			if w.v.Pos() < n.Pos() {
				w.until = max(w.until, n.End())
			}
		}
	}
	if w.crossed || IsPackageLevel(w.v) {
		w.until = w.home.End()
	}
}

func isFunc(n ast.Node) bool {
	switch n.(type) {
	case *ast.FuncDecl, *ast.FuncLit:
		return true
	}
	return false
}

func (w *defsWalk) add(defs ...Definition) {
	for _, def := range defs {
		if key := (defKey{def.Node, def.Index}); !w.seen[key] {
			w.seen[key] = true
			w.list = append(w.list, def)
		}
	}
}

// outward adds the writes on the way from the place out to home and reports a
// write every path to the place passes: it ends the way.
func (w *defsWalk) outward() bool {
	for i := 1; i <= w.homeAt; i++ {
		if w.before(w.path[i], w.path[i-1]) {
			return true
		}
		switch node := w.path[i].(type) {
		case *ast.ForStmt:
			if w.path[i-1] != node.Init {
				w.addLoop(node)
			}
		case *ast.RangeStmt:
			if w.path[i-1] == node.Body {
				w.addLoop(node)
			}
		case *ast.FuncLit, *ast.FuncDecl:
			if i < w.homeAt {
				// The closure may run after any later write, its own of an
				// earlier run among them.
				w.addWrites(w.home, w.madeFrom(i), false)
			}
		}
	}
	w.entry = IsPackageLevel(w.v) || declaresInSignature(w.info, w.home, w.v)
	if outside := w.v.Pos() < w.home.Pos() || w.v.Pos() >= w.home.End(); outside {
		w.entry, w.hidden = true, true
	}
	return false
}

// before adds the writes a node makes before the child the place is in and
// reports one every path passes.
func (w *defsWalk) before(parent, child ast.Node) bool {
	switch node := parent.(type) {
	case *ast.BlockStmt:
		return w.stmtsBefore(node.List, child)
	case *ast.CaseClause:
		return w.stmtsBefore(node.Body, child)
	case *ast.CommClause:
		return w.stmtsBefore(node.Body, child) || w.first(node.Comm, child)
	case *ast.IfStmt:
		return w.first(node.Init, child)
	case *ast.SwitchStmt:
		w.addFallthrough(node.Body, child)
		return w.first(node.Init, child)
	case *ast.TypeSwitchStmt:
		if w.first(node.Assign, child) {
			return true
		}
		return w.first(node.Init, child)
	case *ast.ForStmt:
		if child == node.Init {
			return false
		}
		if direct := w.direct(node.Init); len(direct) > 0 {
			w.addLoop(node)
			return w.pass(direct)
		}
	case *ast.RangeStmt:
		if def, ok := w.ranged(node); ok && child == node.Body {
			w.add(def)
			return true
		}
	}
	return false
}

// first handles a statement that runs before the rest of its parent.
func (w *defsWalk) first(stmt ast.Stmt, child ast.Node) bool {
	return stmt != nil && stmt != child && w.pass(w.direct(stmt))
}

// pass adds the writes of one statement and reports one that leaves nothing of
// the value before it.
func (w *defsWalk) pass(defs []Definition) bool {
	w.add(defs...)
	return slices.ContainsFunc(defs, func(def Definition) bool { return !def.Updates() })
}

func (w *defsWalk) stmtsBefore(list []ast.Stmt, child ast.Node) bool {
	for _, stmt := range slices.Backward(list) {
		if stmt.End() > child.Pos() {
			continue
		}
		switch stmt.(type) {
		case *ast.CaseClause, *ast.CommClause:
			return false // The body of a switch: only one of its cases runs.
		}
		if direct := w.direct(stmt); len(direct) > 0 {
			if w.pass(direct) {
				return true
			}
			continue
		}
		w.addWrites(stmt, token.NoPos, true)
	}
	return false
}

// addFallthrough adds the writes of the cases that fall through to the one the
// place is in.
func (w *defsWalk) addFallthrough(body *ast.BlockStmt, child ast.Node) {
	if child != body {
		return
	}
	at := slices.IndexFunc(body.List, func(stmt ast.Stmt) bool {
		return stmt.Pos() <= w.at.Pos() && w.at.End() <= stmt.End()
	})
	for i := at - 1; i >= 0; i-- {
		clause, ok := body.List[i].(*ast.CaseClause)
		if !ok || len(clause.Body) == 0 {
			return
		}
		if last, ok := clause.Body[len(clause.Body)-1].(*ast.BranchStmt); !ok || last.Tok != token.FALLTHROUGH {
			return
		}
		w.addWrites(clause, token.NoPos, true)
	}
}

// addLoop adds the writes of a loop the next iteration brings to the place.
func (w *defsWalk) addLoop(loop ast.Stmt) {
	switch node := loop.(type) {
	case *ast.ForStmt:
		from := w.at.Pos()
		if node.Body.Pos() > w.at.Pos() || node.Body.End() < w.at.End() {
			from = token.NoPos // The condition and the post run after the body.
		}
		w.addWrites(node.Body, from, true)
		if node.Post != nil {
			w.addWrites(node.Post, token.NoPos, true)
		}
	case *ast.RangeStmt:
		w.addWrites(node.Body, w.at.Pos(), true)
	}
}

// returned returns the write of a named result by a return of home: a closure
// home defers reads it after that.
func (w *defsWalk) returned(stmt *ast.ReturnStmt) []Definition {
	results := signatureOf(w.home).Results
	if !w.crossed || results == nil || len(stmt.Results) == 0 {
		return nil
	}
	for _, n := range w.path[:w.homeAt] {
		if _, ok := n.(*ast.FuncLit); ok && n.Pos() <= stmt.Pos() && stmt.End() <= n.End() {
			return nil // It returns from the closure.
		}
	}
	index := -1
	var names []ast.Expr
	for _, field := range results.List {
		for _, name := range field.Names {
			if w.info.Defs[name] == w.v {
				index = len(names)
			}
			names = append(names, name)
		}
	}
	if index < 0 {
		return nil
	}
	return []Definition{{Node: stmt, LHS: names, RHS: stmt.Results, Index: index}}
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

// madeFrom returns where the writes begin that may follow the making of the
// closure at an index of the path: at the closure, or at the outermost loop
// around it, whose next iteration writes while the closure of this one lives.
func (w *defsWalk) madeFrom(closure int) token.Pos {
	from := w.path[closure].Pos()
	for _, n := range w.path[closure+1 : w.homeAt] {
		switch n.(type) {
		case *ast.ForStmt, *ast.RangeStmt:
			if w.v.Pos() < n.Pos() {
				from = n.Pos()
			}
		}
	}
	return from
}

// addWrites adds the writes under a node that end after from, outside the
// closures the place is not in: scan adds those. With leaving it leaves out the
// blocks that end by leaving the function.
func (w *defsWalk) addWrites(root ast.Node, from token.Pos, leaving bool) {
	ast.Inspect(root, func(n ast.Node) bool {
		if n == nil || n.End() <= from {
			return false
		}
		switch node := n.(type) {
		case *ast.FuncLit:
			return w.holdsPlace(node)
		case *ast.BlockStmt:
			return !leaving || w.holdsPlace(node) || !leavesFunction(node.List)
		case *ast.CaseClause:
			return !leaving || w.holdsPlace(node) || !leavesFunction(node.Body)
		case *ast.CommClause:
			return !leaving || w.holdsPlace(node) || !leavesFunction(node.Body)
		case *ast.ReturnStmt:
			w.add(w.returned(node)...)
		case ast.Stmt:
			w.add(w.writes(node)...)
		}
		return true
	})
}

func (w *defsWalk) holdsPlace(n ast.Node) bool {
	return n.Pos() <= w.at.Pos() && w.at.End() <= n.End()
}

// leavesFunction reports statements that end in a return and hold no jump
// that may pass it by.
func leavesFunction(list []ast.Stmt) bool {
	if len(list) == 0 {
		return false
	}
	if _, ok := list[len(list)-1].(*ast.ReturnStmt); !ok {
		return false
	}
	return !slices.ContainsFunc(list, func(stmt ast.Stmt) bool {
		return ContainsNode[*ast.BranchStmt](stmt, func(*ast.BranchStmt) bool { return true })
	})
}

// scan marks the answer incomplete where code that may run before the place
// writes the variable out of sight, and adds the writes of closures there.
// foreign is set inside a closure the place is not in.
func (w *defsWalk) scan(root ast.Node, foreign bool) {
	ast.Inspect(root, func(n ast.Node) bool {
		if n == nil || !foreign && n.Pos() >= w.until {
			return false
		}
		switch node := n.(type) {
		case *ast.FuncLit:
			if !foreign && !w.holdsPlace(node) {
				w.scan(node.Body, true)
				return false
			}
		case *ast.DeferStmt:
			if !foreign && !w.crossed {
				w.scanDefer(node)
				return false
			}
		}
		w.hidden = w.hidden || w.handsOut(n)
		if stmt, ok := n.(ast.Stmt); ok && foreign {
			if defs := w.writes(stmt); len(defs) > 0 {
				w.add(defs...)
				w.hidden = true
			}
		}
		return true
	})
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

// jumps reports a goto anywhere in the functions around the place: it may bring
// a write from below.
func (w *defsWalk) jumps() bool {
	found := false
	ast.Inspect(w.home, func(n ast.Node) bool {
		if lit, ok := n.(*ast.FuncLit); ok && !w.holdsPlace(lit) {
			return false
		}
		if branch, ok := n.(*ast.BranchStmt); ok && branch.Tok == token.GOTO {
			found = true
		}
		return !found
	})
	return found
}

// scanDefer scans what a defer statement runs at once: the calls that make the
// deferred function or its arguments, defer track(&x)(). The deferred call runs
// when the function returns and does not reach the place.
func (w *defsWalk) scanDefer(stmt *ast.DeferStmt) {
	for _, part := range append([]ast.Expr{stmt.Call.Fun}, stmt.Call.Args...) {
		ast.Inspect(part, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.FuncLit:
				return false
			case *ast.CallExpr:
				w.scan(node, false)
				return false
			}
			return true
		})
	}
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

// writes returns the writes a statement itself makes, a range among them.
func (w *defsWalk) writes(stmt ast.Stmt) []Definition {
	if node, ok := stmt.(*ast.RangeStmt); ok {
		if def, ok := w.ranged(node); ok {
			return []Definition{def}
		}
	}
	return w.direct(stmt)
}

// direct returns the writes a statement makes each time it runs: not those of
// a range, whose collection may be empty.
func (w *defsWalk) direct(stmt ast.Stmt) []Definition {
	var defs []Definition
	switch node := stmt.(type) {
	case *ast.LabeledStmt:
		return w.direct(node.Stmt)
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
	case *ast.DeclStmt:
		gen, ok := node.Decl.(*ast.GenDecl)
		if !ok {
			return nil
		}
		for _, spec := range gen.Specs {
			if vs, ok := spec.(*ast.ValueSpec); ok {
				defs = append(defs, w.declared(vs)...)
			}
		}
	}
	return defs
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
		lhs := make([]ast.Expr, len(spec.Names))
		for j, id := range spec.Names {
			lhs[j] = id
		}
		defs = append(defs, Definition{Node: spec, LHS: lhs, RHS: spec.Values, Index: i})
	}
	return defs
}

// ranged returns the write of a range statement that stores its keys or
// elements in the variable.
func (w *defsWalk) ranged(stmt *ast.RangeStmt) (Definition, bool) {
	targets := []ast.Expr{stmt.Key, stmt.Value}
	for i, target := range targets {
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
