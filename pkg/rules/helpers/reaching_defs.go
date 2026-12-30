package helpers

import (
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
	// Elsewhere marks a write of a closure the place is not in: when the closure
	// runs, and whether it does, is not known.
	Elsewhere bool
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
	// false for a package variable, which any code may write; for a variable
	// declared outside of the node the search was given; where a write is out of
	// sight: by a closure made before, whose writes are in List all the same, by
	// other code while the closure with the place waits, or through the address;
	// and where the place never runs.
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

// Once returns what Of(ident).Values() gives, once for each identifier: a search
// that follows a value from variable to variable ends where they hold each other
// (x, y = y, x in a loop), and reads no variable twice.
func (f VarsOf) Once() func(ident *ast.Ident) []ast.Expr {
	seen := map[*ast.Ident]bool{}
	return func(ident *ast.Ident) []ast.Expr {
		if seen[ident] {
			return nil
		}
		seen[ident] = true
		return f.Of(ident).Values()
	}
}

// DeclAround returns the declaration of a file that holds a node, nil for none:
// the function to ask ReachingDefinitions about.
func DeclAround(file *ast.File, node ast.Node) ast.Node {
	for _, decl := range file.Decls {
		if decl.Pos() <= node.Pos() && node.End() <= decl.End() {
			return decl
		}
	}
	return nil
}

// Answers returns a function that works out, by answer, what a rule wants to
// know of a variable where an identifier reads it, once for each identifier: a
// search that needs the answer for the variables a value comes from takes no
// longer where their branches meet again. A variable whose answer hangs on
// itself (x, y = y, x in a loop) has the zero answer.
func Answers[T any](vars VarsOf, answer func(Definitions) T) func(ident *ast.Ident) T {
	known := map[*ast.Ident]T{}
	return func(ident *ast.Ident) T {
		if found, ok := known[ident]; ok {
			return found
		}
		var zero T
		known[ident] = zero
		known[ident] = answer(vars.Of(ident))
		return known[ident]
	}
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
// of fn: a function outside of any other. Of a body alone or of a closure, what
// a variable declared outside of it holds is never complete: a return may write
// it, and so may the code around. The order the code runs
// in is that of its control flow graph.
func ReachingDefinitions(info *types.Info, fn ast.Node, v *types.Var, at ast.Node) Definitions {
	if info == nil || fn == nil || v == nil || at == nil || at.Pos() < fn.Pos() || at.End() > fn.End() {
		return Definitions{}
	}
	w := &defsWalk{info: info, v: v, seen: map[defKey]bool{}}
	return w.answer(fn, at)
}
