package helpers

import (
	"go/ast"
	"go/token"
	"go/types"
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
	// false for a package variable, which any code may write; for a variable
	// declared outside of the node the search was given; where a write is out of
	// sight: by a closure made before, whose writes are in List all the same, by
	// other code while the closure with the place waits, or through the address;
	// and where the place never runs. A change of a part of the variable, a field
	// or an element, is no write: Complete does not speak of it, nor of the loop
	// variable that all turns share in a module older than go 1.22.
	Complete bool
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
