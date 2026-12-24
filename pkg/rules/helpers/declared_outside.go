package helpers

import (
	"go/ast"
	"go/types"
)

// DeclaredOutside reports an object declared before node or after it, not
// inside: a variable that outlives a loop. The object may be a variable of the
// package from another file, whose position lies on either side of node by the
// order the files were parsed in, so "before the node" alone is not enough.
func DeclaredOutside(obj types.Object, node ast.Node) bool {
	return obj != nil && (obj.Pos() < node.Pos() || obj.Pos() >= node.End())
}
