package core

import (
	"cmp"
	"go/token"
	"strings"
)

// ComparePositions orders two positions by the name of the file and the offset
// in it. The files of a load are parsed at once, and their order in the file
// set changes from run to run: token.Pos orders positions of one file only.
func ComparePositions(fset *token.FileSet, a, b token.Pos) int {
	x, y := fset.PositionFor(a, false), fset.PositionFor(b, false)
	return cmp.Or(strings.Compare(x.Filename, y.Filename), cmp.Compare(x.Offset, y.Offset))
}
