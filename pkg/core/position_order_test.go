package core

import (
	"go/token"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestComparePositions(t *testing.T) {
	fset := token.NewFileSet()
	b := fset.AddFile("b.go", -1, 100)
	a := fset.AddFile("a.go", -1, 100)

	assert.Negative(t, ComparePositions(fset, a.Pos(50), b.Pos(1)), "a.go goes first, though it was parsed second")
	assert.Positive(t, ComparePositions(fset, b.Pos(1), a.Pos(50)))
	assert.Negative(t, ComparePositions(fset, a.Pos(1), a.Pos(2)))
	assert.Zero(t, ComparePositions(fset, a.Pos(1), a.Pos(1)))
	assert.Negative(t, ComparePositions(fset, token.NoPos, a.Pos(1)))
}
