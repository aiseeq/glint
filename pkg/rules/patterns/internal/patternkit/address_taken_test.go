package patternkit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An address taken beside others is found wherever it stands among them.
func TestAddressTakenVarAmongOtherAddresses(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "fill.go", `package fill

func fill(...any) {}

func use() {
	var first, second, third, unused int
	fill(&first, &second, &third, unused)
}
`, 0)
	require.NoError(t, err)
	info := &types.Info{Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}}
	_, err = new(types.Config).Check("fill", fset, []*ast.File{file}, info)
	require.NoError(t, err)

	taken := map[string]bool{}
	for ident, object := range info.Defs {
		if v, ok := object.(*types.Var); ok && !v.IsField() && ident.Name != "_" {
			taken[ident.Name] = AddressTakenVar(info, file, v)
		}
	}
	assert.Equal(t, map[string]bool{"first": true, "second": true, "third": true, "unused": false}, taken)
}
