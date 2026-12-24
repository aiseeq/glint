package gorules

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// Functions come in one order whichever file was parsed first, those the
// compiler makes, without a place, ahead of the rest by name.
func TestInSourceOrder(t *testing.T) {
	sources := map[string]string{
		"a.go": "package app\n\nfunc Zeta() {}\n\nfunc Beta() {}\n",
		"b.go": "package app\n\nfunc Alpha() {}\n",
	}
	for _, order := range [][]string{{"a.go", "b.go"}, {"b.go", "a.go"}} {
		fset := token.NewFileSet()
		var files []*ast.File
		for _, name := range order {
			file, err := parser.ParseFile(fset, name, sources[name], 0)
			require.NoError(t, err)
			files = append(files, file)
		}
		pkg, _, err := ssautil.BuildPackage(&types.Config{Importer: importer.Default()}, fset, types.NewPackage("app", "app"), files, ssa.SanityCheckFunctions)
		require.NoError(t, err)

		var names []string
		for _, fn := range inSourceOrder(fset, ssautil.AllFunctions(pkg.Prog)) {
			names = append(names, fn.Name())
		}

		assert.Equal(t, []string{"init", "Zeta", "Beta", "Alpha"}, names, "parsed in order %v", order)
	}
}
