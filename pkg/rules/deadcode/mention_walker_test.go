package deadcode

import (
	"go/ast"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
)

// The scope walk visits some children by hand; every identifier of the file
// must still be counted once, as a plain AST inspection counts it: the other
// dead-code rules read these counts.
func TestMentionScanCountsEveryIdentifier(t *testing.T) {
	ctx := rulestest.Project(t, map[string]string{
		"go.mod": "module payprov\n\ngo 1.26.0\n",
		"projectA/options.go": `package projectA

type Options struct{ F func() }
`,
		"projectB/b_test.go": `package projectB_test

import "payprov/projectA"

type holder[T any] struct{ value T }

func (h *holder[T]) get(key string) (value T, found bool) { return h.value, key != "" }

var shared, other = projectA.Options{}, 1

func fixture(values []any, ch chan int) {
	var local projectA.Options
	set := func(next func()) { local.F = next }
	set(nil)
	for index, value := range values {
		_, _ = index, value
	}
	if count := len(values); count > other {
		_ = count
	}
	switch first := values[0]; first {
	case nil:
		_ = shared
	}
	switch bound := values[0].(type) {
	case int, string:
		_ = bound
	}
	switch prefix := 1; values[1].(type) {
	case nil:
		_ = prefix
	}
	select {
	case received := <-ch:
		_ = received
	default:
	}
loop:
	for {
		break loop
	}
}
`,
	})
	var testFile *ast.File
	key := mentionPackage{}
	for _, fileCtx := range ctx.Files {
		if strings.HasSuffix(fileCtx.Path, "b_test.go") {
			testFile = fileCtx.GoAST
			key = packageKey(fileCtx)
		}
	}
	require.NotNil(t, testFile)

	want := make(map[string]int)
	ast.Inspect(testFile, func(node ast.Node) bool {
		if ident, ok := node.(*ast.Ident); ok {
			want[ident.Name]++
		}
		return true
	})
	assert.Equal(t, want, newUntypedMentions(ctx).names[key])
}
