package errrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A parameter named after an imported logging package is not that package.

// Without type information only a call qualified by an imported package counts
// as foreign; a parameter named like the package is the project's own code.
func TestErrorWrapUntypedTellsShadowingParameterFromPackage(t *testing.T) {
	code := `package svc

import "os"

type opener interface{ Open(name string) (*os.File, error) }

func Read() error {
	_, err := os.Open("a")
	if err != nil {
		return err
	}
	return nil
}

func ReadWith(os opener) error {
	_, err := os.Open("b")
	if err != nil {
		return err
	}
	return nil
}
`
	for mode, ctx := range patterntest.ParseBothWays(t, "/src/svc.go", code) {
		violations := NewErrorWrapRule().AnalyzeFile(ctx)
		require.Len(t, violations, 1, "%s-parsed file", mode)
		assert.Equal(t, 10, violations[0].Line, "%s-parsed file: only the os package call", mode)
	}
}
