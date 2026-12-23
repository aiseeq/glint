package crossrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/patterns/timerules"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A parameter named after an imported logging package is not that package.
func TestNonCanonicalLoggerTellsShadowingParameterFromPackage(t *testing.T) {
	code := `package app

import "log"

type Logger interface{ Printf(format string, args ...any) }

func Boot() { log.Printf("boot") }

func Serve(log Logger) { log.Printf("started") }
`
	for mode, ctx := range patterntest.ParseBothWays(t, "/src/app/app.go", code) {
		violations := timerules.NewNonCanonicalLoggerRule().AnalyzeFile(ctx)
		require.Len(t, violations, 1, "%s-parsed file", mode)
		assert.Equal(t, 7, violations[0].Line, "%s-parsed file: only the package call", mode)
	}
}
