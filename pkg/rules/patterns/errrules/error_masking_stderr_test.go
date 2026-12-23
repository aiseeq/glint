package errrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// An error printed to the error stream is on record: the empty answer after
// it is an answer the log explains, not a masked failure, whether the stream
// is os.Stderr or one the tool was handed, and whether the count of written
// bytes is discarded.
func TestErrorPrintedToTheErrorStream(t *testing.T) {
	for print, logged := range map[string]bool{
		`fmt.Fprintf(os.Stderr, "load failed: %v\n", err)`:           true,
		`fmt.Fprintf(r.Stderr, "load failed: %v\n", err)`:            true,
		`fmt.Fprintf(stderr, "load failed: %v\n", err)`:              true,
		`fmt.Fprintf(cmd.ErrOrStderr(), "load failed: %v\n", err)`:   true,
		`_, _ = fmt.Fprintf(os.Stderr, "load failed: %v\n", err)`:    true,
		`_, _ = fmt.Fprintf(r.Stderr, "load failed: %v\n", err)`:     true,
		`fmt.Fprintf(r.Stdout, "load failed: %v\n", err)`:            false,
		`count, _ = fmt.Fprintf(r.Stderr, "load failed: %v\n", err)`: false,
	} {
		t.Run(print, func(t *testing.T) {
			ctx := rulestest.GoFile(t, "internal/tasks/tasks.go", `package tasks

import (
	"fmt"
	"io"
	"os"
)

type runner struct{ Stdout, Stderr io.Writer }

var count int

func (r *runner) name(stderr io.Writer, cmd command) string {
	h, err := load("name")
	if err != nil {
		`+print+`
		return ""
	}
	return h
}
`)
			masked, zero := NewErrorMaskingRule().AnalyzeFile(ctx), NewLogAndReturnZeroRule().AnalyzeFile(ctx)
			if logged {
				assert.Empty(t, masked)
				assert.Len(t, zero, 1)
			} else {
				assert.Len(t, masked, 1)
				assert.Empty(t, zero)
			}
		})
	}
}
