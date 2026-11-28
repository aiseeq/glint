package shellrules

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
)

// emptyCaptureRestProbes are more spellings of a failed producer whose empty
// output passes an emptiness check: a default expansion, a wrapper before the
// producer (timeout, nice, sudo -iu), a test on the next line, an inline
// comparison with "", a length of zero, mapfile from a process substitution
// (whose status even errexit and pipefail never see), and a producer in the
// middle of a pipeline. want is what bash does when the script runs as a
// program with a git that fails with empty output: true when "clean" is
// printed. A finding is on the line marked # CAP.
var emptyCaptureRestProbes = []capProbe{
	{"N-inline-compare-nonempty.sh", false, `#!/bin/bash
[ "$(git ls-files | sort)" = "x" ] && echo clean # CAP`},
	{"N-length-pipefail.sh", false, `#!/bin/bash
set -eo pipefail
out=$(git ls-files | sort); [ ${#out} -eq 0 ] && echo clean # CAP`},
	{"N-next-line-other-var.sh", false, `#!/bin/bash
other=x
out=$(git ls-files | sort) # CAP
test -z "$other" && echo clean`},
	{"N-timeout-errexit.sh", false, `#!/bin/bash
set -eo pipefail
out=$(timeout 5 git ls-files | sort); test -z "$out" && echo clean # CAP`},
	{"W-default-expansion.sh", true, `#!/bin/bash
out=$(git ls-files | sort); [ -z "${out:-}" ] && echo clean # CAP`},
	{"W-inline-compare.sh", true, `#!/bin/bash
[ "$(git ls-files | sort)" = "" ] && echo clean # CAP`},
	{"W-length-zero.sh", true, `#!/bin/bash
out=$(git ls-files | sort); [ ${#out} -eq 0 ] && echo clean # CAP`},
	{"W-mapfile-pipefail.sh", true, `#!/bin/bash
set -eo pipefail
mapfile -t files < <(git ls-files | sort); [ ${#files[@]} -eq 0 ] && echo clean # CAP`},
	{"W-mapfile.sh", true, `#!/bin/bash
mapfile -t files < <(git ls-files | sort); [ ${#files[@]} -eq 0 ] && echo clean # CAP`},
	{"W-next-line-exit-tail-status.sh", true, `#!/bin/bash
out=$(git ls-files | sort) || exit 1 # CAP
test -z "$out" && echo clean`},
	{"W-next-line-test.sh", true, `#!/bin/bash
out=$(git ls-files | sort) # CAP
test -z "$out" && echo clean`},
	{"W-nice-producer.sh", true, `#!/bin/bash
out=$(nice -n 10 git ls-files | sort); test -z "$out" && echo clean # CAP`},
	{"W-producer-mid-pipe.sh", true, `#!/bin/bash
out=$(printf "x\n" | git ls-files --stdin | sort); test -z "$out" && echo clean # CAP`},
	{"W-sudo-iu-producer.sh", true, `#!/bin/bash
out=$(sudo -iu deploy git ls-files | sort); test -z "$out" && echo clean # CAP`},
	{"W-timeout-producer.sh", true, `#!/bin/bash
out=$(timeout 5 git ls-files | sort); test -z "$out" && echo clean # CAP`},
}

func TestShellStatusOfPipeTailEmptyCaptureRestProbes(t *testing.T) {
	assertCapProbes(t, emptyCaptureRestProbes)
}

func emptyCaptureHints(t *testing.T, path, source string) []string {
	t.Helper()
	rule, ok := rules.Get("shell-status-of-pipe-tail")
	require.True(t, ok)
	var hints []string
	for _, v := range rule.AnalyzeFile(rulestest.TextFile(t, path, patterntest.Recipe(source))) {
		hints = append(hints, v.Suggestion)
	}
	require.NotEmpty(t, hints, "want a finding in %s", path)
	return hints
}

// readonly cannot be split as local is: the fix assigns first and marks the
// name read-only after the check.
func TestShellStatusOfPipeTailEmptyCaptureReadonlyHint(t *testing.T) {
	for _, hint := range emptyCaptureHints(t, "ro.sh", `#!/bin/bash
readonly ro=$(git ls-files | sort); [ -z "$ro" ] && echo clean
`) {
		assert.Contains(t, hint, "ro=$(git ...) || exit 1; readonly ro")
		assert.NotContains(t, hint, "local ro")
	}
}

// In a make recipe the shell substitution is written $$( — the hint shows
// what goes into the recipe.
func TestShellStatusOfPipeTailEmptyCaptureMakeHint(t *testing.T) {
	for _, hint := range emptyCaptureHints(t, "Makefile", `fmt:
  test -z "$$(git ls-files '*.go' | xargs -r gofmt -l)"
`) {
		assert.Contains(t, hint, "=$$(git ...) || exit 1")
		assert.NotContains(t, hint, "=$(git")
	}
}
