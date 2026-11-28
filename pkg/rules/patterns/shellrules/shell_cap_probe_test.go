package shellrules

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
)

// capProbe is a script whose line marked # CAP hides a failed producer when
// want is true: bash, running it with a git that fails with empty output,
// prints "clean".
type capProbe struct {
	name   string
	want   bool
	script string
}

// assertCapProbes runs shell-status-of-pipe-tail on each probe: a probe with
// want has a finding on its # CAP line, any other probe has none.
func assertCapProbes(t *testing.T, probes []capProbe) {
	t.Helper()
	for _, p := range probes {
		t.Run(p.name, func(t *testing.T) {
			root := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(root, p.name), []byte(p.script+"\n"), 0o600))
			line := 0
			for i, l := range strings.Split(p.script, "\n") {
				if strings.Contains(l, "# CAP") {
					line = i + 1
				}
			}
			require.NotZero(t, line)
			got := patterntest.ShellFindingsIn(t, "shell-status-of-pipe-tail", root, p.name)
			if p.want {
				assert.Contains(t, got, p.name+":"+strconv.Itoa(line))
			} else {
				assert.Empty(t, got)
			}
		})
	}
}
