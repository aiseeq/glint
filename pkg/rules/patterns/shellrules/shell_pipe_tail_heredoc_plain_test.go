package shellrules

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
)

func TestPipeTailAfterHeredocOperator(t *testing.T) {
	body := "#!/bin/bash\ncat <<A; curl -fsS u | jq .\necho text\na | b\nA\n"
	for _, tc := range []struct {
		name, suffix string
		want         []string
	}{
		{"last", "", []string{"last.sh:2"}},
		{"exit", "exit\n", []string{"exit.sh:2"}},
		{"notlast", "echo done\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := tc.name + ".sh"
			got := patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{name: body + tc.suffix})
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestPipeTailAfterHeredocBodyForms(t *testing.T) {
	files := map[string]string{
		"empty.sh":     "#!/bin/bash\ncat <<A; curl -fsS u | jq .\nA\n",
		"multiple.sh":  "#!/bin/bash\ncat <<A <<B; curl -fsS u | jq .\na | b\nA\necho text\nB\nexit\n",
		"body-only.sh": "#!/bin/bash\ncat <<A\ncurl -fsS u | jq .\nA\n",
		"later.sh":     "#!/bin/bash\ncat <<A; curl -fsS u | jq .\na | b\nA\necho done\n",
	}
	assert.Equal(t, []string{"empty.sh:2", "multiple.sh:2"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}
