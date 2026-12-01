package shellrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// A Go launch that runs the model CLI through a wrapper (timeout, nice, env)
// sets its effort as the shell launch does. A wrapper over another program,
// a wrapper with high effort and a timeout with no command are no finding.
func TestEffortBelowHighGoWrappedLaunch(t *testing.T) {
	ctx := rulestest.GoFile(t, "internal/judge/run.go", `package judge

import (
	"context"
	"os/exec"
)

func run(ctx context.Context, p string) {
	_ = exec.Command("timeout", "60", "claude", "-p", "--effort", "low", p).Run()
	_ = exec.CommandContext(ctx, "timeout", "-k", "5", "600", "claude", "--effort=medium", p).Run()
	_ = exec.Command("nice", "-n", "10", "env", "HOME=/tmp", "claude", "--effort", "low", p).Run()
	_ = exec.Command("timeout", "60", "codex", "exec", "-c", "model_reasoning_effort=minimal", p).Run()
	_ = exec.Command("timeout", "60", "claude", "--effort", "high", p).Run()
	_ = exec.Command("timeout", "60", "estimate", "--effort", "low", p).Run()
	_ = exec.Command("timeout", "--effort", "low").Run()
}
`)
	assert.Equal(t, []int{9, 10, 11, 12}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(ctx)))
}
