package shellrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// A word that is a model name and also a common word or name (sol, luna, o1)
// makes a file a model file only where a model is named: the value of a
// Model key or of a variable named for a model. A person named Luna, an
// assignee Sol and a variable o1 name no model. A shell line still reads
// such a word as a model, as before.
func TestEffortBelowHighAmbiguousModelWords(t *testing.T) {
	people := rulestest.GoFile(t, "internal/board/board.go", `package board

type Task struct{ Title, Assignee, Effort string }

type Member struct{ Name, Effort string }

var tasks = []Task{{Title: "Fix login", Assignee: "Sol", Effort: "low"}}

var team = []Member{{Name: "Luna", Effort: "low"}}

func plan() []Task {
	o1 := Task{Title: "Review the prompt", Effort: "low"}
	return []Task{o1}
}
`)
	assert.Empty(t, NewEffortBelowHighRule().AnalyzeFile(people))

	models := rulestest.GoFile(t, "internal/judge/models.go", `package judge

type Judge struct{ Model, Name, Effort string }

var judges = []Judge{
	{Model: "luna", Effort: "low"},
}

var named = []Judge{{Name: "claude-opus-5-5", Effort: "medium"}}
`)
	assert.Equal(t, []int{6, 9}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(models)))

	modelVar := rulestest.GoFile(t, "internal/judge/default.go", `package judge

const defaultModel = "sol"

var Effort = "low"
`)
	assert.Equal(t, []int{5}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(modelVar)))

	ts := rulestest.TextFile(t, "src/board2.ts", `type Task = { title: string; effort: string };

export function pick(list: Task[]) {
  const o1 = list[0];
  return { ...o1, effort: 'low' };
}
`)
	assert.Empty(t, NewEffortBelowHighRule().AnalyzeFile(ts))

	sh := rulestest.TextFile(t, "scripts/judge.sh", `#!/bin/sh
MODEL=sol
EFFORT=${EFFORT:-low}
`)
	assert.Equal(t, []int{3}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(sh)))
}

// A model name may carry a version right after the family: qwen3-coder,
// llama3.1, gemma2. A family word inside a longer word (gptel, llamas) is no
// model.
func TestEffortBelowHighModelFamilyWithVersion(t *testing.T) {
	for _, model := range []string{"qwen3-coder", "llama3.1", "gemma2:9b", "deepseek-r1"} {
		ctx := rulestest.GoFile(t, "internal/llm/cfg.go", "package llm\n\ntype Cfg struct{ Model, Effort string }\n\nvar c = Cfg{Model: \""+model+"\", Effort: \"low\"}\n")
		assert.Equal(t, []int{5}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(ctx)), model)
	}
	for _, word := range []string{"gptel", "llamas", "qwerty3"} {
		ctx := rulestest.GoFile(t, "internal/llm/cfg.go", "package llm\n\ntype Cfg struct{ Model, Effort string }\n\nvar c = Cfg{Model: \""+word+"\", Effort: \"low\"}\n")
		assert.Empty(t, NewEffortBelowHighRule().AnalyzeFile(ctx), word)
	}
}

// claude.exe is claude in Go as in a shell; another program that takes an
// --effort flag is not.
func TestEffortBelowHighGoClaudeExe(t *testing.T) {
	ctx := rulestest.GoFile(t, "internal/judge/win.go", `package judge

import "os/exec"

func run(p string) {
	_ = exec.Command("claude.exe", "--effort", "low", p).Run()
	_ = exec.Command("CLAUDE.EXE", "-p", "--effort=medium", p).Run()
	_ = exec.Command("claude.exe", "--effort", "high", p).Run()
	_ = exec.Command("estimate.exe", "--effort", "low", p).Run()
}
`)
	assert.Equal(t, []int{6, 7}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(ctx)))
}
