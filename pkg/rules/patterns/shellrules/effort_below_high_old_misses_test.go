package shellrules

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// A word that is a model name and also a common word or name (sol, luna, o1)
// makes a file a model file only where a model is named: the value of a
// Model key or of a variable named for a model. A person named Luna, an
// assignee Sol, a variable o1 and a path contracts/sol name no model.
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

	sh := rulestest.TextFile(t, "scripts/build.sh", `#!/bin/sh
COMPILE_EFFORT=${COMPILE_EFFORT:-low}
solc --optimize contracts/sol/token.sol -o build/
`)
	assert.Empty(t, NewEffortBelowHighRule().AnalyzeFile(sh))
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

// In a shell script, a Makefile and TypeScript sol, luna and o1-o9 name a
// model as the value of a variable, key or flag named for a model; as an
// owner, a path or a word of text they name none.
func TestEffortBelowHighAmbiguousModelWordsAsModelValue(t *testing.T) {
	for _, src := range []string{
		"#!/bin/bash\nMODEL=o3\nREASONING_EFFORT=low\n",
		"#!/bin/bash\nmodel=\"sol\"\nEFFORT=medium\n",
		"#!/bin/bash\nDEFAULT_MODEL=luna\nEFFORT=low\n",
		"#!/bin/bash\nEFFORT=low\nllm --model o4-mini \"$p\"\n",
		"#!/bin/bash\nEFFORT=low\nllm --model=openai/o3 \"$p\"\n",
	} {
		sh := rulestest.TextFile(t, "scripts/judge.sh", src)
		assert.Len(t, NewEffortBelowHighRule().AnalyzeFile(sh), 1, src)
	}
	mk := rulestest.TextFile(t, "Makefile", "MODEL := o3\nEFFORT := low\n")
	assert.Len(t, NewEffortBelowHighRule().AnalyzeFile(mk), 1)
	ts := rulestest.TextFile(t, "src/judge.ts", "const cfg = { model: 'o3', effort: 'low' };\n")
	assert.Len(t, NewEffortBelowHighRule().AnalyzeFile(ts), 1)

	for _, src := range []string{
		"#!/bin/bash\nOWNER=luna\nTASK_EFFORT=low\n",
		"#!/bin/bash\nTASK_EFFORT=low\ncp build/sol out/o3\n",
		"#!/bin/bash\nTASK_EFFORT=low\necho \"sol and luna review it\"\n",
		"#!/bin/bash\nMODEL_DIR=/srv/models\nTASK_EFFORT=low\ncp x $MODEL_DIR/sol\n",
	} {
		sh := rulestest.TextFile(t, "scripts/triage.sh", src)
		assert.Empty(t, NewEffortBelowHighRule().AnalyzeFile(sh), src)
	}
	mk = rulestest.TextFile(t, "Makefile", "OWNER := luna\nEFFORT := low\n")
	assert.Empty(t, NewEffortBelowHighRule().AnalyzeFile(mk))
	ts = rulestest.TextFile(t, "src/stories.ts", "// model: o3 later\nconst story = { owner: 'luna', effort: 'low', note: 'model: o3' };\n")
	assert.Empty(t, NewEffortBelowHighRule().AnalyzeFile(ts))
}

// A line whose code names a model takes sol, luna and o1-o9 for a model in
// any shell form: a default, an array, a case pattern, a test, $(or …); a
// part of a path does not.
func TestEffortBelowHighAmbiguousModelWordsInShellForms(t *testing.T) {
	for _, src := range []string{
		"#!/bin/bash\nMODEL=${MODEL:-o3}\nEFFORT=low\n",
		"#!/bin/bash\nMODEL=\"${1:-o4-mini}\"\nEFFORT=low\n",
		"#!/bin/bash\nMODELS=(o3 sol)\nEFFORT=low\n",
		"#!/bin/bash\ncase \"$MODEL\" in o3|o4-mini) EFFORT=low ;; esac\n",
		"#!/bin/bash\n[[ $MODEL == o3 ]] && EFFORT=low\n",
		"#!/bin/bash\ncase \"$MODEL\" in\n  o3|o4-mini) EFFORT=low ;;\nesac\n",
		"#!/bin/bash\nCODEX_MODEL=${CODEX_MODEL:-o4-mini}\nEFFORT=low\n",
		"#!/bin/bash\ncat > cfg.yaml <<YAML\nmodel: luna\nYAML\nEFFORT=low\n",
		"#!/bin/bash\ncat > req.json <<JSON\n{\n  \"model\": \"o3\",\n  \"input\": \"hi\"\n}\nJSON\nEFFORT=low\n",
		"#!/bin/bash\ncurl -s \"$URL\" -d '{\"model\": \"o3\", \"input\": \"hi\"}'\nEFFORT=low\n",
		"#!/bin/bash\njq -n --arg model o3 '{model: $model}'\nEFFORT=low\n",
		"#!/bin/bash\nMODEL=${MODEL-o3}\nEFFORT=low\n",
		"#!/bin/bash\nMODEL=${1-sol}\nEFFORT=low\n",
		"#!/bin/bash\ncase \"$MODEL\" in\n  o3*) EFFORT=low ;;\nesac\n",
		"#!/bin/bash\ncase \"$MODEL\" in\n  o3.*) EFFORT=low ;;\nesac\n",
		"#!/bin/bash\ncurl -s \"$URL\" -d \"{\\\"model\\\": \\\"o3\\\"}\"\nEFFORT=low\n",
		"#!/bin/bash\njq '.model = \"o3\"' cfg.json\nEFFORT=low\n",
		"#!/bin/bash\nyq -i '.judge.model |= \"luna\"' cfg.yaml\nEFFORT=low\n",
		"#!/bin/bash\ncat > req.json <<EOF\n{\"models\": [\"o3\", \"luna\"]}\nEOF\nEFFORT=low\n",
		"#!/bin/bash\ncurl -d '{\"models\": [\"o3\", \"sol\"]}' \"$URL\"\nEFFORT=low\n",
		"#!/bin/bash\njq -n '{models: [\"o3\", \"luna\"]}'\nEFFORT=low\n",
		"#!/bin/bash\ncurl -d \"{\\\"models\\\":[\\\"o3\\\"]}\" \"$URL\"\nEFFORT=low\n",
		"#!/bin/bash\njq '.models |= [\"o3\"]' cfg.json\nEFFORT=low\n",
		"#!/bin/bash\ncurl -d '{\"model\": {\"id\": \"o3\"}}' \"$URL\"\nEFFORT=low\n",
		"#!/bin/bash\njq -n '{model: (\"o3\")}'\nEFFORT=low\n",
		"#!/bin/bash\ncat > cfg.yaml <<EOF\n\"model\": o3\nEOF\nEFFORT=low\n",
		"#!/bin/bash\ncat > cfg.yaml <<EOF\njudges:\n  - {model: sol}\nEOF\nEFFORT=low\n",
		"#!/bin/bash\ncat > cfg.yaml <<EOF\njudge: {model: o3, effort: high}\nEOF\nEFFORT=low\n",
		"#!/bin/bash\ncat > cfg.yaml <<EOF\n{\"quote\": \"\\\"\", \"model\": o3}\nEOF\nEFFORT=low\n",
		"#!/bin/bash\nrun -m \"${AGENT_MODEL:-o3}\"\nEFFORT=low\n",
		"#!/bin/bash\nrun_judge \"${JUDGE_MODEL:-sol}\"\nEFFORT=low\n",
		"#!/bin/bash\nnode -e \"run({model: 'o3'})\"\nEFFORT=low\n",
		"#!/bin/bash\npython3 -c \"CFG = {'model': 'sol'}\"\nEFFORT=low\n",
		"#!/bin/bash\nnode -e \"run({input: x, model: 'luna'})\"\nEFFORT=low\n",
		"#!/bin/bash\ncat > cfg.yaml <<EOF\nreviewers:\n  - {name: O'Brien, model: o3}\nEOF\nEFFORT=low\n",
		"#!/bin/bash\ncat > cfg.yaml <<EOF\n- {note: users' choice, model: o3}\nEOF\nEFFORT=low\n",
		"#!/bin/bash\ncat > cfg.yaml <<EOF\n- {note: 12\" screen, model: luna}\nEOF\nEFFORT=low\n",
		"#!/bin/bash\nruby -e \"run(input: x, model: 'o3')\"\nEFFORT=low\n",
		"#!/bin/bash\nruby -e \"run(limit: (n + 1), model: 'o3')\"\nEFFORT=low\n",
		"#!/bin/bash\nruby -e \"run(sep: ')', model: 'o3')\"\nEFFORT=low\n",
		"#!/bin/bash\nruby -e \"run(rows[0], model: 'sol')\"\nEFFORT=low\n",
		"#!/bin/bash\nCFG=\"$(cat <<'EOF'\n- {note: users' pick, model: o3}\nEOF\n)\"\nEFFORT=low\n",
		"#!/bin/bash\nnode -e \"const n = \\\"it's\\\"; run({model: 'sol'})\"\nEFFORT=low\n",
		"#!/bin/bash\necho \"usage: cat <<EOF\"\ncat > cfg.yaml <<EOF\n- {note: users' pick, model: o3}\nEOF\nEFFORT=low\n",
		"#!/bin/bash\nMASK=$((1<<SHIFT))\ncat > cfg.yaml <<EOF\n- {note: users' pick, model: sol}\nEOF\nEFFORT=low\n",
		"#!/bin/bash\ncat > cfg.yaml <<\\EOF\n- {note: users' pick, model: o3}\nEOF\nEFFORT=low\n",
		"#!/bin/bash\n\"model\": o3\nEFFORT=low\n",
		"#!/bin/bash\nruby -e \"run(a, [b, model: 'o3'])\"\nEFFORT=low\n",
		"#!/bin/bash\nnode -e \"run({\n  model: 'sol',\n})\"\nEFFORT=low\n",
		"#!/bin/bash\nruby -e \"run(\n  input: x,\n  model: 'o3')\"\nEFFORT=low\n",
		"#!/bin/bash\nnode -e $\"run({model: 'o3'})\"\nEFFORT=low\n",
		"#!/bin/bash\nrun $\"model\": \"o3\"\nEFFORT=low\n",
		"#!/bin/bash\nrun $'model': 'o3'\nEFFORT=low\n",
		"#!/bin/bash\nnode -e \"\n// don't retry here\nrun({ model: 'o3' })\n\"\nEFFORT=low\n",
		"#!/bin/bash\nnode -e \"\n/* it's a config */\nconst cfg = { model: 'o3' };\n\"\nEFFORT=low\n",
		"#!/bin/bash\nruby -e \"run(note: 'it\\'s x)', model: 'o3')\"\nEFFORT=low\n",
		"#!/bin/bash\njq -n '{model: \"o3\", input: $p}'\nEFFORT=low\n",
		"#!/bin/bash\njq -n '{input: $p, model: \"sol\"}'\nEFFORT=low\n",
		"#!/bin/bash\nMODEL=o3.5-mini\nEFFORT=low\n",
		"#!/bin/bash\nMODEL=luna.v2\nEFFORT=low\n",
	} {
		sh := rulestest.TextFile(t, "scripts/judge.sh", src)
		assert.Len(t, NewEffortBelowHighRule().AnalyzeFile(sh), 1, src)
	}
	mk := rulestest.TextFile(t, "Makefile", "MODEL := $(or $(M),o3)\nEFFORT := low\n")
	assert.Len(t, NewEffortBelowHighRule().AnalyzeFile(mk), 1)

	for _, src := range []string{
		"#!/bin/bash\nMODEL_DIR=./sol\nTASK_EFFORT=low\n",
		"#!/bin/bash\necho \"the model review is with o3 and luna\"\nTASK_EFFORT=low\n",
		"#!/bin/bash\necho \"model: o3 notes\"\nTASK_EFFORT=low\n",
		"#!/bin/bash\nMODEL_PATH=$MODEL_DIR/sol\nTASK_EFFORT=low\n",
		"#!/bin/bash\ncase \"$OWNER\" in\n  sol|luna) TASK_EFFORT=low ;;\nesac\n",
		"#!/bin/bash\ncase \"$MODEL\" in\n  big) M=x ;;\nesac\ncase \"$OWNER\" in\n  sol) TASK_EFFORT=low ;;\nesac\n",
		"#!/bin/bash\nMODEL=custom ./review.sh luna\nTASK_EFFORT=low\n",
		"#!/bin/bash\nMODEL_FILE=weights/luna.bin\nTASK_EFFORT=low\n",
		"#!/bin/bash\ncurl -s \"$URL\" -d '{\"owner\": \"sol\", \"note\": \"model o3\"}'\nTASK_EFFORT=low\n",
		"#!/bin/bash\njq -n --arg owner sol --arg model \"$M\" '{}'\nTASK_EFFORT=low\n",
		"#!/bin/bash\nOWNER=${OWNER-sol}\nTASK_EFFORT=low\n",
		"#!/bin/bash\njq '.owner = \"sol\" | .model_dir = \"./luna\"' cfg.json\nTASK_EFFORT=low\n",
		"#!/bin/bash\njq -n '{owner: \"sol\", note: \"model o3\"}'\nTASK_EFFORT=low\n",
		"#!/bin/bash\ncurl -s \"$URL\" -d \"{\\\"owner\\\": \\\"luna\\\"}\"\nTASK_EFFORT=low\n",
		"#!/bin/bash\nMODEL_FILE=weights/sol.gguf\nTASK_EFFORT=low\n",
		"#!/bin/bash\necho \"step 3 done, model: o3\"\nTASK_EFFORT=low\n",
		"#!/bin/bash\necho \"{model: o3}\"\nTASK_EFFORT=low\n",
		"#!/bin/bash\necho \"the \\\"model\\\": o3 is default\"\nTASK_EFFORT=low\n",
		"#!/bin/bash\nprintf \"%s, model: %s\\n\" \"$n\" o3\nTASK_EFFORT=low\n",
		"#!/bin/bash\nNOTE=\"model |= sol\"\nTASK_EFFORT=low\n",
		"#!/bin/bash\necho \"a, model: 'o3'\"\nTASK_EFFORT=low\n",
		"#!/bin/bash\necho 'see {model: luna}'\nTASK_EFFORT=low\n",
		"#!/bin/bash\necho \"{} see, model: 'o3'\"\nTASK_EFFORT=low\n",
		"#!/bin/bash\ndie() { echo \"error, model: 'o3'\"; }\nTASK_EFFORT=low\n",
		"#!/bin/bash\necho \"(see docs, model: 'o3')\"\nTASK_EFFORT=low\n",
		"#!/bin/bash\necho \"f(x), model: 'o3'\"\nTASK_EFFORT=low\n",
		"#!/bin/bash\necho \"{\"; echo \"a, model: 'o3'\"\nTASK_EFFORT=low\n",
		"#!/bin/bash\necho \"usage: cat <<EOF\"\necho \"hint, model: 'o3'\"\ncat > f <<EOF\nx\nEOF\nTASK_EFFORT=low\n",
		"#!/bin/bash\nMASK=$((1<<SHIFT))\necho \"hint, model: 'o3'\"\nTASK_EFFORT=low\n",
		"#!/bin/bash\necho \"see (model: 'o3')\"\nTASK_EFFORT=low\n",
		"#!/bin/bash\necho \"see (model: \\\"o3\\\")\"\nTASK_EFFORT=low\n",
		"#!/bin/bash\necho \"usage: run(model: 'o3')\"\nTASK_EFFORT=low\n",
		"#!/bin/bash\nX=\"$(date)\"; echo \"a, model: o3\"\nTASK_EFFORT=low\n",
		"#!/bin/bash\nMSG=\"$(echo hint, model: o3)\"\nTASK_EFFORT=low\n",
		"#!/bin/bash\necho hint, model: o3\nTASK_EFFORT=low\n",
		"#!/bin/bash\nprintf hint, model: o3\nTASK_EFFORT=low\n",
		"#!/bin/bash\necho \"a $(date) b, model: o3\"\nTASK_EFFORT=low\n",
		"#!/bin/bash\necho \"f(a // b), model: 'o3'\"\nTASK_EFFORT=low\n",
		"#!/bin/bash\nMSG='hint, model: o3'\nTASK_EFFORT=low\n",
		"#!/bin/bash\necho \"" + strings.Repeat("x", 17000) + ", model: o3\"\nTASK_EFFORT=low\n",
		"#!/bin/bash\necho \"usage:\n  a, model: o3\n\"\nTASK_EFFORT=low\n",
	} {
		sh := rulestest.TextFile(t, "scripts/build.sh", src)
		assert.Empty(t, NewEffortBelowHighRule().AnalyzeFile(sh), src)
	}
	mk = rulestest.TextFile(t, "Makefile", "OWNER := sol\nEFFORT := low\nrun:\n\t@echo \"model review with o3\"\n")
	assert.Empty(t, NewEffortBelowHighRule().AnalyzeFile(mk))
	mk = rulestest.TextFile(t, "Makefile", "OWNER := sol\nEFFORT := low\nrun:\n\t@echo \"targets: build, model: o3\"\n")
	assert.Empty(t, NewEffortBelowHighRule().AnalyzeFile(mk))
	for _, src := range []string{
		"const modelDir = './models/luna';\nexport const task = { effort: 'low' };\n",
		"const modelFile = 'weights/luna.bin';\nexport const task = { effort: 'low' };\n",
		"export const cfg = { model: 'custom-bert', owner: 'sol' };\nexport const task = { effort: 'low' };\n",
		"const model = 'custom';\nlog(model, 'note: o3 and luna');\nexport const task = { effort: 'low' };\n",
		"const cfg = { model: 'custom', note: 'model: o3' };\nexport const task = { effort: 'low' };\n",
	} {
		ts := rulestest.TextFile(t, "src/paths.ts", src)
		assert.Empty(t, NewEffortBelowHighRule().AnalyzeFile(ts), src)
	}
}

// A key of a model on every line of a large shell file finds its string at
// once, not by passing every string of the file.
func TestEffortBelowHighModelKeysOfLargeShellFile(t *testing.T) {
	line := "run --model \"$MODEL\"" + strings.Repeat(" \"a\"", 40) + "\n"
	src := "#!/bin/bash\n" + strings.Repeat(line, 20000) + "EFFORT=low\nrun --effort \"$EFFORT\"\n"
	start := time.Now()
	NewEffortBelowHighRule().AnalyzeFile(rulestest.TextFile(t, "scripts/big.sh", src))
	assert.Less(t, time.Since(start), 10*time.Second)
}

// Many keys of a model in one string read the string once.
func TestEffortBelowHighModelKeysOfLargeShellString(t *testing.T) {
	var src strings.Builder
	src.WriteString("#!/bin/bash\npython3 -c \"\n")
	for i := range 20000 {
		fmt.Fprintf(&src, "cfg%d = dict(model='custom-%d', note='step %d')\n", i, i, i)
	}
	src.WriteString("\"\nEFFORT=low\nrun --effort \"$EFFORT\"\n")
	start := time.Now()
	NewEffortBelowHighRule().AnalyzeFile(rulestest.TextFile(t, "scripts/str.sh", src.String()))
	assert.Less(t, time.Since(start), 10*time.Second)
}
