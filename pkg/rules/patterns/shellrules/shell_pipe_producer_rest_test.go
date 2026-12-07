package shellrules

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
)

// A tail that stops reading before the end of its input (sed q, awk with
// exit) is head by another name: under pipefail the producer gets SIGPIPE
// and the pipeline fails with 141, so pipefail is no fix.
func TestShellStatusOfPipeTailEarlyExitTail(t *testing.T) {
	shellWanted(t, "shell-status-of-pipe-tail", "first.sh", `#!/bin/bash
v=$(git log --format=%H | sed q) || exit 1
w=$(git log --format=%H | sed -n 1p) || exit 1 # want
docker images | awk 'NR==2 {print $3; exit}'
docker images | awk 'NR==2 {print $3}' # want
`)
}

// pipefail set on the shebang line is in force for the whole script.
func TestShellStatusOfPipeTailShebangPipefail(t *testing.T) {
	shellWanted(t, "shell-status-of-pipe-tail", "short.sh", `#!/bin/bash -eo pipefail
curl -fsS "$URL" | jq .
`)
	shellWanted(t, "shell-status-of-pipe-tail", "env.sh", `#!/usr/bin/env -S bash -euo pipefail
curl -fsS "$URL" | jq .
`)
	shellWanted(t, "shell-status-of-pipe-tail", "plain.sh", `#!/bin/bash -e
curl -fsS "$URL" | jq . # want
`)
}

// The status a check reads is the status of the last command substitution
// of the assignment, and of the last command of its body: a pipeline that
// comes before them is not what || checks.
func TestShellStatusOfPipeTailCheckedStatusIsTheLast(t *testing.T) {
	shellWanted(t, "shell-status-of-pipe-tail", "last.sh", `#!/bin/bash
out="$(git describe --tags | sed 's/^v//')-$(date +%s)" || exit 1
out=$(curl -fsS "$URL" | jq -r .v; true) || echo never
out="$(date +%s)-$(git describe --tags | sed 's/^v//')" || exit 1 # want
a=$(curl -fsS u | jq .) || :
b=$(curl -fsS u | jq .) || b=
d=$(curl -fsS u | jq .) || { :; }
echo "$a$b$d$out"
`)
}

// Pipelines come from the parsed script, not from its text: a comment after
// $(, a group with a redirection and the time keyword hide no pipeline.
func TestShellStatusOfPipeTailPipelinesFromTheTree(t *testing.T) {
	shellWanted(t, "shell-status-of-pipe-tail", "tree.sh", `#!/bin/bash
out=$( # ask
  curl -fsS u | jq -r .v # want
) || exit 1
{ curl -fsS u | jq .; } > out.json # want
time curl -fsS u | jq . # want
`)
}

// In .graft.yaml a finding in a folded (>) or a quoted scalar that spans
// lines is on the line of the command, not on the line of the indicator.
func TestShellStatusOfPipeTailGraftScalarLines(t *testing.T) {
	root := t.TempDir()
	source := `tasks:
  a:
    run:
      - sh: >
          curl -fsS "$URL"
          | jq .
      - sh: "echo a
          ; curl -fsS u | jq ."
`
	require.NoError(t, os.WriteFile(filepath.Join(root, ".graft.yaml"), []byte(source), 0o600))
	got := patterntest.ShellFindingsIn(t, "shell-status-of-pipe-tail", root, ".graft.yaml")
	assert.ElementsMatch(t, []string{".graft.yaml:5", ".graft.yaml:8"}, got)
}

// Each pipeline reads what follows it only up to the next command: a script
// of many pipelines takes time linear in its length.
func TestShellStatusOfPipeTailManyPipelines(t *testing.T) {
	const scale, limit = 8, 24
	growth := rulestest.GrowthAtScale(t, func(n int) {
		var src strings.Builder
		src.WriteString("#!/bin/bash\n")
		for i := range n {
			fmt.Fprintf(&src, "curl -fsS \"$URL%d\" | jq .\n", i)
		}
		got := patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{"many.sh": src.String()})
		assert.Equal(t, []string{fmt.Sprintf("many.sh:%d", n+1)}, got)
	}, 2048, scale)
	assert.Less(t, growth, float64(limit), "pipeline scan growth for scale %d", scale)
}

// What follows a pipeline past its list operators decides its status: a
// command after || or after the group that ends with it replaces it.
func TestShellStatusOfPipeTailAfterListOperators(t *testing.T) {
	shellWanted(t, "shell-status-of-pipe-tail", "after.sh", `#!/bin/bash
curl -fsS "$U" | jq . || echo failed
{ curl -fsS "$U" | jq .; }
echo done
{ curl -fsS "$U" | jq .; } &
wait
curl -fsS "$U" | jq . # want
`)
}

// An eightfold increase in captures should stay below eighteenfold CPU time.
// Taking the minimum of several measurements at each size reduces scheduler
// noise; the ratio cancels machine speed and load shared by both inputs.
func TestShellStatusOfPipeTailManyCaptures(t *testing.T) {
	const captures, scale, samples, limit = 2250, 8, 3, 18.0
	filesAt := func(count int) map[string]string {
		var src strings.Builder
		src.WriteString("#!/bin/bash\nf() {\n")
		for range count {
			src.WriteString("  v=$(curl -fsS u | jq .); test -z \"$v\" && echo clean\n")
		}
		src.WriteString("}\n")
		return map[string]string{"many.sh": src.String()}
	}
	smallFiles, largeFiles := filesAt(captures), filesAt(scale*captures)
	measure := func(files map[string]string, count int) time.Duration {
		start := rulestest.ProcessCPUTime(t)
		for range 2 {
			got := patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files)
			assert.Len(t, got, count)
		}
		elapsed := rulestest.ProcessCPUTime(t) - start
		return elapsed
	}
	smallFastest, largeFastest := time.Duration(1<<63-1), time.Duration(1<<63-1)
	var pairs []float64
	for range samples {
		s := measure(smallFiles, captures)
		l := measure(largeFiles, scale*captures)
		pairs = append(pairs, float64(l)/float64(s))
		smallFastest = min(smallFastest, s)
		largeFastest = min(largeFastest, l)
	}
	growth := float64(largeFastest) / float64(smallFastest)
	t.Logf("CPU growth at capture scale %d: min-small=%s min-large=%s ratio=%.2f paired=%v", scale, smallFastest, largeFastest, growth, pairs)
	assert.Less(t, growth, limit, "capture scan growth at scale %d", scale)
}

// A long tail without PIPESTATUS after the captures makes scanning the rest
// of the unit once per capture visible: eight times as many captures should
// stay below twice the CPU time, while the repeated scan grows eightfold.
func TestShellStatusOfPipeTailLongRemainder(t *testing.T) {
	const captures, tailBytes, scale, samples, limit = 256, 8 << 20, 8, 3, 2.0
	filesAt := func(count int) map[string]string {
		var src strings.Builder
		src.Grow(count*100 + tailBytes + 64)
		src.WriteString("#!/bin/bash\nf() {\n")
		for i := range count {
			fmt.Fprintf(&src, "  x%d=$(curl -fsS \"$URL%d\" | jq -r .v) || exit 1\n", i, i)
		}
		src.WriteString("}\n: ")
		src.WriteString(strings.Repeat("P", tailBytes))
		src.WriteByte('\n')
		return map[string]string{"many.sh": src.String()}
	}
	measure := func(count int) time.Duration {
		files := filesAt(count)
		start := rulestest.ProcessCPUTime(t)
		got := patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files)
		elapsed := rulestest.ProcessCPUTime(t) - start
		assert.Len(t, got, count)
		return elapsed
	}
	small, large := time.Duration(1<<63-1), time.Duration(1<<63-1)
	var pairs []float64
	for range samples {
		s := measure(captures)
		l := measure(scale * captures)
		pairs = append(pairs, float64(l)/float64(s))
		small, large = min(small, s), min(large, l)
	}
	growth := float64(large) / float64(small)
	t.Logf("CPU growth with a %d-byte remainder at capture scale %d: min-small=%s min-large=%s ratio=%.2f paired=%v", tailBytes, scale, small, large, growth, pairs)
	assert.Less(t, growth, limit, "remainder scan growth at capture scale %d", scale)
}

// A pipeline at the end of each function, followed by a comment, exercises
// commandAfterPipelineComment for every function in the file.
func TestShellStatusOfPipeTailManyCommentedFunctions(t *testing.T) {
	const functions, scale, samples, limit = 2250, 8, 5, 23.5
	filesAt := func(count int) map[string]string {
		var src strings.Builder
		src.Grow(count * 48)
		src.WriteString("#!/bin/bash\n")
		for i := range count {
			fmt.Fprintf(&src, "f%d() {\n  curl -fsS u%d | jq . # c\n}\n", i, i)
		}
		return map[string]string{"many.sh": src.String()}
	}
	smallFiles, largeFiles := filesAt(functions), filesAt(scale*functions)
	measure := func(files map[string]string, count int) time.Duration {
		start := rulestest.ProcessCPUTime(t)
		got := patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files)
		elapsed := rulestest.ProcessCPUTime(t) - start
		assert.Len(t, got, count)
		return elapsed
	}
	smallFastest, largeFastest := time.Duration(1<<63-1), time.Duration(1<<63-1)
	var pairs []float64
	for range samples {
		s := measure(smallFiles, functions)
		l := measure(largeFiles, scale*functions)
		pairs = append(pairs, float64(l)/float64(s))
		smallFastest, largeFastest = min(smallFastest, s), min(largeFastest, l)
	}
	growth := float64(largeFastest) / float64(smallFastest)
	t.Logf("CPU growth at commented-function scale %d: min-small=%s min-large=%s ratio=%.2f paired=%v", scale, smallFastest, largeFastest, growth, pairs)
	assert.Less(t, growth, limit, "commented-function growth at scale %d", scale)
}

// The 8 MiB tail exposes a per-pipeline scan of the remaining script.
func TestShellStatusOfPipeTailManyCommentedFunctionsWithLongTail(t *testing.T) {
	const functions, tailBytes, scale, samples, limit = 256, 8 << 20, 8, 5, 2.4
	filesAt := func(count int) map[string]string {
		var src strings.Builder
		src.Grow(count*48 + tailBytes + 32)
		src.WriteString("#!/bin/bash\n")
		for i := range count {
			fmt.Fprintf(&src, "f%d() {\n  curl -fsS u%d | jq . # c\n}\n", i, i)
		}
		src.WriteString(": ")
		src.WriteString(strings.Repeat("P", tailBytes))
		src.WriteByte('\n')
		return map[string]string{"many.sh": src.String()}
	}
	smallFiles, largeFiles := filesAt(functions), filesAt(scale*functions)
	measure := func(files map[string]string, count int) time.Duration {
		start := rulestest.ProcessCPUTime(t)
		got := patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files)
		elapsed := rulestest.ProcessCPUTime(t) - start
		assert.Len(t, got, count)
		return elapsed
	}
	smallFastest, largeFastest := time.Duration(1<<63-1), time.Duration(1<<63-1)
	var pairs []float64
	for range samples {
		s := measure(smallFiles, functions)
		l := measure(largeFiles, scale*functions)
		pairs = append(pairs, float64(l)/float64(s))
		smallFastest, largeFastest = min(smallFastest, s), min(largeFastest, l)
	}
	growth := float64(largeFastest) / float64(smallFastest)
	t.Logf("CPU growth with %d-byte tail at commented-function scale %d: min-small=%s min-large=%s ratio=%.2f paired=%v", tailBytes, scale, smallFastest, largeFastest, growth, pairs)
	assert.Less(t, growth, limit, "commented-function long-tail growth at scale %d", scale)
}

// Commented pipelines one after another in one list of statements: each
// looks for the statement after it in the same list.
func TestShellStatusOfPipeTailManyCommentedPipelinesInOneList(t *testing.T) {
	const pipelines, scale, samples, limit = 2000, 8, 5, 24.0
	for _, list := range []struct{ name, open, close string }{
		{"function", "f() {", "}"},
		{"subshell", "(", ")"},
		{"command substitution", "x=$(", ")"},
		{"process substitution", "cat <(", ")"},
	} {
		t.Run(list.name, func(t *testing.T) {
			filesAt := func(count int) map[string]string {
				var src strings.Builder
				src.Grow(count*32 + 32)
				src.WriteString("#!/bin/bash\n" + list.open + "\n")
				for i := range count {
					fmt.Fprintf(&src, "  curl -fsS u%d | jq . # c\n", i)
				}
				src.WriteString(list.close + "\n")
				return map[string]string{"one.sh": src.String()}
			}
			smallFiles, largeFiles := filesAt(pipelines), filesAt(scale*pipelines)
			measure := func(files map[string]string) time.Duration {
				start := rulestest.ProcessCPUTime(t)
				got := patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files)
				elapsed := rulestest.ProcessCPUTime(t) - start
				assert.Len(t, got, 1)
				return elapsed
			}
			smallFastest, largeFastest := time.Duration(1<<63-1), time.Duration(1<<63-1)
			var pairs []float64
			for range samples {
				s := measure(smallFiles)
				l := measure(largeFiles)
				pairs = append(pairs, float64(l)/float64(s))
				smallFastest, largeFastest = min(smallFastest, s), min(largeFastest, l)
			}
			growth := float64(largeFastest) / float64(smallFastest)
			t.Logf("CPU growth at %s pipeline scale %d: min-small=%s min-large=%s ratio=%.2f paired=%v", list.name, scale, smallFastest, largeFastest, growth, pairs)
			assert.Less(t, growth, limit, "%s pipeline growth at scale %d", list.name, scale)
		})
	}
}

// The head of the text after a pipeline ends on a whole rune: a no-break
// space after ; is a command, not half of one.
func TestPipelineRestHeadWholeRune(t *testing.T) {
	assert.Equal(t, ";  ", pipelineRestHead(";  x"))
	assert.Equal(t, " 　", pipelineRestHead(" 　"))
}

// PIPESTATUS read before a capture does not read the capture's pipeline.
func TestShellStatusOfPipeTailPipestatusBeforeCapture(t *testing.T) {
	shellWanted(t, "shell-status-of-pipe-tail", "before.sh", `#!/bin/bash
f() {
  echo "${PIPESTATUS[@]}"
  v=$(git log --format=%H | sed -n 1p) || exit 1 # want
  echo "$v"
}
`)
}

// A Unicode space after a pipeline is a word to bash (no-break space: command
// not found), so a command there replaces the pipeline's status as any other.
func TestShellStatusOfPipeTailUnicodeSpaceIsCommand(t *testing.T) {
	for _, space := range []string{" ", "\u0085", " ", " ", "　"} {
		shellWanted(t, "shell-status-of-pipe-tail", "uni.sh", "#!/bin/bash\n"+
			"curl -fsS u | jq .;"+space+"echo x\n"+
			"curl -fsS u | jq . ||"+space+" exit 1\n"+
			"curl -fsS u | jq .;"+space+"# c\n"+
			"curl -fsS u | jq .; "+space+" echo x\n"+
			"curl -fsS u | jq .\n"+space+"echo x\n"+
			"curl -fsS u | jq .;"+space+"\n")
	}
}

func TestShellStatusOfPipeTailBlankWordIsCommand(t *testing.T) {
	got := patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
		"attached-cr-background.sh": "#!/bin/bash\ncurl -fsS u | jq .\r&\n",
		"cr-then-command.sh":        "#!/bin/bash\ncurl -fsS u | jq .\r;\r\n",
		"cr-hash-then-command.sh":   "#!/bin/bash\ncurl -fsS u | jq .\r# c; echo x\n",
		"cr-hash-then-line.sh":      "#!/bin/bash\n{ curl -fsS u | jq .\r# c\necho x; }\n",
	})
	assert.Empty(t, got)
	// A CR ends no word: what follows it on the line are arguments of jq.
	shellWanted(t, "shell-status-of-pipe-tail", "attached-cr-hash.sh", "#!/bin/bash\ncurl -fsS u | jq .\r# c # want\n")
	shellWanted(t, "shell-status-of-pipe-tail", "spaced-cr-hash.sh", "#!/bin/bash\ncurl -fsS u | jq . \r# c # want\n")
	// A # after a blank begins a comment: a separator in it ends nothing.
	for _, comment := range []string{"\r # c; echo x", "\r\t# c & echo x", " \r # c | cat", "\r # c && echo x"} {
		assert.Equal(t, []string{"cr-comment.sh:2"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
			"cr-comment.sh": "#!/bin/bash\ncurl -fsS u | jq ." + comment + "\n",
		}), "%q", comment)
	}
	shellWanted(t, "shell-status-of-pipe-tail", "crlf.sh", "#!/bin/bash\r\ncurl -fsS u | jq . # want\r\n")
	assert.Equal(t, []string{"cr-hash-at-end.sh:2"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
		"cr-hash-at-end.sh": "#!/bin/bash\ncurl -fsS u | jq .\r#c",
	}))
	for _, space := range []string{" ", "\u0085", " ", "　"} {
		shellWanted(t, "shell-status-of-pipe-tail", "unicode-blank.sh", "#!/bin/bash\n"+
			"curl -fsS u | jq .\n"+space+"\n")
	}
	for _, control := range []string{"\v", "\f", "\r"} {
		for _, context := range []string{"semi", "brace", "line"} {
			name := context + "-control-blank.sh"
			script := "#!/bin/bash\n"
			switch context {
			case "semi":
				script += "curl -fsS u | jq .;" + control + "\n"
			case "brace":
				script += "{ curl -fsS u | jq .; };" + control + "\n"
			case "line":
				script += "curl -fsS u | jq .\n" + control + "\n"
			}
			shellWanted(t, "shell-status-of-pipe-tail", name, script)
		}
	}
}

func TestShellStatusOfPipeTailCommentThenLine(t *testing.T) {
	for name, script := range map[string]string{
		"comment-immediate-command.sh":   "#!/bin/bash\ncurl -fsS u | jq . # c\necho x\n",
		"comment-blank-command.sh":       "#!/bin/bash\ncurl -fsS u | jq . # c\n\necho x\n",
		"comment-two-blanks-command.sh":  "#!/bin/bash\ncurl -fsS u | jq . # c\n\n\necho x\n",
		"hash-in-word.sh":                "#!/bin/bash\ncurl -fsS u | jq '.a#b'\n\necho x\n",
		"hash-in-word-before-comment.sh": "#!/bin/bash\ncurl -fsS u | jq '.a#b' # c\n\n\necho x\n",
		"function-comment-command.sh":    "#!/bin/bash\nf() { curl -fsS u | jq . # c\n\necho x; }\n",
		"block-comment-command.sh":       "#!/bin/bash\n{ curl -fsS u | jq . # c\necho x; }\n",
		"subshell-comment-command.sh":    "#!/bin/bash\n( curl -fsS u | jq . # c\necho x\n)\n",
		"subst-comment-command.sh":       "#!/bin/bash\nx=$(curl -fsS u | jq . # c\necho x\n)\n",
		"subst-list-then-command.sh":     "#!/bin/bash\ncat <(curl -fsS u | jq . # c\n)\necho x\n",
		"crlf-exit-group.sh":             "#!/bin/bash\ncurl -fsS u | jq . # c\r\nexit\r\n{ :\r# c; }\n",
	} {
		assert.Empty(t, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{name: script}), name)
	}

	assert.Equal(t, []string{"comment-next-pipeline.sh:4"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
		"comment-next-pipeline.sh": "#!/bin/bash\ncurl -fsS u | jq . # c\n\ncurl -fsS v | jq .\n",
	}))
	assert.Equal(t, []string{"function-comment-last.sh:2"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
		"function-comment-last.sh": "#!/bin/bash\nf() { curl -fsS u | jq . # c\n\n}\n",
	}))
	assert.Equal(t, []string{"subshell-comment-last.sh:2"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
		"subshell-comment-last.sh": "#!/bin/bash\n( curl -fsS u | jq . # c\n)\n",
	}))
	assert.Equal(t, []string{"subst-comment-last.sh:2"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
		"subst-comment-last.sh": "#!/bin/bash\nx=$(curl -fsS u | jq . # c\n)\n",
	}))

	for name, tc := range map[string]struct {
		script string
		line   int
	}{
		"or-exit-then.sh":  {"#!/bin/bash\n{ curl -fsS u | jq . # c\n} || exit\necho x\n", 2},
		"crlf-offsets.sh":  {"#!/bin/bash\n" + strings.Repeat(":\r\n", 60) + "curl -fsS u | jq . # c\nexit\nset -o pipefail\n{ :\r# c; }\n", 62},
		"if-close.sh":      {"#!/bin/bash\nif true; then\ncurl -fsS u | jq . # c\nfi\n", 3},
		"if-else-close.sh": {"#!/bin/bash\nif false; then\necho x\nelse\ncurl -fsS u | jq . # c\nfi\n", 5},
		"for-close.sh":     {"#!/bin/bash\nfor i in 1; do\ncurl -fsS u | jq . # c\ndone\n", 3},
		"while-close.sh":   {"#!/bin/bash\nn=0\nwhile [ $n -lt 1 ]; do\nn=1\ncurl -fsS u | jq . # c\ndone\n", 5},
		"case-close.sh":    {"#!/bin/bash\ncase x in\nx) curl -fsS u | jq . # c\n;;\nesac\n", 3},
		"case-esac.sh":     {"#!/bin/bash\ncase x in x) curl -fsS u | jq . # c\nesac\n", 2},
		"heredoc-body.sh":  {"#!/bin/bash\ncurl -fsS -d @- u <<EOF | jq . # c\nbody\nEOF\n", 2},
		"function-call.sh": {"#!/bin/bash\nf() { curl -fsS u | jq . # c\n}\nf\n", 2},
		// a bare exit or return, or one of $?, hands on the status of the pipeline
		"bare-exit.sh":       {"#!/bin/bash\ncurl -fsS u | jq . # c\nexit\n", 2},
		"exit-status.sh":     {"#!/bin/bash\ncurl -fsS u | jq . # c\nexit $?\n", 2},
		"bare-return.sh":     {"#!/bin/bash\nf() {\ncurl -fsS u | jq . # c\nreturn\n}\nf\n", 3},
		"exit-after-if.sh":   {"#!/bin/bash\nif true; then\ncurl -fsS u | jq . # c\nfi\nexit\n", 3},
		"exit-quoted.sh":     {"#!/bin/bash\ncurl -fsS u | jq . # c\nexit \"$?\"\n", 2},
		"return-quoted.sh":   {"#!/bin/bash\nf() {\ncurl -fsS u | jq . # c\nreturn \"$?\"\n}\nf\n", 3},
		"status-saved.sh":    {"#!/bin/bash\ncurl -fsS u | jq . # c\nrc=$?\nexit $rc\n", 2},
		"local-saved.sh":     {"#!/bin/bash\nf() {\ncurl -fsS u | jq . # c\nlocal rc=$?\nreturn $rc\n}\nf\n", 3},
		"exit-crlf.sh":       {"#!/bin/bash\r\ncurl -fsS u | jq . # c\r\nexit $?\r\n", 2},
		"after-semicolon.sh": {"#!/bin/bash\ntrue;curl -fsS u | jq . # c\n", 2},
		"group-or-exit.sh":   {"#!/bin/bash\n{ curl -fsS u | jq . # c\n} || exit\n", 2},
		"or-group.sh":        {"#!/bin/bash\nfalse || { curl -fsS u | jq . # c\n}\n", 2},
		"group-and.sh":       {"#!/bin/bash\n{ curl -fsS u | jq . # c\n} && echo x\n", 2},
		"procsubst-last.sh":  {"#!/bin/bash\ncat <(curl -fsS u | jq . # c\n)\n", 2},
		"group-exit.sh":      {"#!/bin/bash\n{ curl -fsS u | jq . # c\n}\nexit\n", 2},
		"group-last.sh":      {"#!/bin/bash\n{ curl -fsS u | jq . # c\n}\n", 2},
		"exit-in-group.sh":   {"#!/bin/bash\n{ curl -fsS u | jq . # c\nexit\n}\necho x\n", 2},
		"and-group.sh":       {"#!/bin/bash\ntrue && { curl -fsS u | jq . # c\n}\n", 2},
		"function-then.sh":   {"#!/bin/bash\nf() { curl -fsS u | jq . # c\n}\nf\necho x\n", 2},
		"subst-then.sh":      {"#!/bin/bash\nx=$(curl -fsS u | jq . # c\n)\necho x\n", 2},
		"subst-in-arg.sh":    {"#!/bin/bash\nf() {\ny=\"$(curl -fsS u | jq . # c\n)\"\necho x\n}\n", 3},
		"backquotes.sh":      {"#!/bin/bash\nx=`curl -fsS u | jq . # c\n`\necho x\n", 2},
	} {
		assert.Equal(t, []string{fmt.Sprintf("%s:%d", name, tc.line)}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{name: tc.script}), name)
	}

	for name, script := range map[string]string{
		"if-followed.sh":        "#!/bin/bash\nif true; then\ncurl -fsS u | jq . # c\nfi\necho x\n",
		"if-body-next.sh":       "#!/bin/bash\nif true; then\ncurl -fsS u | jq . # c\necho x\nfi\n",
		"for-body-next.sh":      "#!/bin/bash\nfor i in 1; do\ncurl -fsS u | jq . # c\necho x\ndone\n",
		"while-body-next.sh":    "#!/bin/bash\nn=0\nwhile [ $n -lt 1 ]; do\ncurl -fsS u | jq . # c\nn=1\necho x\ndone\n",
		"case-body-next.sh":     "#!/bin/bash\ncase x in\nx) curl -fsS u | jq . # c\necho x ;;\nesac\n",
		"heredoc-followed.sh":   "#!/bin/bash\ncurl -fsS -d @- u <<EOF | jq . # c\nbody\nEOF\necho x\n",
		"semicolon-comment.sh":  "#!/bin/bash\ncurl -fsS u | jq .; # c\necho x\n",
		"tab-comment.sh":        "#!/bin/bash\ncurl -fsS u | jq .\t# c\necho x\n",
		"exit-code.sh":          "#!/bin/bash\ncurl -fsS u | jq . # c\nexit 0\n",
		"return-code.sh":        "#!/bin/bash\nf() {\ncurl -fsS u | jq . # c\nreturn 1\n}\nf\n",
		"exit-captured.sh":      "#!/bin/bash\ncurl -fsS u | jq . # c\nexit $rc\n",
		"function-body-next.sh": "#!/bin/bash\nf() { curl -fsS u | jq . # c\necho x; }\n",
		"group-followed.sh":     "#!/bin/bash\n{ curl -fsS u | jq . # c\n}\necho x\n",
		"subshell-followed.sh":  "#!/bin/bash\n( curl -fsS u | jq . # c\n)\necho x\n",
		"while-followed.sh":     "#!/bin/bash\nn=0\nwhile [ $n -lt 1 ]; do\nn=1\ncurl -fsS u | jq . # c\ndone\necho x\n",
		"for-followed.sh":       "#!/bin/bash\nfor i in 1; do\ncurl -fsS u | jq . # c\ndone\necho x\n",
		"case-followed.sh":      "#!/bin/bash\ncase x in\nx) curl -fsS u | jq . # c\n;;\nesac\necho x\n",
		"else-followed.sh":      "#!/bin/bash\nif false; then\necho y\nelse\ncurl -fsS u | jq . # c\nfi\necho x\n",
		"else-body-next.sh":     "#!/bin/bash\nif false; then\necho y\nelse\ncurl -fsS u | jq . # c\necho x\nfi\n",
		"elif-body-next.sh":     "#!/bin/bash\nif false; then\necho y\nelif true; then\ncurl -fsS u | jq . # c\necho x\nfi\n",
		"and-group-next.sh":     "#!/bin/bash\ntrue && { curl -fsS u | jq . # c\necho x\n}\n",
		"time-group-next.sh":    "#!/bin/bash\ntime { curl -fsS u | jq . # c\necho x\n}\n",
		"status-printed.sh":     "#!/bin/bash\ncurl -fsS u | jq . # c\necho $?\n",
		"second-of-three.sh":    "#!/bin/bash\ncurl -fsS u | jq . # c\necho x\nexit\n",
		"nested-followed.sh":    "#!/bin/bash\nif true; then\n{ curl -fsS u | jq . # c\n}\necho x\nfi\n",
		"code-saved.sh":         "#!/bin/bash\ncurl -fsS u | jq . # c\nrc=0\nexit $rc\n",
		"decl-code.sh":          "#!/bin/bash\nf() {\ncurl -fsS u | jq . # c\nlocal rc=0\necho x\n}\n",
		"function-later.sh":     "#!/bin/bash\ncurl -fsS u | jq . # c\necho x\ng() { echo y; }\n",
		"function-earlier.sh":   "#!/bin/bash\ng() { echo y; }\ncurl -fsS u | jq . # c\necho x\n",
		"procsubst-next.sh":     "#!/bin/bash\ncat <(curl -fsS u | jq . # c\necho x\n)\n",
		"group-or.sh":           "#!/bin/bash\n{ curl -fsS u | jq . # c\n} || echo x\n",
		"if-or.sh":              "#!/bin/bash\nif true; then\ncurl -fsS u | jq . # c\nfi || echo x\n",
		"cr-pipefail-group.sh":  "#!/bin/bash\nset -o pipefail\n{ curl -fsS u | jq .\r# c; }\n",
		"crlf-euo-group.sh":     "#!/bin/bash\nset -euo pipefail\r\n{ curl -fsS u | jq .\r# c; }\n",
		"broken.sh":             "#!/bin/bash\ncurl -fsS u | jq . # c\nfi\n",
		// the set of a CRLF script names no option and ends the run by -e
		"crlf-euo.sh": "#!/bin/bash\r\nset -euo pipefail\r\ncurl -fsS u | jq .\r\n",
	} {
		assert.Empty(t, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{name: script}), name)
	}

	// CR is part of jq's final argument, so the semicolon still ends the group.
	assert.Equal(t, []string{"cr-comment-in-group.sh:2"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
		"cr-comment-in-group.sh": "#!/bin/bash\n{ curl -fsS u | jq .\r# c; }\n",
	}))
	assert.Equal(t, []string{"crlf-heredoc.sh:2"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
		"crlf-heredoc.sh": "#!/bin/bash\r\ncurl -fsS -d @- u <<EOF | jq . # c\r\nbody\r\nEOF\r\n",
	}))
	assert.Equal(t, []string{"cr-second-group.sh:3"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
		"cr-second-group.sh": "#!/bin/bash\necho a\r# b\n{ curl -fsS u | jq .\r# c; }\n",
	}))
	// The quoted semicolon remains an argument; neither case has a command
	// after the pipeline whose status could replace its tail's status.
	assert.Equal(t, []string{"cr-comment-quoted-separator.sh:2"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
		"cr-comment-quoted-separator.sh": "#!/bin/bash\ncurl -fsS u | jq .\r# 'a;b'\n",
	}))
	assert.Equal(t, []string{"cr-comment-pipe-tail.sh:2"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
		"cr-comment-pipe-tail.sh": "#!/bin/bash\ncurl -fsS u | jq .\r# c | cat\n",
	}))
}

func TestShellStatusOfPipeTailASCIIBlanksKeepPipelineTail(t *testing.T) {
	for _, suffix := range []string{"", " ", "\t", "\n", ";", "; \t\n"} {
		t.Run(fmt.Sprintf("suffix-%q", suffix), func(t *testing.T) {
			got := patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
				"ascii-blank.sh": "#!/bin/bash\ncurl -fsS u | jq ." + suffix,
			})
			assert.Len(t, got, 1)
		})
	}
}

// The words after a CR attached to a pipeline end at a separator; a # that
// begins a word starts a comment up to the end of the line.
func TestTailWordsAfterCR(t *testing.T) {
	for rest, want := range map[string]string{
		"\r# c; echo x":    "; echo x",
		"\r # c; echo x":   "",
		"\r # c\necho x":   "\necho x",
		"\r# c || exit 1":  "|| exit 1",
		"\r\t# c & echo x": "",
		" \r\n":            "\n",
		"\r#c":             "",
		"  ; echo x":       "  ; echo x",
	} {
		assert.Equal(t, want, tailWordsAfterCR(rest), "%q", rest)
	}
}
