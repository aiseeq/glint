package shellrules

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	var src strings.Builder
	src.WriteString("#!/bin/bash\n")
	for i := range 20000 {
		fmt.Fprintf(&src, "curl -fsS \"$URL%d\" | jq .\n", i)
	}
	start := time.Now()
	got := patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{"many.sh": src.String()})
	assert.Less(t, time.Since(start), 5*time.Second)
	assert.Equal(t, []string{"many.sh:20001"}, got)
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

// A capture reads only its own part of the script: a function of many
// captures, each checked for its status or for emptiness, takes time linear
// in its length: 1.2 s alone, 18.6 s when each capture read the rest of the
// unit; the bound leaves room for a loaded gate.
func TestShellStatusOfPipeTailManyCaptures(t *testing.T) {
	var src strings.Builder
	src.WriteString("#!/bin/bash\nf() {\n")
	for i := range 20000 {
		fmt.Fprintf(&src, "  v%d=$(git ls-files a%d | sort); test -z \"$v%d\" && echo clean\n", i, i, i)
		fmt.Fprintf(&src, "  x%d=\"$(date +%%s)-$(git describe --tags | sed 's/^v//')\" || exit 1\n", i)
	}
	src.WriteString("}\necho \"${PIPESTATUS[@]}\"\n")
	start := time.Now()
	got := patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{"many.sh": src.String()})
	assert.Less(t, time.Since(start), 10*time.Second)
	assert.Len(t, got, 20000)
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
		"comment-immediate-command.sh":  "#!/bin/bash\ncurl -fsS u | jq . # c\necho x\n",
		"comment-blank-command.sh":      "#!/bin/bash\ncurl -fsS u | jq . # c\n\necho x\n",
		"comment-two-blanks-command.sh": "#!/bin/bash\ncurl -fsS u | jq . # c\n\n\necho x\n",
		"hash-in-word.sh":               "#!/bin/bash\ncurl -fsS u | jq '.a#b'\n\necho x\n",
		"function-comment-command.sh":   "#!/bin/bash\nf() { curl -fsS u | jq . # c\n\necho x; }\n",
	} {
		assert.Empty(t, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{name: script}), name)
	}

	assert.Equal(t, []string{"comment-next-pipeline.sh:4"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
		"comment-next-pipeline.sh": "#!/bin/bash\ncurl -fsS u | jq . # c\n\ncurl -fsS v | jq .\n",
	}))
	assert.Equal(t, []string{"function-comment-last.sh:2"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
		"function-comment-last.sh": "#!/bin/bash\nf() { curl -fsS u | jq . # c\n\n}\n",
	}))

	// CR is part of jq's final argument, so the semicolon still ends the group.
	shellWanted(t, "shell-status-of-pipe-tail", "cr-comment-in-group.sh", "#!/bin/bash\n{ curl -fsS u | jq .\r# c; }\n")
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
