package shellrules

import (
	"fmt"
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const commentedPipe = "curl -fsS u | jq . # c"

// Scripts without heredocs, where the range of a statement is the text of
// it: lists, compound commands, functions, substitutions and ||.
var heredocFreeScripts = []string{
	"#!/bin/bash\n" + commentedPipe + "\nexit\n",
	"#!/bin/bash\ntrue;" + commentedPipe + "\necho x\n",
	"#!/bin/bash\nf() {\n  " + commentedPipe + "\n}\ng() {\n  " + commentedPipe + "\n  echo x\n}\nexit\n",
	"#!/bin/bash\n{ " + commentedPipe + "\n  rc=$?\n} || exit 1\n( " + commentedPipe + "\n  echo x\n)\n",
	"#!/bin/bash\nif true; then\n  " + commentedPipe + "\n  echo x\nelif false; then\n  " + commentedPipe + "\nelse\n  " + commentedPipe + "\nfi\n",
	"#!/bin/bash\nwhile :; do\n  " + commentedPipe + "\n  break\ndone\nfor i in 1 2; do " + commentedPipe + "\ndone\nexit $?\n",
	"#!/bin/bash\ncase $1 in\n  a) " + commentedPipe + "\n  ;;\n  b) " + commentedPipe + "\n  exit\n  ;;\nesac\n",
	"#!/bin/bash\nx=$(" + commentedPipe + "\n)\ncat <(" + commentedPipe + "\n)\n" + commentedPipe + " ||\n  exit 1\n",
	"#!/bin/bash\n{ " + commentedPipe + "\n} || { " + commentedPipe + "\n} || true\n" + commentedPipe + " || " + commentedPipe + "\necho x\n",
	"#!/bin/bash\nf() { { ( " + commentedPipe + "\n); }; }\nx=$( { " + commentedPipe + "\n}; echo y)\n",
	"true;" + commentedPipe + "\nexit\n",
}

// Every pipeline of every heredoc-free script: the tree finds the command
// after it as commandAfterPipelineComment does by the range of each
// statement, which is right without heredocs. The scripts keep substitutions
// out of words of commands and redirections: the ranges take their status
// for kept, and the tree knows it is lost.
func TestShellTreeCommandAfterMatchesOffsets(t *testing.T) {
	pipelines := 0
	for _, script := range heredocFreeScripts {
		tree := parseShellUnit(script)
		require.NotNil(t, tree, script)
		shape := newShellTree(tree, plainText(script), nil)
		for _, p := range shellPipelines(tree, script) {
			pipelines++
			assert.Equal(t, commandAfterPipelineComment(tree, p.start, stmtLists{}), shape.commandAfter(p.node), "pipeline at %d of %q", p.start, script)
		}
	}
	assert.Greater(t, pipelines, 20)
}

// A heredoc body stretches the range of its statement over the commands
// after it on its line: the pipeline there is the last command of the
// script or the function all the same. Each expectation is bash's: the
// status of the script, or of f, follows the status of jq.
func TestShellStatusOfPipeTailHeredocBeforePipelineOnItsLine(t *testing.T) {
	files := map[string]string{
		"plain.sh":         "#!/bin/bash\ncat <<A\nbody\nA\n" + commentedPipe + "\n",
		"top.sh":           "#!/bin/bash\ncat <<A; " + commentedPipe + "\nbody\nA\n",
		"function-top.sh":  "#!/bin/bash\nf() {\n  cat <<A; " + commentedPipe + "\nbody\nA\n}\n",
		"block.sh":         "#!/bin/bash\ncat <<A; { " + commentedPipe + "\nbody a\nA\n  echo x\n} <<B\nb\nB\nexit\n",
		"simple.sh":        "#!/bin/bash\ncat <<A; echo a; " + commentedPipe + "\nbody\nA\n",
		"compound.sh":      "#!/bin/bash\n{ cat; } <<A; echo a; " + commentedPipe + "\nbody\nA\nexit\n",
		"two-pipes.sh":     "#!/bin/bash\ncat <<A; curl -fsS u | jq .; " + commentedPipe + "\nbody\nA\n",
		"dash.sh":          "#!/bin/bash\ncat <<-A; echo a; " + commentedPipe + "\n\tbody\n\tA\nexit\n",
		"two-docs.sh":      "#!/bin/bash\ncat <<A <<B; echo a; " + commentedPipe + "\na\nA\nb\nB\n",
		"function.sh":      "#!/bin/bash\nf() {\ncat <<A; echo a; " + commentedPipe + "\nbody\nA\n}\n",
		"separate.sh":      "#!/bin/bash\ncat <<A\nbody\nA\n" + commentedPipe + "\necho done\n",
		"pipefail.sh":      "#!/bin/bash\nset -o pipefail\ncat <<A; echo a; " + commentedPipe + "\nbody\nA\n",
		"not-last.sh":      "#!/bin/bash\ncat <<A; echo a; " + commentedPipe + "\nbody\nA\necho done\n",
		"separate-docs.sh": "#!/bin/bash\ncat <<A; cat <<B; " + commentedPipe + "\na\nA\nb\nB\n",
	}
	assert.Equal(t, []string{"compound.sh:2", "dash.sh:2", "function-top.sh:3", "function.sh:3", "plain.sh:5", "separate-docs.sh:2", "simple.sh:2", "top.sh:2", "two-docs.sh:2", "two-pipes.sh:2"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// The condition of an if or a while, a || and a substitution decide by the
// place of the pipeline in the tree, not by the range of the heredoc
// statement before it. An if or a substitution that opens on the line of
// the heredoc and closes on a later one leaves the line of the body unsure:
// there the rule answers by ranges, as it did before it read the tree. It
// misses if-inside.sh and subst.sh, where bash runs the pipeline as the last
// command, and reports arg-last.sh and redir-last.sh, where the argument and
// the redirection lose the status of the substitution.
func TestShellStatusOfPipeTailHeredocConditionsAndSubstitutions(t *testing.T) {
	files := map[string]string{
		"if-after.sh":    "#!/bin/bash\nif cat <<A; then echo a; fi; " + commentedPipe + "\nbody\nA\n",
		"if-inside.sh":   "#!/bin/bash\nif cat <<A; then " + commentedPipe + "\nbody\nA\nfi\n",
		"while.sh":       "#!/bin/bash\nwhile cat <<A; do break; done; " + commentedPipe + "\nbody\nA\n",
		"or.sh":          "#!/bin/bash\nfalse <<A || " + commentedPipe + "\nbody\nA\n",
		"subst.sh":       "#!/bin/bash\nx=$(cat <<A; " + commentedPipe + "\nbody\nA\n)\n",
		"echo-subst.sh":  "#!/bin/bash\necho \"$(cat <<A; " + commentedPipe + "\nbody\nA\n)\"\nexit\n",
		"redir-last.sh":  "#!/bin/bash\ncat <<A >\"$(" + commentedPipe + "\n)\"\nbody\nA\n",
		"redir-later.sh": "#!/bin/bash\ncat <<A >\"$(" + commentedPipe + "\necho x\n)\"\nbody\nA\n",
		"arg-last.sh":    "#!/bin/bash\ncat <<A \"$(" + commentedPipe + "\n)\"\nbody\nA\n",
		"arg-later.sh":   "#!/bin/bash\ncat <<A \"$(" + commentedPipe + "\necho x\n)\"\nbody\nA\n",
		"if-cond.sh":     "#!/bin/bash\nif " + commentedPipe + "\nthen :; fi\n",
		"while-cond.sh":  "#!/bin/bash\nwhile " + commentedPipe + "\ndo break; done\n",
	}
	assert.Equal(t, []string{"arg-last.sh:2", "if-after.sh:2", "or.sh:2", "redir-last.sh:2", "while.sh:2"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// A substitution in an argument or a redirection target hands its status to
// no one, with a heredoc or without; an assignment alone takes it.
func TestShellStatusOfPipeTailSubstitutionStatusLost(t *testing.T) {
	files := map[string]string{
		"arg.sh":         "#!/bin/bash\ncat \"$(" + commentedPipe + "\n)\"\n",
		"redir.sh":       "#!/bin/bash\ncat >\"$(" + commentedPipe + "\n)\"\n",
		"prefix.sh":      "#!/bin/bash\nx=$(" + commentedPipe + "\n) cat\n",
		"assign.sh":      "#!/bin/bash\nx=$(" + commentedPipe + "\n)\n",
		"nested-echo.sh": "#!/bin/bash\nx=$(echo \"$(" + commentedPipe + "\n)\")\n",
	}
	assert.Equal(t, []string{"assign.sh:2"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// An exit, or a return in a function, before the pipeline in a list that
// holds it: the pipeline never runs. Outside a function return fails in a
// script that is run, and the pipeline runs.
func TestShellStatusOfPipeTailAfterExit(t *testing.T) {
	files := map[string]string{
		"if-exit.sh":         "#!/bin/bash\nif cat <<A; then :; fi; exit 3; " + commentedPipe + "\nbody\nA\n",
		"return-fn.sh":       "#!/bin/bash\nf() {\ncat <<A; return 3 2>/dev/null; " + commentedPipe + "\nbody\nA\n}\n",
		"return-top.sh":      "#!/bin/bash\ncat <<A; return 3 2>/dev/null; " + commentedPipe + "\nbody\nA\n",
		"echo-exiting.sh":    "#!/bin/bash\ncat <<A >&2; echo exiting; " + commentedPipe + "\nbody\nA\n",
		"echo-exiting-fn.sh": "#!/bin/bash\nf() {\ncat <<A >&2; echo exiting; " + commentedPipe + "\nbody\nA\n}\n",
		"exit-before-or.sh":  "#!/bin/bash\nf() { exit $?; cat <<A || " + commentedPipe + "\nbody\nA\n}\n",
		"exit-plain.sh":      "#!/bin/bash\nexit 3\n" + commentedPipe + "\n",
		"exit-outer.sh":      "#!/bin/bash\nexit\n{ " + commentedPipe + "\n}\n",
		"exit-background.sh": "#!/bin/bash\nexit 3 &\n" + commentedPipe + "\n",
		"exit-in-or.sh":      "#!/bin/bash\ntrue || exit 3\n" + commentedPipe + "\n",
		"exit-echo.sh":       "#!/bin/bash\nexit 3; echo x; " + commentedPipe + "\n",
		"return-echo-fn.sh":  "#!/bin/bash\nf() { return 3; echo; " + commentedPipe + "\n}\n",
	}
	assert.Equal(t, []string{"echo-exiting-fn.sh:3", "echo-exiting.sh:2", "exit-background.sh:3", "exit-in-or.sh:3", "return-top.sh:2"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// The parser reads the body of a heredoc on the line a ( subshell or a case
// opens after the form closes, bash at the next newline: the tree puts the
// body lines in the form and the lines after it in the body. In such a form
// the rule answers as it did before it read the tree, by ranges: the
// expectations are the findings of that rule, not bash's (exit-after.sh is
// one bash reports). In cond-before-form.sh the range of the if condition
// takes the pipeline in, as the heredoc body the parser reads runs past it;
// the tree puts it out of the condition.
func TestShellStatusOfPipeTailHeredocDeferredByParser(t *testing.T) {
	files := map[string]string{
		"deferred.sh":         "#!/bin/bash\ncat <<A; ( echo x\nbody\nA\n" + commentedPipe + "\n)\necho after\n",
		"case.sh":             "#!/bin/bash\ncat <<A; case x in x) echo x\nbody\nA\n" + commentedPipe + "\n;; esac\necho after\n",
		"nested-group.sh":     "#!/bin/bash\ncat <<A; ( echo x\nbody\nA\ncat <<B; " + commentedPipe + "\nother\nB\n)\necho after\n",
		"several-in-group.sh": "#!/bin/bash\ncat <<A; cat <<B && ( true; cat <<-C; x=$(true)&" + commentedPipe + "\na\nA\nb\nB\n\tc\n\tC\n) >/dev/null\necho after\n",
		"nested-function.sh":  "#!/bin/bash\ncat <<A; ( echo x\nbody\nA\nf() { cat <<B; echo x; " + commentedPipe + "\nother\nB\n}\n)\necho after\n",
		"nested-case.sh":      "#!/bin/bash\ncat <<A; case x in x) echo x\nbody\nA\ncat <<B; " + commentedPipe + "\nother\nB\n;; esac\necho after\n",
		"after-form.sh":       "#!/bin/bash\ncat <<A; ( echo x\nA\n); " + commentedPipe + "\necho after\n",
		"exit-after.sh":       "#!/bin/bash\ncat <<A; ( echo x\nbody\nA\n" + commentedPipe + "\n)\nexit\n",
		"last.sh":             "#!/bin/bash\ncat <<A; ( echo x\nbody\nA\n" + commentedPipe + "\n)\n",
		"subst.sh":            "#!/bin/bash\ncat <<A; x=$(echo y\n); " + commentedPipe + "\nbody\nA\nexit\n",
		"exit-in-form.sh":     "#!/bin/bash\ncat <<A; ( echo x\nbody\nA\n" + commentedPipe + "\nexit\n)\nexit\n",
		"exit-in-form-hd.sh":  "#!/bin/bash\ncat <<A; ( echo x\nbody\nA\n" + commentedPipe + "\nexit\n) <<C\nc\nC\n",
		"if-in-form.sh":       "#!/bin/bash\ncat <<A; ( echo x\nbody\nA\nif " + commentedPipe + "\nthen :; fi\n)\necho after\n",
		"if-semi-in-form.sh":  "#!/bin/bash\ncat <<A; ( echo x\nbody\nA\nif curl -fsS u | jq .; then :; fi\n)\necho after\n",
		"if-nl-in-form.sh":    "#!/bin/bash\ncat <<A; ( echo x\nbody\nA\nif curl -fsS u | jq .\nthen :; fi\n)\necho after\n",
		"while-in-form.sh":    "#!/bin/bash\ncat <<A; ( echo x\nbody\nA\nwhile " + commentedPipe + "\ndo break; done\n)\necho after\n",
		"if-and-form.sh":      "#!/bin/bash\ncat <<A && ( echo x\nbody\nA\nif " + commentedPipe + "\nthen :; fi\n)\necho after\n",
		"while-and-form.sh":   "#!/bin/bash\ncat <<A && ( echo x\nbody\nA\nwhile " + commentedPipe + "\ndo break; done\n)\necho after\n",
		"cond-before-form.sh": "#!/bin/bash\nif cat <<A; then :; fi && ( echo x\nbody\nA\n" + commentedPipe + "\n)\nafter\n",
		"test-body.sh":        "#!/bin/bash\ncat <<A; [[ -n o &&\n-n p ]]; " + commentedPipe + "\nA\n-n q ]]; " + commentedPipe + "\n",
	}
	assert.Equal(t, []string{"exit-in-form-hd.sh:5", "exit-in-form.sh:5", "last.sh:5", "subst.sh:3", "test-body.sh:5"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// The delimiter of a heredoc before a ( or a case on its line is the line
// right after the form: the parser reads an empty body there, and bash reads
// the lines the form opens with as the body. The form is the script bash
// does not run, and the rule answers by ranges in it: exit and return there
// are a body line to bash, not a command before the pipeline. Each pipeline
// is the last command bash runs in its script or in f.
func TestShellStatusOfPipeTailHeredocEmptyBodyDeferred(t *testing.T) {
	files := map[string]string{
		"subshell.sh":       "#!/bin/bash\ncat <<exit; ( echo x\nbody\nexit\n" + commentedPipe + "\n)\nexit\n",
		"case.sh":           "#!/bin/bash\ncat <<exit; case x in x) echo x\nbody\nexit\n" + commentedPipe + "\n;; esac\nexit\n",
		"return-fn.sh":      "#!/bin/bash\nf() {\ncat <<return; ( echo x\nbody\nreturn\n" + commentedPipe + "\n)\nreturn\n}\n",
		"nested.sh":         "#!/bin/bash\n( ( cat <<exit; ( echo x\nbody\nexit\n" + commentedPipe + "\n)\nexit\n) )\n",
		"two-docs.sh":       "#!/bin/bash\ncat <<exit <<C; ( echo x\nbody\nexit\nc\nC\n" + commentedPipe + "\n)\nexit\nC\n",
		"in-subst.sh":       "#!/bin/bash\nx=$(cat <<exit; ( echo x\nbody\nexit\n" + commentedPipe + "\n)\nexit\n)\n",
		"dash.sh":           "#!/bin/bash\ncat <<-exit; ( echo x\n\tbody\n\texit\n" + commentedPipe + "\n)\nexit\n",
		"after-one-line.sh": "#!/bin/bash\ncat <<exit; (echo a); ( echo x\nbody\nexit\n" + commentedPipe + "\n)\nexit\n",
		"function.sh":       "#!/bin/bash\ncat <<exit; ( echo x\nbody\nexit\nf() { " + commentedPipe + "\n}\nf\n)\nexit\n",
		"and.sh":            "#!/bin/bash\ncat <<exit && ( echo x\nbody\nexit\n" + commentedPipe + "\n)\nexit\n",
	}
	assert.Equal(t, []string{"after-one-line.sh:5", "and.sh:5", "case.sh:5", "dash.sh:5", "function.sh:5", "in-subst.sh:5", "nested.sh:5", "return-fn.sh:6", "subshell.sh:5", "two-docs.sh:7"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// An (( arithmetic command, the (( of a for or an a=( array that opens on
// the line of a heredoc and closes on a later one leaves the line of the
// body unsure: the rule answers by ranges, as it did before it read the
// tree, and misses each pipeline, though bash runs each as the last command.
func TestShellStatusOfPipeTailHeredocBeforeArithmetic(t *testing.T) {
	files := map[string]string{
		"arith.sh": "#!/bin/bash\ncat <<A; (( 1 +\n2 )); " + commentedPipe + "\nbody\nA\n",
		"for.sh":   "#!/bin/bash\ncat <<A; for (( i=0;\ni<1; i++ )); do :; done; " + commentedPipe + "\nbody\nA\n",
		"array.sh": "#!/bin/bash\ncat <<A; a=( x\nbody\nA\ny ); " + commentedPipe + "\nexit\n",
	}
	assert.Empty(t, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// A form that closes on the line it opens leaves its level before the
// newline: the parser reads the heredoc body where bash does, and the tree
// is the script bash runs.
func TestShellStatusOfPipeTailHeredocBeforeOneLineForm(t *testing.T) {
	files := map[string]string{
		"subshell.sh": "#!/bin/bash\ncat <<A; (echo x); " + commentedPipe + "\nbody\nA\n",
		"case.sh":     "#!/bin/bash\ncat <<A; case x in x) :;; esac; " + commentedPipe + "\nbody\nA\n",
		"arith.sh":    "#!/bin/bash\ncat <<A; (( 1 )); " + commentedPipe + "\nbody\nA\n",
		"test.sh":     "#!/bin/bash\ncat <<A; [[ -n x ]]; " + commentedPipe + "\nbody\nA\n",
		"array.sh":    "#!/bin/bash\ncat <<A; a=(1 2); " + commentedPipe + "\nbody\nA\n",
	}
	assert.Equal(t, []string{"arith.sh:2", "array.sh:2", "case.sh:2", "subshell.sh:2", "test.sh:2"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// A heredoc after the ( or the case on its line: the form runs past the
// line, and the rule answers by ranges from the heredoc to the end of the
// body the parser reads, by the tree after it. The exit before the pipeline
// ends the subshell, and the script returns 3 whatever jq returns.
func TestShellStatusOfPipeTailHeredocInsideForm(t *testing.T) {
	files := map[string]string{
		"subshell.sh": "#!/bin/bash\n( cat <<A\nbody\nA\nexit 3\n" + commentedPipe + "\n)\n",
		"case.sh":     "#!/bin/bash\ncase x in x) cat <<A\nbody\nA\nexit 3\n" + commentedPipe + "\n;; esac\n",
	}
	assert.Empty(t, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// In a CRLF script the delimiter line of a heredoc ends in a CR, and bash
// does not end the heredoc there: the rest of the script is its body, and
// the pipeline before it is the last command. The rule reads the tree of the
// script with each CR made a character of a word, as bash reads it, and a
// body without a delimiter is one it does not read in turn: it answers by
// ranges, as it did before it read the tree, and misses the pipeline.
func TestShellStatusOfPipeTailHeredocCRLF(t *testing.T) {
	assert.Empty(t, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
		"crlf.sh": "#!/bin/bash\r\nx=$(cat <<Y\r\ny\r\nY\r\n) & cat <<A; " + commentedPipe + "\r\nbody\r\nA\r\necho after\r\n",
	}))
}

// A { group that opens on the line of a heredoc and closes on a later one
// leaves the line of the body unsure: the rule answers by ranges, as it did
// before it read the tree, and misses first.sh, semi.sh and fn.sh. In
// inner.sh the pipeline follows the body, and the tree answers. Each
// pipeline is the last command of the script or of f.
func TestShellStatusOfPipeTailHeredocBeforeBlock(t *testing.T) {
	files := map[string]string{
		"first.sh": "#!/bin/bash\ncat <<A; { " + commentedPipe + "\nbody\nA\n}\n",
		"semi.sh":  "#!/bin/bash\ncat <<A; { echo o; " + commentedPipe + "\nbody\nA\n}\n",
		"fn.sh":    "#!/bin/bash\nf() {\ncat <<A; { echo o; " + commentedPipe + "\nbody\nA\n}\n}\n",
		"inner.sh": "#!/bin/bash\ncat <<A; { echo o\nbody\nA\n" + commentedPipe + "\n}\n",
	}
	assert.Equal(t, []string{"inner.sh:5"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// A quote that runs past the line of a heredoc, or a backslash at the end
// of the line, a comment's too, leaves the line of the body unsure: the rule
// answers by ranges, as it did before it read the tree. They report
// comment-backslash.sh and miss let-quote.sh and backslash.sh. In
// let-after.sh the pipeline follows the body, and the tree answers. Each
// pipeline is the last command of the script.
func TestShellStatusOfPipeTailHeredocLineRunsOn(t *testing.T) {
	files := map[string]string{
		"let-quote.sh":         "#!/bin/bash\ncat <<A; let \"x = 1 +\n2\"; " + commentedPipe + "\nbody\nA\n",
		"let-after.sh":         "#!/bin/bash\ncat <<A; let \"x = 1 +\n2\"\nbody\nA\n" + commentedPipe + "\n",
		"backslash.sh":         "#!/bin/bash\ncat <<A; let x=1 \\\ny=2; " + commentedPipe + "\nbody\nA\n",
		"comment-backslash.sh": "#!/bin/bash\ncat <<A; " + commentedPipe + " \\\nbody\nA\n",
	}
	assert.Equal(t, []string{"comment-backslash.sh:2", "let-after.sh:6"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// A word that runs past the line of a heredoc, by a substitution, a quote,
// an expansion, an extended glob or a group of a regex in it, or an (( that
// does, leaves the line of the body unsure, wherever on the line it stands:
// the rule answers by ranges, as it did before it read the tree, and misses
// each pipeline, though bash runs each as the last command.
func TestShellStatusOfPipeTailHeredocLineRunsOnInParts(t *testing.T) {
	files := map[string]string{
		"cmdsubst.sh":     "#!/bin/bash\ncat <<A; x=$(echo\n); " + commentedPipe + "\nbody\nA\n",
		"procsubst.sh":    "#!/bin/bash\ncat <<A; cat <(echo\n); " + commentedPipe + "\nbody\nA\n",
		"arith.sh":        "#!/bin/bash\ncat <<A; x=$((1+\n2)); " + commentedPipe + "\nbody\nA\n",
		"param.sh":        "#!/bin/bash\ncat <<A; x=${y:-\n}; " + commentedPipe + "\nbody\nA\n",
		"double.sh":       "#!/bin/bash\ncat <<A; x=\"\n\"; " + commentedPipe + "\nbody\nA\n",
		"single.sh":       "#!/bin/bash\ncat <<A; x='\n'; " + commentedPipe + "\nbody\nA\n",
		"arithcmd.sh":     "#!/bin/bash\ncat <<A; ((1+\n2)); " + commentedPipe + "\nbody\nA\n",
		"adjacent.sh":     "#!/bin/bash\ncat <<A $(echo\n)$(echo\n); " + commentedPipe + "\nbody\nA\n",
		"redir-before.sh": "#!/bin/bash\ncat >/dev/null\"x\" <<A \"$(echo\n)\"; " + commentedPipe + "\nbody\nA\n",
		"redir-one.sh":    "#!/bin/bash\ncat 2>\"x\" <<A $(echo\n); " + commentedPipe + "\nbody\nA\n",
		"redirs-first.sh": "#!/bin/bash\n>/dev/null 2>/dev/null 3>/dev/null cat <<A \"$(echo\n)\"; " + commentedPipe + "\nbody\nA\n",
		"extglob.sh":      "#!/bin/bash\ncat <<A; [[ x == @(a|\nb) ]]; " + commentedPipe + "\nbody\nA\n",
		"regex.sh":        "#!/bin/bash\ncat <<A; [[ x =~ (a|\nb) ]]; " + commentedPipe + "\nbody\nA\n",
	}
	assert.Empty(t, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// A heredoc without a delimiter, at the end of the script or after a body
// that runs to the end, is one the rule does not read in turn: it answers by
// ranges, as it did before it read the tree. They report at-end.sh, where
// exit comes before the pipeline, and miss two-at-end.sh, where the pipeline
// is the last command. After the delimiter of a body by a ( that runs past
// its line the tree answers: in after-close.sh the pipeline after exit does
// not run.
func TestShellStatusOfPipeTailHeredocBodyOnBashLine(t *testing.T) {
	files := map[string]string{
		"at-end.sh":      "#!/bin/bash\nexit 3; cat <<A; " + commentedPipe + "\n",
		"two-at-end.sh":  "#!/bin/bash\ncat <<A <<B; " + commentedPipe + "\nbody\n",
		"after-close.sh": "#!/bin/bash\ncat <<A; ( :\nA\n)\nA\nexit 3\n" + commentedPipe + "\n",
	}
	assert.Equal(t, []string{"at-end.sh:2"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// At the newline of a line bash reads first the heredocs of a substitution
// that closes on it, then the ones around it; the parser reads them in the
// order of the operators, so the bodies it reads after the first one are
// not bash's, and the rule answers by ranges. Bash runs the echo after the
// pipeline, the parser reads it as a body. In later.sh the substitution
// after the operator of A does not hold it: A is read after B all the same.
func TestShellStatusOfPipeTailHeredocInOneLineSubstitution(t *testing.T) {
	files := map[string]string{
		"after.sh":  "#!/bin/bash\ncat <<A; curl -fsS u | jq . \"$(cat <<B)\" # c\nb\nB\na\nA\necho done\nB\n",
		"around.sh": "#!/bin/bash\ncat \"$(cat <<B)\" <<A \"$(cat <<C)\"; " + commentedPipe + "\nb\nB\nc\nC\na\nA\necho done\nC\n",
		"later.sh":  "#!/bin/bash\ncat <<A \"$(echo)\"; cat \"$(cat <<B)\"; " + commentedPipe + "\nb\nB\na\nA\necho done\nB\n",
		"proc.sh":   "#!/bin/bash\ncat <<A; curl -fsS u | jq . <(cat <<B) # c\nb\nB\na\nA\necho done\nB\n",
		"inner.sh":  "#!/bin/bash\ncat <<A \"$(echo \"$(echo)\" <<B)\"; " + commentedPipe + "\nb\nB\na\nA\necho done\nB\n",
	}
	assert.Empty(t, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// A newline in [[ ends the line of a heredoc for bash: with the delimiter !
// bash reads an empty body and then the rest of the test, the parser reads
// the ! as a part of the test and no body after it. There the rule answers
// by ranges, which do not know that the pipeline after exit does not run.
func TestShellStatusOfPipeTailHeredocBeforeTestClause(t *testing.T) {
	files := map[string]string{
		"at-end.sh": "#!/bin/bash\nexit 3; cat <<'!'; [[ x &&\n!\ny ]]; " + commentedPipe + "\n",
	}
	assert.Equal(t, []string{"at-end.sh:4"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// A heredoc in a substitution that runs past the line of another heredoc:
// the rule answers by ranges, as it did before it read the tree, and reports
// the pipeline, though it is the last command of the substitution, whose
// status the argument loses.
func TestShellStatusOfPipeTailHeredocInSubstitutionPastItsLine(t *testing.T) {
	files := map[string]string{
		"in-subst.sh": "#!/bin/bash\ncat <<A \"$(cat <<B\nb\nB\n" + commentedPipe + "\n)\"\nbody\nA\n",
	}
	assert.Equal(t, []string{"in-subst.sh:5"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// A heredoc on the line a quote closes on, which runs on from the line of
// another heredoc: the rule answers by ranges, as it did before it read the
// tree, and misses last.sh and body.sh. The pipeline is the last command
// where the echo is a body, and not where it follows the bodies or exit
// comes before it.
func TestShellStatusOfPipeTailHeredocOnLineAWordRunsOnTo(t *testing.T) {
	files := map[string]string{
		"last.sh": "#!/bin/bash\ncat <<A; echo \"x\ny\"; cat <<Z; " + commentedPipe + "\nabody\nA\nzbody\nZ\n",
		"body.sh": "#!/bin/bash\ncat <<A; echo \"x\ny\"; cat <<Z; " + commentedPipe + "\nabody\nA\necho done\nZ\n",
		"tail.sh": "#!/bin/bash\ncat <<A; echo \"x\ny\"; cat <<Z; " + commentedPipe + "\nabody\nA\nzbody\nZ\necho done\n",
		"exit.sh": "#!/bin/bash\ncat <<A; echo \"x\ny\"; exit 3; cat <<Z; " + commentedPipe + "\nabody\nA\nzbody\nZ\n",
	}
	assert.Empty(t, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// A heredoc before a substitution that runs past its line, with a heredoc
// inside or a quote that closes on the next line: the parser reads the first
// body after the substitution, as bash does, and ends none, so the pipeline
// is a body.
func TestShellStatusOfPipeTailHeredocBodyAfterASubstitution(t *testing.T) {
	files := map[string]string{
		"inner-heredoc.sh": "#!/bin/bash\ncat <<A; x=$(cat <<B\na\nA\nb\nB\n)\n" + commentedPipe + "\n",
		"inner-quote.sh":   "#!/bin/bash\ncat <<A; x=$(echo \"\n\"\na\nA\n)\n" + commentedPipe + "\n",
	}
	assert.Empty(t, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// A heredoc before a block that runs past its line, with a heredoc inside
// after it or a quote inside that closes on the next line: the parser ends
// the body inside the block, before the block ends. The range runs past the
// block to the end of the script, whatever starts after the first operator,
// and the rule answers by ranges: it reports the pipeline after exit, as it
// did before it read the tree, though bash does not run it.
func TestShellStatusOfPipeTailHeredocBeforeABlockOverItsLine(t *testing.T) {
	files := map[string]string{
		"inner-heredoc.sh": "#!/bin/bash\ncat <<A; { cat <<B\na\nA\nb\nB\n}\nexit 3; " + commentedPipe + "\n",
		"inner-quote.sh":   "#!/bin/bash\ncat <<A; { echo \"\n\"\na\nA\n}\nexit 3; " + commentedPipe + "\n",
	}
	assert.Equal(t, []string{"inner-heredoc.sh:8", "inner-quote.sh:7"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// Heredocs on one line, each before a ( subshell that the next one opens in,
// or all before as many subshells: the parser reads every body later than
// bash does, and each heredoc gives one range. Heredocs on one line before a
// chain of quotes, each closing on the line the next opens on: the first
// quote runs past the line, and the heredocs give one range. Eight times the
// forms take about the time of eight runs on the small script; a range for
// each heredoc and subshell, or a walk over the chain for each heredoc,
// would take the ratio toward the scale.
func TestShellStatusOfPipeTailManyDeferredHeredocsOnALine(t *testing.T) {
	const forms, scale, samples, limit = 1000, 8, 3, 3.0
	nestline := func(count int) map[string]string {
		return map[string]string{"nestline.sh": "#!/bin/bash\n" + strings.Repeat("( cat <<A; ", count) + commentedPipe + "\n" + strings.Repeat("A\n)\n", count)}
	}
	nest := func(count int) map[string]string {
		var src strings.Builder
		src.WriteString("#!/bin/bash\ncat")
		for i := range count {
			fmt.Fprintf(&src, " <<E%d", i)
		}
		src.WriteString("; " + strings.Repeat("( ", count) + "echo x\n" + strings.Repeat(")\n", count))
		for i := range count {
			fmt.Fprintf(&src, "E%d\n", i)
		}
		src.WriteString(commentedPipe + "\n")
		return map[string]string{"nest.sh": src.String()}
	}
	chain := func(count int) map[string]string {
		var src strings.Builder
		src.WriteString("#!/bin/bash\ncat" + strings.Repeat(" <<A", count) + " \"x")
		for i := range count {
			fmt.Fprintf(&src, "\ny%d\" \"z", i)
		}
		src.WriteString("\"; " + commentedPipe + "\n" + strings.Repeat("A\n", count))
		return map[string]string{"chain.sh": src.String()}
	}
	for name, filesAt := range map[string]func(int) map[string]string{"nestline": nestline, "nest": nest, "chain": chain} {
		t.Run(name, func(t *testing.T) {
			findings := len(patterntest.ShellFindings(t, "shell-status-of-pipe-tail", filesAt(forms)))
			growth := pipeTailGrowth(t, filesAt(forms), filesAt(scale*forms), scale, samples, findings, findings)
			assert.Less(t, growth, limit, "%s growth at scale %d", name, scale)
		})
	}
}

// Functions with a heredoc before a commented pipeline on its line, and a
// return, an echo or an if and an exit between: each pipeline climbs the
// tree from itself, so twice the functions take twice the time of two runs
// on half of them. A climb over the whole script for each pipeline takes
// the ratio toward the scale. One sample: each side runs for more than half
// a second.
func TestShellStatusOfPipeTailManyHeredocForms(t *testing.T) {
	const forms, scale, samples, limit = 8000, 2, 1, 1.5
	filesAt := func(count int) (map[string]string, int) {
		var src strings.Builder
		src.WriteString("#!/bin/bash\n")
		findings := 0
		for i := range count {
			switch i % 3 {
			case 0:
				fmt.Fprintf(&src, "f%d() {\ncat <<A; return 1; curl -fsS u%d | jq . # c\nbody\nA\n}\n", i, i)
			case 1:
				fmt.Fprintf(&src, "f%d() {\ncat <<A >&2; echo exiting; curl -fsS u%d | jq . # c\nbody\nA\n}\n", i, i)
				findings++
			default:
				fmt.Fprintf(&src, "f%d() {\nif cat <<A; then :; fi; exit 3; curl -fsS u%d | jq . # c\nbody\nA\n}\n", i, i)
			}
		}
		return map[string]string{"many.sh": src.String()}, findings
	}
	small, smallFindings := filesAt(forms)
	large, largeFindings := filesAt(scale * forms)
	growth := pipeTailGrowth(t, small, large, scale, samples, smallFindings, largeFindings)
	assert.Less(t, growth, limit, "heredoc form growth at scale %d", scale)
}

// Lines of the file where bash may read a heredoc body otherwise than the
// parser reads the text of the unit: a line the unit joins with the next one
// by a &&, a || or a | at its end, or by a backslash at the end of a
// comment; a line a |& carries on, which the unit does not join; a word of
// let that the parser carries past the line and bash ends there; a line of
// a quoted body that ends in a backslash, which the unit joins with the
// delimiter; a body line that is the delimiter, which the unit joins with
// the next one. The rule answers there by ranges, as it did before it read
// the tree. Where the parser ends the body in a word that runs on from the
// line, bash reads it after the word (param-idx.sh), and the rule answers by
// ranges to the end of the script. Bash does not run any of the pipelines
// as the last command: each is a body, a command runs after it, or the
// script fails before it.
func TestShellStatusOfPipeTailHeredocUnsureLine(t *testing.T) {
	files := map[string]string{
		"and-then.sh":   "#!/bin/bash\ncat <<A; true &&\ntrue; cat <<B; " + commentedPipe + "\nabody\nA\nbbody\nB\n",
		"and-body.sh":   "#!/bin/bash\ncat <<A; true &&\ntrue; cat <<B; " + commentedPipe + "\na\nA\ntrue\nB\n",
		"or.sh":         "#!/bin/bash\ncat <<A; false ||\ntrue; cat <<B; " + commentedPipe + "\na\nA\nb\nB\n",
		"pipe.sh":       "#!/bin/bash\ncat <<A; true |\ncat; cat <<B; " + commentedPipe + "\na\nA\ncat\nB\n",
		"comment-bs.sh": "#!/bin/bash\ncat <<A; " + commentedPipe + " \\\nA\necho done\nA\n",
		"let-index.sh":  "#!/bin/bash\ncat <<A; let a[1+\n2]=3; " + commentedPipe + "\nbody\nA\n",
		"let-index2.sh": "#!/bin/bash\ncat <<A; let a[1+\n2]=3; cat <<B; " + commentedPipe + "\na\nA\nb\nB\n",
		"single-bs.sh":  "#!/bin/bash\ncat <<'A'; " + commentedPipe + "\nx \\\nA\necho done\nA\n",
		"escaped-bs.sh": "#!/bin/bash\ncat <<\\A; " + commentedPipe + "\nx \\\nA\necho done\nA\n",
		"dash-quote.sh": "#!/bin/bash\ncat <<-'A'; " + commentedPipe + "\n\tx \\\n\tA\necho done\nA\n",
		"pipe-amp.sh":   "#!/bin/bash\ncat <<A; true |&\ncat; cat <<B; " + commentedPipe + "\na\nA\ncat\nB\n",
		"pipe-delim.sh": "#!/bin/bash\ncat <<A <<'x|'; " + commentedPipe + "\na\nA\nx|\necho done\nx|\n",
		"dash-tab.sh":   "#!/bin/bash\ncat <<-'A'; " + commentedPipe + "\n\tx \\\n\tA\necho done\n\tA\n",
		"bs-close.sh":   "#!/bin/bash\ncat <<'A'; " + commentedPipe + "\nx \\\nA\nA\n",
		"param-idx.sh":  "#!/bin/bash\ncat <<A; v=${a[1+\nbody\nA\n2]}; cat <<B; " + commentedPipe + "\nb\nB\n",
	}
	assert.Empty(t, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// The rule tells bash's order of bodies only from the order of the
// operators: with a heredoc in a substitution next to others, or with a
// quote that runs on from the line, it answers by ranges, which miss these
// pipelines, though bash runs each as the last command. Two heredocs, the
// first with an empty body, are read in turn from the next line, and the
// tree answers.
func TestShellStatusOfPipeTailHeredocBodiesInTurn(t *testing.T) {
	files := map[string]string{
		"nested.sh": "#!/bin/bash\necho \"$(echo \"$(cat <<X)\"; cat <<Y)\"; cat <<Z; " + commentedPipe + "\nx\nX\ny\nY\nz\nZ\n",
		"quote.sh":  "#!/bin/bash\ncat <<A <<'B'; echo \"x\ny\"; " + commentedPipe + "\na\nA\nb\nB\n",
		"empty.sh":  "#!/bin/bash\ncat <<A <<B; " + commentedPipe + "\nA\nb\nB\n",
		"inner.sh":  "#!/bin/bash\ncat <<A \"$(echo \"$(echo)\" <<B)\"; " + commentedPipe + "\na\nA\nb\nB\n",
	}
	assert.Equal(t, []string{"empty.sh:2"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// Lines whose bodies the rule reads in turn, and the tree answers: a heredoc
// in a list, a lone heredoc in a substitution, heredocs next to a
// substitution that holds none, two heredocs with one delimiter, a | at the
// end of the comment of the line, a body line that is the delimiter after a
// tab bash keeps for <<, or after a space it keeps for <<-, a body line
// ending in a backslash with a quoted delimiter, which bash does not join.
// The pipeline after exit does not run, and each other one is the last
// command of the script.
func TestShellStatusOfPipeTailHeredocSureLine(t *testing.T) {
	files := map[string]string{
		"and-exit.sh":       "#!/bin/bash\ntrue && cat <<A; exit 3; " + commentedPipe + "\nbody\nA\n",
		"and-first-exit.sh": "#!/bin/bash\ncat <<A && true; exit 3; " + commentedPipe + "\nbody\nA\n",
		"subst-exit.sh":     "#!/bin/bash\necho \"$(cat <<A)\"; exit 3; " + commentedPipe + "\nbody\nA\n",
		"after-subst.sh":    "#!/bin/bash\ncat $(echo)<<A <<B; " + commentedPipe + "\na\nA\nb\nB\n",
		"subst-between.sh":  "#!/bin/bash\ncat <<A \"$(echo)\" <<B; " + commentedPipe + "\na\nA\nb\nB\n",
		"same-delim.sh":     "#!/bin/bash\ncat <<A <<A; " + commentedPipe + "\na\nA\nb\nA\n",
		"comment-pipe.sh":   "#!/bin/bash\ncat <<A; " + commentedPipe + " |\nbody\nA\n",
		"tab-body.sh":       "#!/bin/bash\ncat <<A <<B; " + commentedPipe + "\n\tA\nA\nb\nB\n",
		"dash-space.sh":     "#!/bin/bash\ncat <<-A <<B; " + commentedPipe + "\n A\nA\nb\nB\n",
		"first-exit.sh":     "#!/bin/bash\ncat <<A; exit 3; " + commentedPipe + "\nbody\nA\nexit\n",
		"squote-bs.sh":      "#!/bin/bash\ncat <<'A'; " + commentedPipe + "\nx\\\n\nA\n",
		"dquote-bs.sh":      "#!/bin/bash\ncat <<\"A\"; " + commentedPipe + "\nx\\\n\nA\n",
		"escape-bs.sh":      "#!/bin/bash\ncat <<\\A; " + commentedPipe + "\nx\\\n\nA\n",
	}
	assert.Equal(t, []string{"after-subst.sh:2", "comment-pipe.sh:2", "dash-space.sh:2", "dquote-bs.sh:2", "escape-bs.sh:2", "same-delim.sh:2", "squote-bs.sh:2", "subst-between.sh:2", "tab-body.sh:2"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// A heredoc on a line the unit joins with the line before, or one whose
// delimiter the parser reads on a line the unit joins with the next: the
// rule does not read the bodies in turn and answers by ranges, as it did
// before it read the tree. It misses both pipelines, though bash runs each
// as the last command.
func TestShellStatusOfPipeTailHeredocJoinedLine(t *testing.T) {
	files := map[string]string{
		"joined-op.sh":    "#!/bin/bash\necho \\\n<<A cat; " + commentedPipe + "\nbody\nA\n",
		"joined-delim.sh": "#!/bin/bash\ncat <<'A B'; " + commentedPipe + "\nx\nA\\\nB\n",
	}
	assert.Empty(t, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// Bodies bash reads otherwise than their lines of the file before it matches
// them with the delimiter: in a body with an unquoted delimiter a line that
// ends in a backslash is joined with the next one, so A\ and a blank line end
// the body; a $'…' delimiter is the text its escapes give. The parser reads
// on to the later A, so the rule does not read these bodies in turn and
// answers by ranges, as it did before it read the tree. Bash does not run
// the pipeline as the last command in any of them. A $"…" delimiter is not
// read in turn either, nor an unquoted one with a line ending in a backslash
// where bash ends the body where the parser does: the rule misses ansi-dq.sh
// and bs-joined.sh, though bash runs each pipeline as the last command.
func TestShellStatusOfPipeTailHeredocBodyBashReadsOtherwise(t *testing.T) {
	files := map[string]string{
		"bs-empty.sh":             "#!/bin/bash\ncat <<A; " + commentedPipe + "\nA\\\n\necho after\nA\n",
		"bs-empty-fn.sh":          "#!/bin/bash\nf() {\ncat <<A; " + commentedPipe + "\nA\\\n\necho after\nA\n}\nf\nexit $?\n",
		"bs-empty-insubst.sh":     "#!/bin/bash\nx=$(\ncat <<A; " + commentedPipe + "\nA\\\n\necho after\nA\n)\n",
		"bs-empty-substs.sh":      "#!/bin/bash\ncat << A \"$(echo s)\" `echo b`; " + commentedPipe + "\nA\\\n\necho after\nA\n",
		"bs-empty-after-quote.sh": "#!/bin/bash\necho \"x\ny\" <<A; " + commentedPipe + "\nA\\\n\necho after\nA\n",
		"ansi-tab.sh":             "#!/bin/bash\ncat <<$'A\\tB'; " + commentedPipe + "\nx\nA\tB\necho after\nA\\tB\n",
		"ansi-quote.sh":           "#!/bin/bash\ncat <<$'A\\''; " + commentedPipe + "\nx\nA'\necho after\nA\\'\n",
		"dash-ansi-quote.sh":      "#!/bin/bash\ncat <<-$'A\\''; " + commentedPipe + "\nx\n\tA'\necho after\n\tA\\'\n",
		"ansi-dq.sh":              "#!/bin/bash\ncat <<$\"A\"; " + commentedPipe + "\nx\n$A\necho after\nA\n",
		"bs-joined.sh":            "#!/bin/bash\ncat <<A; " + commentedPipe + "\nx\\\n\nA\n",
	}
	assert.Empty(t, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}
