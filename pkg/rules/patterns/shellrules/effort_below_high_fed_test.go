package shellrules

import "testing"

// A variable of any name that a launch takes for its effort (--effort "$X",
// --effort=$X, codex -c model_reasoning_effort=$X) holds an effort: its low
// value or default is a setting, and so is a low word of a for loop over it.
// The same variable passed to another flag or within another expansion
// (${X:+high}), or a loop over levels that runs no model, sets nothing.
func TestEffortBelowHighVariableFedToTheEffort(t *testing.T) {
	shellWanted(t, "effort-below-high", "fed.sh", `#!/bin/bash
X=${X:-minimal} # want
LEVEL=low # want
REASONING=${REASONING:-low} # want
MODE=${MODE:-low}
DEPTH=${DEPTH:-high}
SPEED=low
claude -p --effort "$X" "$p"
claude -p --effort="$LEVEL" "$p"
codex exec -c "model_reasoning_effort=$REASONING" "$p"
claude -p --effort "$DEPTH" "$p"
./run.sh --mode "$MODE"
claude -p --effort "${SPEED}x" "$p"
for E in low high; do claude -p --effort "$E" "$p"; done # want
for F in high max; do claude -p --effort "$F" "$p"; done
for G in low high; do echo "$G"; done
TAG=low
claude -p --tag "$TAG" "$p"
ALT=low
claude -p --effort "${ALT:+high}" "$p"
`)
}

// The launch that takes the variable may come before the assignment and in
// another function of the file.
func TestEffortBelowHighVariableFedInAnotherFunction(t *testing.T) {
	shellWanted(t, "effort-below-high", "split.sh", `#!/bin/bash
judge() {
  claude -p --effort "$LEVEL" "$1"
}
main() {
  LEVEL=medium # want
  judge "$p"
}
`)
}
