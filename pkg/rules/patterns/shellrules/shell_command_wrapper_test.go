package shellrules

import "testing"

// A wrapper runs the command after it: timeout, nice, sudo and env lead to
// the command whose failure counts. command -v and command -V only look the
// name up and run nothing, so a fallback after them hides no failed run.
func TestShellFailureFallbackValueThroughWrapper(t *testing.T) {
	shellWanted(t, "shell-failure-fallback-value", "wrap.sh", `#!/bin/bash
x=$(timeout 5 curl -s http://x || echo 0) # want
p=$(command -v curl || echo 0)
q=$(command -V ssh || echo 0)
r=$(command -pv curl || echo 0)
echo "$x $p $q $r"
`)
}

func TestShellPipelineOrTrueThroughWrapper(t *testing.T) {
	shellWanted(t, "shell-pipeline-or-true-hides-producer", "wrap.sh", `#!/bin/bash
set -o pipefail
docker ps | timeout 5 grep web || true # want
`)
}

// timeout takes a duration with a unit (30s, 1m), and -p is
// --preserve-status, which takes no value; sudo --user takes the next word.
func TestShellWrapperSkipDurationsAndLongOptions(t *testing.T) {
	shellWanted(t, "shell-failure-fallback-value", "wrap.sh", `#!/bin/bash
a=$(timeout 30s curl -s http://x || echo 0) # want
b=$(timeout 1.5m ssh h uptime || echo 0) # want
c=$(timeout -p -s KILL 5 curl -s http://x || echo 0) # want
d=$(sudo --user root curl -s http://x || echo 0) # want
e=$(sudo --user=root curl -s http://x || echo 0) # want
echo "$a $b $c $d $e"
`)
	shellWanted(t, "shell-status-of-pipe-tail", "cap.sh", `#!/bin/bash
out=$(timeout 30s git log | sort); [ -z "$out" ] && echo clean # want
`)
}
