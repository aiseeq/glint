package shellrules

import "testing"

// sudo takes a word with = for an assignment only if it starts with neither
// / nor =, quoted or not: such a word is the command sudo runs.
func TestShellWrapperSudoEnvarStart(t *testing.T) {
	shellWanted(t, "shell-failure-fallback-value", "wrap.sh", `#!/bin/bash
a=$(sudo "/opt/x=1" curl -s http://x || echo 0)
b=$(sudo '/opt/x=1' curl -s http://x || echo 0)
c=$(sudo =x curl -s http://x || echo 0)
d=$(sudo "=x" curl -s http://x || echo 0)
e=$(sudo "FOO=1" curl -s http://x || echo 0) # want
f=$(sudo FOO==x curl -s http://x || echo 0) # want
echo "$a $b $c $d $e $f"
`)
	shellWanted(t, "shell-status-of-pipe-tail", "cap.sh", `#!/bin/bash
out=$(sudo =x git log | sort); [ -z "$out" ] && echo clean
out=$(sudo "/x=1" git log | sort); [ -z "$out" ] && echo clean
out=$(sudo A=1 git log | sort); [ -z "$out" ] && echo clean # want
`)
	shellWanted(t, "shell-pipeline-or-true-hides-producer", "pt.sh", `#!/bin/bash
set -o pipefail
sudo =x grep x /f | grep -q y || true # want
sudo "/x=1" grep x /f | grep -q y || true # want
`)
}
