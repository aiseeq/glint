package shellrules

import "testing"

// sudo takes assignments between its options and before the command, but
// after -- the first word is the command, even if it looks like an
// assignment. An assignment may hold a substitution or a quoted space. timeout
// takes one duration and nice none before the command: a word after them is
// the command itself.
func TestShellWrapperArgumentsAfterEndAndAssignments(t *testing.T) {
	shellWanted(t, "shell-failure-fallback-value", "wrap.sh", `#!/bin/bash
a=$(sudo -- FOO=1 curl -s http://x || echo 0)
b=$(sudo FOO="a b" curl -s http://x || echo 0) # want
c=$(env MSG="a b" curl -s http://x || echo 0) # want
d=$(sudo FOO=1 -u root curl -s http://x || echo 0) # want
e=$(nice 10 curl -s http://x || echo 0)
f=$(timeout 5 -- curl -s http://x || echo 0)
g=$(timeout -kp 2 5 curl -s http://x || echo 0)
h=$(sudo -u root -- curl -s http://x || echo 0) # want
echo "$a $b $c $d $e $f $g $h"
`)
	shellWanted(t, "shell-status-of-pipe-tail", "cap.sh", `#!/bin/bash
out=$(sudo -- FOO=1 git log | sort); [ -z "$out" ] && echo clean
out=$(sudo FOO="$X" git log | sort); [ -z "$out" ] && echo clean # want
out=$(sudo HTTPS_PROXY=$P git log | sort); [ -z "$out" ] && echo clean # want
out=$(env HTTPS_PROXY="$P" git log | sort); [ -z "$out" ] && echo clean # want
out=$(nice 10 git log | sort); [ -z "$out" ] && echo clean
out=$(timeout 5 -- git log | sort); [ -z "$out" ] && echo clean
`)
}
