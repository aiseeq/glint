package shellrules

import "testing"

// env and sudo take any word with = as an assignment, quoted or with a name
// shell would not accept; env takes assignments after its options and its --,
// and the first word after them is the command, even --.
func TestShellWrapperEnvAssignments(t *testing.T) {
	shellWanted(t, "shell-failure-fallback-value", "wrap.sh", `#!/bin/bash
a=$(env 'FOO=1' curl -s http://x || echo 0) # want
b=$(env FOO-BAR=1 curl -s http://x || echo 0) # want
c=$(env "PATH=/opt/bin:$PATH" curl -s http://x || echo 0) # want
d=$(env A=1 'B=2' ssh h true || echo 0) # want
e=$(timeout 5 env "LANG=C" psql -c 'select 1' || echo 0) # want
f=$(env -- FOO=1 curl -s http://x || echo 0) # want
g=$(env -iu HOME curl -s http://x || echo 0) # want
h=$(timeout 5 env FOO=1 -- curl -s http://x || echo 0)
i=$(sudo 'MSG=a b' curl -s http://x || echo 0) # want
echo "$a $b $c $d $e $f $g $h $i"
`)
	shellWanted(t, "shell-status-of-pipe-tail", "cap.sh", `#!/bin/bash
out=$(env FOO-BAR=1 git log | sort); [ -z "$out" ] && echo clean # want
out=$(env "GIT_DIR=/x" git log | sort); [ -z "$out" ] && echo clean # want
out=$(env 'A=1' git log | sort); [ -z "$out" ] && echo clean # want
out=$(sudo "FOO=$X" git log | sort); [ -z "$out" ] && echo clean # want
`)
	shellWanted(t, "shell-pipeline-or-true-hides-producer", "pt.sh", `#!/bin/bash
set -o pipefail
docker ps | env 'A=1' grep -q web || true # want
docker ps | env FOO-BAR=1 grep -q web || true # want
docker ps | env "LC_ALL=C" grep -q web || true # want
`)
}
