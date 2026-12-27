package shellrules

import (
	"fmt"
	"testing"

	"github.com/aiseeq/akit/v2/shellcmd"
)

// A word with a command substitution, $(...) or backquotes, is one word even
// with blanks inside, so env NAME=$(id -u) curl runs curl. A -- that is the
// value of a sudo option does not end its options, but sudo, like its
// parse_args.c, takes no VAR=value after a word -- and runs that word.
func TestShellWrapperSubstitutionWords(t *testing.T) {
	for _, words := range [][]string{{"sudo", "--", "FOO=1", "curl"}, {"sudo", "--", "-n", "curl"}} {
		next, via := shellcmd.Unwrap(words)
		if next != 2 || len(via) != 1 || via[0] != "sudo" {
			t.Errorf("shellcmd.Unwrap(%q) = (%d, %q), want (2, [sudo])", words, next, via)
		}
	}
	shellWanted(t, "shell-failure-fallback-value", "wrap.sh", `#!/bin/bash
a=$(env UID_=$(id -u) curl -s http://x || echo 0) # want
b=$(env H=$(hostname -s) ssh h true || echo 0) # want
c=$(sudo -u root env HOME=$(mktemp -d) curl -s http://x || echo 0) # want
d=$(env A=`+"`id -u`"+` curl -s http://x || echo 0) # want
e=$(env A="$(id -u) x" curl -s http://x || echo 0) # want
f=$(env A=${B:-x y} curl -s http://x || echo 0) # want
g=$(sudo -u -- FOO=1 curl -s http://x || echo 0)
h=$(sudo -u root -- FOO=1 curl -s http://x || echo 0)
i=$(sudo -u -- curl -s http://x || echo 0) # want
j=$(sudo -u -- -n curl -s http://x || echo 0) # want
k=$(sudo -u -- -- curl -s http://x || echo 0) # want
l=$(sudo -u -- -E FOO=1 curl -s http://x || echo 0) # want
m=$(sudo -g -- -u root FOO=1 curl -s http://x || echo 0) # want
n=$(sudo -u "--" FOO=1 curl -s http://x || echo 0)
o=$(sudo -u '--' FOO=1 curl -s http://x || echo 0)
q=$(sudo -u \-- FOO=1 curl -s http://x || echo 0)
r=$(sudo "--" curl -s http://x || echo 0) # want
s=$(sudo -u "-$U" FOO=1 curl -s http://x || echo 0) # want
u=$(sudo -u '\--' FOO=1 curl -s http://x || echo 0) # want
v=$(sudo -u "'--'" FOO=1 curl -s http://x || echo 0) # want
w=$(sudo "\--" curl -s http://x || echo 0)
x=$(sudo -u $'--' FOO=1 curl -s http://x || echo 0)
y=$(sudo $'--' curl -s http://x || echo 0) # want
z1=$(sudo -x=1 curl -s http://x || echo 0)
z2=$(sudo "-x=1" curl -s http://x || echo 0)
z3=$(sudo -nx curl -s http://x || echo 0)
z4=$(sudo -nE curl -s http://x || echo 0) # want
echo "$a $b $c $d $e $f $g $h $i $j $k $l $m $n $o $q $r $s $u $v $w $x $y $z1 $z2 $z3 $z4"
`)
	shellWanted(t, "shell-pipeline-or-true-hides-producer", "pt.sh", `#!/bin/bash
set -o pipefail
env U=$(id -u) grep x /f | grep -q y || true
env U=$(id -u) curl -s http://x | grep -q y || true # want
sudo -u -- -n grep x /f | grep -q y || true
sudo -u -- -n curl -s http://x | grep -q y || true # want
sudo -u "--" FOO=1 grep x /f | grep -q y || true # want
sudo "\--" grep x /f | grep -q y || true # want
sudo -u $'--' FOO=1 grep x /f | grep -q y || true # want
`)
	// each wrapper form as the last command of a script of its own: the
	// script returns the status of the pipeline only there
	for i, line := range []string{
		"sudo -u -- -n git log | sort # want",
		"sudo -u \"--\" FOO=1 git log | sort",
		"sudo '\\--' git log | sort",
		"sudo \"\\--\" git log | sort",
		"sudo \"'--'\" git log | sort",
		"sudo -u '\\--' FOO=1 git log | sort # want",
		"sudo $'--' git log | sort # want",
	} {
		shellWanted(t, "shell-status-of-pipe-tail", fmt.Sprintf("tail%d.sh", i), "#!/bin/bash\n"+line+"\n")
	}
	shellWanted(t, "shell-status-of-pipe-tail", "tail-after-double-dash.sh", "#!/bin/bash\nsudo -u -- FOO=1 git log | sort\nsudo -- -n curl -s http://x | grep -q x\n")
}
