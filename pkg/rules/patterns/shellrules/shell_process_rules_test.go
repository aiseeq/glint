package shellrules

import (
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"mvdan.cc/sh/v3/syntax"
)

// Repro from a real project: every worker of a parallel series built the bot
// straight into the shared bots directory, and a worker started a binary
// another one was writing.
func TestShellBinaryBuiltInPlaceByWorkers(t *testing.T) {
	shellWanted(t, "shell-binary-copied-over-in-place", "match-lib.sh", `#!/bin/bash
worker=${RUN_WORKER:-0}
install_version() {
  mkdir -p "$bots/$name"
  CGO_ENABLED=0 go build -o "$bots/$name/$name" ./cmd/bot # want
  go build -o "$bots/$name/$name.new" ./cmd/bot
  mv -f "$bots/$name/$name.new" "$bots/$name/$name"
  go build -o "$out/w$worker/tool" ./cmd/tool
}
`)
	// One build at a time: no worker, no parallel jobs (the word in a
	// comment is none); a directory made per run is no shared one.
	shellWanted(t, "shell-binary-copied-over-in-place", "build.sh", `#!/bin/bash
# Build server and seed in parallel.
go build -o bin/app ./cmd/app &
`)
	shellWanted(t, "shell-binary-copied-over-in-place", "own.sh", `#!/bin/bash
worker=${RUN_WORKER:-0}
built=$(mktemp -d)
go build -o "$built/$name/$name" ./cmd/bot
`)
}

// Repro from a real project: scripts were copied with scp over the copies a
// host was running, and bash read the half-written file.
func TestShellScriptsCopiedOverRunning(t *testing.T) {
	shellWanted(t, "shell-binary-copied-over-in-place", "push.sh", `#!/bin/bash
scp -q "$repo"/tools/pc/*.sh "$host:tools/" # want
scp -q "$repo"/tools/pc/*.sh "$host:tools/.incoming/"
scp -q "$repo/README.md" "$host:docs/"
`)
}

// Repro from a real project: names from $(date +%H%M%S) alone - the logs of
// parallel workers in one directory collided, and the log and the replay of
// one game got stamps a second apart.
func TestShellFileNameFromTimeOfDay(t *testing.T) {
	shellWanted(t, "shell-file-name-from-time-of-day", "match.sh", `#!/bin/bash
ts=$(date +%H%M%S)
log="$logs/match-$ts-p1.log" # want
dst="$out/game_$(date +%H%M%S).rep" # want
mv -f "$rep" "$dst"
run > "$log" 2>&1
stamp=$(date +%H%M%S)-$$
other="$logs/other-$stamp.log"
hh=$(date +%H)
pid="$logs/pid-$hh-$$.log"
when=$(date +%Y%m%d-%H%M%S)
dated="$logs/dated-$when.log"
day="$logs/day-$(date +%Y%m%d-%H%M%S).log"
echo "started at $(date +%H:%M:%S)"
dst="$replays/${mark}_$(bot_name "$ver")_vs_cpu_$(date +%H%M%S).rep" # want
log="$logs/cpu-$ver$([ "$build" = random ] || echo "-$build")-$(date +%H%M%S).log" # want
`)
}

// Two time-of-day stamps in one name give one finding, and it names the
// stamp that comes first in the name: the stamps were walked as a map, so
// the message named either from run to run.
func TestShellFileNameFromTimeOfDayNamesFirstStamp(t *testing.T) {
	rule, ok := rules.Get("shell-file-name-from-time-of-day")
	require.True(t, ok)
	source := `#!/bin/bash
mm=$(date +%M)
hh=$(date +%H)
log="$logs/run-$hh-$mm.log"
`
	for run := range 32 {
		violations := rule.AnalyzeFile(rulestest.TextFile(t, "run.sh", source))
		require.Len(t, violations, 1)
		assert.Contains(t, violations[0].Message, "time of day ($hh)", "run %d", run)
	}
}

// Repro from a real project: a script took the time twice for the log and
// the replay of one game, and a second boundary between them broke the
// match by stamp.
func TestShellFileNameStampTakenTwice(t *testing.T) {
	shellWanted(t, "shell-file-name-from-time-of-day", "pair.sh", `#!/bin/bash
log="$logs/match-$(date +%Y%m%d-%H%M%S)-$$.log"
run > "$log"
dst="$replays/game_$(date +%Y%m%d-%H%M%S).rep" # want
`)
}

// Repro from a real project: pgrep -f inside bash -c found the bash -c that
// carried the same pattern on its command line.
func TestShellPgrepMatchesOwnWrapper(t *testing.T) {
	shellWanted(t, "shell-pgrep-matches-own-wrapper", "env.sh", `#!/bin/bash
docker exec "$c" bash -c 'P=$(pgrep -f session.sh | head -1); cat /proc/$P/environ' # want
ssh "$host" "pgrep -f 'worker --queue'" # want
docker exec "$c" bash -c 'P=$(pgrep -f "[s]ession.sh" | head -1); echo $P'
pids=$(pgrep -f session.sh)
docker exec "$c" sh -c 'for p in $(pgrep -f "^C:.*game.exe"); do echo $p; done'

ssh "$host" "pgrep -x sway"
`)
	// The pattern names the script itself: the $( ) subshell carries the
	// script's command line, and pgrep finds it. A class does not help: the
	// command line holds the name, and the class matches it.
	shellWanted(t, "shell-pgrep-matches-own-wrapper", "stream-watch.sh", `#!/bin/bash
P=$(pgrep -f stream-watch.sh | head -1) # want
S=$(pgrep -f other-session.sh | head -1)
Q=$(pgrep -f '[s]tream-watch.sh' | head -1) # want
`)
	// The script spans lines, or is a heredoc captured and passed to bash -c:
	// the wrapper's command line still carries the pattern.
	shellWanted(t, "shell-pgrep-matches-own-wrapper", "multiline.sh", `#!/bin/bash
run_in() {
    docker exec -d "$1" bash -c '
        cwd="$1"; shift
        P=$(pgrep -f session.sh | head -1) # want
        export $(tr "\0" "\n" < /proc/$P/environ | grep ^DISPLAY=)
        cd "$cwd" && exec "$@"' _ "$2" "$3"
}

inner=$(cat <<INNER
set -e
P=\$(pgrep -f session.sh | head -1) # want
exec ./server -port $port
INNER
)
docker exec -d "$c" bash -c "$inner"
notes=$(cat <<EOF
pgrep -f session.sh finds the wrapper when run through bash -c
EOF
)
echo "$notes"
docker exec "$c" bash -s <<EOF
P=\$(pgrep -f session.sh | head -1)
EOF
probe_in() {
    docker exec "$1" bash -c '
        python3 - <<"PY"
print(open("/tmp/frame.ppm","rb").read()[:2])
PY' 2>/dev/null || echo "0"
}
shot_in() {
    docker exec "$1" bash -c '
        P=$(pgrep -f session.sh | head -1) # want
        grim /tmp/shot.png'
}
`)
}

func TestShellPkillMatchesOwnWrapper(t *testing.T) {
	shellWanted(t, "shell-pgrep-matches-own-wrapper", "stop-worker.sh", `#!/bin/bash
bash -c 'pkill -f worker-loop' # want
ssh host "pkill -f worker-loop" # want
sh -c 'pgrep -f worker-loop | xargs kill' # want
pkill -f stop-worker # want
pkill -x worker
pkill worker
sh -c "pkill -f '^/usr/bin/worker'"
pattern=worker-loop
sh -c "pkill -f $pattern"
pkill -f worker-loop
echo "$(cat worker.pid)" | xargs kill
`)
	// The options before -f, and the ones that keep the wrapper out.
	shellWanted(t, "shell-pgrep-matches-own-wrapper", "options.sh", `#!/bin/bash
sh -c 'pkill -9 -f worker-loop; true' # want
sh -c 'pkill -u root -f worker-loop; true' # want
sh -c 'pkill --signal=KILL --full worker-loop; true' # want
su - app -c 'pkill -f worker-loop; true' # want
stop() { ssh "$host" "pkill -f worker-loop"; } # want
stop() { true; sudo ssh "$host" "pkill -f worker-loop"; } # want
function stop { ssh "$host" "pkill -f worker-loop"; } # want
stop-all() ( ssh "$host" "pkill -f worker-loop" ) # want
  stop|--stop) exec ssh node 'pkill -f worker-loop; true' ;; # want
case $1 in stop) ssh node 'pkill -f worker-loop; true';; esac # want
( ssh node 'pkill -f worker-loop; true' ) & # want
{ /usr/bin/ssh node 'pkill -f worker-loop; true'; } # want
cat pids | ssh node 'pkill -f worker-loop; true' # want
sh -c 'pgrep -A -f worker-loop'
sh -c 'pgrep -f -A worker-loop'
sh -c 'pgrep -f worker-loop -A'
sh -c 'pgrep -f -u root worker-loop' # want
sh -c 'pgrep worker-loop -f' # want
sh -c 'pgrep -f -v worker-loop'
sh -c 'pgrep --ignore-ancestors -f worker-loop'
sh -c 'pgrep --inverse -f worker-loop'
sh -c 'pkill -x worker; rm -f worker-loop'
sh -c 'pgrep -x worker | grep -f names'
`)
	rule, ok := rules.Get("shell-pgrep-matches-own-wrapper")
	require.True(t, ok)
	ctx := rulestest.TextFile(t, "stop-worker.sh", "pkill -f stop-worker\n")
	violations := rule.AnalyzeFile(ctx)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Suggestion, "pidfile")
	assert.Contains(t, violations[0].Suggestion, "pkill -x")
}

// Quotes alone make no wrapper: only the text a shell gets as its script
// stands on a command line.
func TestShellPkillInQuotesWithoutWrapper(t *testing.T) {
	shellWanted(t, "shell-pgrep-matches-own-wrapper", "quotes.sh", `#!/bin/bash
pids="$(pgrep -f worker-loop)"
if [ -n "$(pgrep -f worker-loop)" ]; then echo up; fi
old="`+"`pgrep -f worker-loop`"+`"
bash -c "kill $(pgrep -f worker-loop)"
bash -c "kill \$(pgrep -f worker-loop)" # want
pids="$(ssh node 'pgrep -f worker-loop')" # want
bash -c "echo $(date); pkill -f worker-loop" # want
bash -c "kill `+"`pgrep -f worker-loop | head -1`"+`"
bash -c "echo $(echo '$('); pkill -f worker-loop" # want
bash -c 'pkill -f worker-loop' "$name" # want
trap 'pkill -f worker-loop' EXIT
trap 'pkill -f quotes.sh' EXIT # want
self="$(pgrep -f quotes.sh)" # want
eval 'pkill -f worker-loop'
alias k='pkill -f worker-loop'
ssh node ps aux | grep -v 'pgrep -f worker-loop'
say) echo 'pkill -f worker-loop' ;;
help() { echo 'pkill -f worker-loop'; }
echo "run pkill -f worker-loop to stop"
echo 'pkill -f quotes.sh stops this script'
grep -q 'pgrep -f worker-loop' notes.txt
true # ssh node 'pkill -f worker-loop'
true # pkill -f quotes.sh
cat <<EOF
To stop: sh -c 'pkill -f worker-loop'
EOF
bash -c '
  # pkill -f worker-loop
  true'
bash -c "
  kill $(pgrep -f worker-loop)
  true"
`)
	shellWanted(t, "shell-pgrep-matches-own-wrapper", "Makefile", `stop:
	@echo "use pkill -f worker-loop"
	ssh node 'pkill -f worker-loop' # want
`)
}

func TestShellPkillMatchesOwnWrapperGoExec(t *testing.T) {
	project := rulestest.Project(t, map[string]string{"main.go": `package main
import "os/exec"
var script string
func main() {
	exec.Command("sh", "-c", "pkill -f worker-loop")
	exec.Command("/bin/bash", "-euo", "pipefail", "-c", "pkill -f worker-loop")
	exec.Command("sh", "-c", "kill $(pgrep -f worker-loop)")
	exec.Command("sh", "-c", "set -e\npkill -f worker-loop\npkill -f \"worker-loop\"")
	exec.Command("sh", "-c", "echo \"a\"; pkill -f worker-loop")
	exec.Command("sh", "-c", "echo \\\"; pkill -f worker-loop")
	exec.Command("bash", "stop.sh", "-c", "pkill -f worker-loop")
	exec.Command("bash", "-c", script, "pkill -f worker-loop")
}
`})
	rule, ok := rules.Get("shell-pgrep-matches-own-wrapper")
	require.True(t, ok)
	goRule, ok := rule.(interface {
		AnalyzeGoProject(*core.GoProjectContext) ([]*core.Violation, error)
	})
	require.True(t, ok, "rule must inspect Go exec.Command shell scripts")
	got, err := goRule.AnalyzeGoProject(project)
	require.NoError(t, err)
	assert.Equal(t, []int{5, 6, 7, 8, 9, 10}, rulestest.ViolationLines(got))
}

// Repro from a real project: a server started in the background was stopped
// only at the end of the normal path - a timeout or Ctrl-C left it running.
func TestShellBackgroundJobWithoutTrap(t *testing.T) {
	shellWanted(t, "shell-background-job-without-trap", "api.sh", `#!/bin/bash
./api-server.sh 5000 > "$log" 2>&1 & # want
pid=$!
wait_ready
run_checks
kill "$pid"
`)
	// This trap protects the background job; swallowing signals is checked
	// separately by shell-trap-signal-without-exit.
	shellWanted(t, "shell-background-job-without-trap", "trapped.sh", `#!/bin/bash
./api-server.sh 5000 > "$log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT INT TERM
run_checks
`)
	// The suggested form exits on INT and TERM, so a signal is not swallowed,
	// and the rule takes it as a guard.
	assert.Contains(t, backgroundJobTrapSuggestion, "trap 'exit 130' INT")
	assert.Contains(t, backgroundJobTrapSuggestion, "trap 'exit 143' TERM")
	_, form, _ := strings.Cut(backgroundJobTrapSuggestion, ": ")
	shellWanted(t, "shell-background-job-without-trap", "suggested.sh", "#!/bin/bash\n./api-server.sh 5000 > \"$log\" 2>&1 &\n"+
		strings.Replace(form, "; ", "\n", 1)+"\nwait_ready\nrun_checks\nkill \"$pid\"\n")
	shellWanted(t, "shell-background-job-without-trap", "failing.sh", `#!/bin/bash
./api-server.sh 5000 > /tmp/api.log 2>&1 & # want
for i in $(seq 1 40); do ready && break; sleep 2; done
ready || { echo "api did not come up" >&2; exit 1; }
exec ./client.sh
`)
	shellWanted(t, "shell-background-job-without-trap", "waited.sh", `#!/bin/bash
./a.sh > a.log 2>&1 &
./b.sh > b.log 2>&1 &
wait
[ -s a.log ] || exit 1
`)
	shellWanted(t, "shell-background-job-without-trap", "fanout.sh", `#!/bin/bash
(ssh "$a" "echo ok" &>/dev/null && echo OK > "$ta" || echo FAIL > "$ta") &
pid_a=$!
scp config.yaml "$host":/srv/ &
local pid_b=$!
wait $pid_a $pid_b
grep -q OK "$ta" || exit 1
`)
	// Waiting for the one job at the end of the normal path does not stop it on
	// Ctrl-C: the containers it brought up keep the ports of the worker.
	shellWanted(t, "shell-background-job-without-trap", "match.sh", `#!/bin/bash
docker compose -f "$compose" up --abort-on-container-exit > "$log" 2>&1 & # want
up=$!
while kill -0 "$up" 2> /dev/null; do
    sleep 5
    [ $(($(date +%s) - started)) -ge "$max" ] && { docker compose -f "$compose" kill; break; }
done
wait "$up" 2> /dev/null || true
docker compose -f "$compose" down --remove-orphans > /dev/null 2>&1 || true
grep -q '"type"' results.json || exit 1
`)
	shellWanted(t, "shell-background-job-without-trap", "detached.sh", `#!/bin/bash
nohup ./warm.sh > /dev/null 2>&1 &
echo started
`)
}

// Repro from a real project: trap ... EXIT set in a loop replaced the trap
// of the previous iteration, and only the last temp dir was removed.
func TestShellTrapInLoop(t *testing.T) {
	shellWanted(t, "shell-trap-in-loop", "each.sh", `#!/bin/bash
for name in "$@"; do
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT # want
  build "$name" "$tmp"
done
trap 'rm -rf "$all"' EXIT
awk '
  for (k in seen) print k
' "$f" > "$tmp_file"
trap 'rm -f "$tmp_file"' EXIT
`)
}

// The subshell of a trap is told by the syntax tree: parentheses in a heredoc,
// a string, a parameter expansion or a regular expression open nothing, and
// $( … ) in double quotes is a subshell still.
func TestShellTrapInLoopSyntax(t *testing.T) {
	shellWanted(t, "shell-trap-in-loop", "forms.sh", `#!/usr/bin/env bash
for host in alpha beta; do
	cat >"$tmp" <<EOF
note: generated (do not edit
EOF
	trap 'rm -f "$tmp"' EXIT # want
done
for t in a b; do
	msg="first line
(second line"
	trap 'echo real' EXIT # want
done
(
	for t in a b; do
		case "$t" in a) echo a ;; esac
		trap 'echo real' EXIT # want
	done
)
for t in a b; do
	out="$(
		trap - EXIT
		"$t"
	)"
	(
		case "$t" in a) echo a ;; esac
		trap - EXIT
	)
	(
		case "$t" in # pick the mode
		a) echo a ;;
		esac
		cat <<'EOF'
closing paren in a heredoc )
EOF
		trap - EXIT
	)
done
ls | while read -r l; do
	LC_ALL=C trap 'echo real' EXIT # want
done
for t in a b; do (
	trap - EXIT
); done
for t in a b; do
	( for u in c; do
		echo "$u"
	done )
	trap 'echo real' EXIT # want
done
`)
	shellWanted(t, "shell-trap-in-loop", "odd.sh", `#!/usr/bin/env bash
for t in a b; do
	v=${t#(}
	[[ $t =~ ^a[)]$ ]] && echo q
	trap 'echo real' EXIT # want
done
`)
}

// Repro from a real project: every test ran in its own subshell inside the
// loop and dropped the parent's trap there; a trap set in a subshell replaces
// neither the parent's trap nor the one of the previous iteration.
func TestShellTrapInLoopSubshell(t *testing.T) {
	shellWanted(t, "shell-trap-in-loop", "subshell.sh", `#!/bin/bash
for t in a b; do
	(
		trap - EXIT
		"$t"
	)
	out=$(
		trap 'rm -f "$t.tmp"' EXIT
		"$t"
	)
	trap 'rm -f "$t.log"' EXIT # want
done
(
	for t in a b; do
		trap 'rm -f "$t"' EXIT # want
	done
)
for t in a b; do
	case "$t" in
	a) run ;;
	esac
	trap 'rm -f "$t"' EXIT # want
done
for t in a b; do
	( # each test in its own subshell)
		case "$t" in
		a) run ;;
		esac
		trap - EXIT
		"$t"
	)
done
for t in a b; do
	case "$t" in
	a) run ;;
	esac
	(
		trap - EXIT
		"$t" )
	trap 'rm -f "$t"' EXIT # want
done
for t in a b; do
	case "$t" in a) run ;; esac
	echo "(" '('
	trap 'rm -f "$t"' EXIT # want
done
`)
}

// The signals of a trap are its words, not the text of its line: a trap
// continued over a line break or with a command string of several lines is
// still trap ... EXIT, and a pipeline element, a background job or a coprocess
// runs in a subshell of its own.
func TestShellTrapInLoopWords(t *testing.T) {
	shellWanted(t, "shell-trap-in-loop", "words.sh", `#!/bin/bash
for t in a b; do
	tmp=$(mktemp)
	trap 'rm -f "$tmp" # want' \
		EXIT
done
for t in a b; do
	trap 'echo done # want
		rm -f "$t"' EXIT
done
for t in a b; do
	trap "rm -f $( # want
		echo "$t"
	)" EXIT
done
for t in a b; do
	trap -- 'rm -f "$t"' 0 # want
done
for t in a b; do
	trap 'rm -f "$t"' exit # want
done
for t in a b; do
	trap EXIT # want
done
for t in a b; do
	trap -- EXIT # want
done
for t in a b; do
	trap "rm -f '$t'" "EXIT" # want
	trap 'rm -f "$t"' 'INT' "TERM" "EXIT" # want
	trap 'rm -f "$t"' $'EXIT' # want
	trap 'rm -f "$t"' E"XIT" # want
	trap - "0" # want
	trap 'rm -f "$t"' 00 # want
	trap 0 INT # want
	builtin trap 'rm -f "$t"' EXIT # want
	command trap 'rm -f "$t"' EXIT # want
	\trap 'rm -f "$t"' EXIT # want
done
for t in a b; do
	trap -P EXIT
	trap 'rm -f "$t"' "$sig"
	trap 'rm -f "$t"' "${pre}EXIT"
	trap 'rm -f "$t"' ${pre}EXIT
	trap 'exit 0' INT
	trap 'echo EXIT' TERM
	trap -- 0 INT # want
	trap -- EXIT INT
	trap -p EXIT
	trap 'rm -f "$t"' SIGEXIT
	echo 'rm -f' EXIT
done
for t in a b; do
	trap 'rm -f "$t"' EXIT | cat
	trap 'rm -f "$t"' EXIT &
	coproc { trap 'rm -f "$t"' EXIT; }
done
`)
}

// The signals and the action of a trap are the words trap gets: bash expands
// braces before the quotes and the variables are read, so trap … {EXIT,INT}
// sets EXIT, and the words may hold the action and the name as well. A brace
// that is quoted, unclosed or holds no list stays in the word and names no
// signal, and an unquoted empty element is no word.
func TestShellTrapInLoopBraces(t *testing.T) {
	shellWanted(t, "shell-trap-in-loop", "braces.sh", `#!/bin/bash
for t in a b; do
	trap 'rm -f "$t"' {EXIT,INT} # want
	trap 'rm -f "$t"' {INT,EXIT} # want
	trap 'rm -f "$t"' {INT,{TERM,EXIT}} # want
	trap 'rm -f "$t"' {EXIT,} # want
	trap 'rm -f "$t"' {,EXIT} # want
	trap 'rm -f "$t"' E{X,Y}IT # want
	trap 'rm -f "$t"' {E,e}{X,x}IT # want
	trap 'rm -f "$t"' {0,2} # want
	trap 'rm -f "$t"' {0..3} # want
	trap 'rm -f "$t"' {3..0} # want
	trap 'rm -f "$t"' {00..02} # want
	trap 'rm -f "$t"' {EXIT,$sig} # want
	trap 'rm -f "$t"' {"$sig",EXIT} # want
	trap 'rm -f "$t"' {'INT',"EXIT"} # want
	trap 'rm -f "$t"' INT {TERM,EXIT} # want
	trap {'rm -f "$t"',EXIT} # want
	trap {INT,EXIT} # want
	trap {,EXIT} # want
	trap {'',EXIT} # want
	trap {-,INT,EXIT} # want
	trap {0,INT} # want
	trap -- {'rm -f "$t"',EXIT} # want
	trap {--,'rm -f "$t"',EXIT} # want
	{trap,'rm -f "$t"',EXIT} # want
	builtin {trap,'rm -f "$t"',EXIT} # want
	{builtin,trap} 'rm -f "$t"' INT EXIT # want
	trap 'rm -f "$t"' {1..20000} EXIT # want
done
for t in a b; do
	trap 'rm -f "$t"' {INT,TERM}
	trap 'rm -f "$t"' {INT,}
	trap 'rm -f "$t"' {1..3}
	trap 'rm -f "$t"' {EXIT}
	trap 'rm -f "$t"' {{EXIT,INT}}
	trap 'rm -f "$t"' {"$sig",INT}
	trap 'rm -f "$t"' {E"$sig",INT}
	trap 'rm -f "$t"' "{EXIT,INT}"
	trap 'rm -f "$t"' '{EXIT,INT}'
	trap 'rm -f "$t"' {"EXIT,INT"}
	trap 'rm -f "$t"' \{EXIT,INT}
	trap 'rm -f "$t"' {EXIT\,INT}
	trap 'rm -f "$t"' {EXIT,INT
	trap 'rm -f "$t"' {EXIT, INT}
	trap 'rm -f "$t"' {a,{EXIT}
	trap {'rm -f "$t"',INT}
	trap {EXIT,INT}
	{echo,trap} 'rm -f "$t"' EXIT
	trap EXIT trap
	trap EXIT {trap,INT}
	trap 'rm -f "$t"' {1..999999999}
done
`)
}

// The braces of one command are expanded within maxBraces, maxBraceText,
// maxBraceWords and maxBraceParts: what passes a bound is not built, and the word is one of
// unknown value.
func TestShellTrapInLoopBraceBounds(t *testing.T) {
	long := strings.Repeat
	var names strings.Builder
	for _, n := range []string{"HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "BUS", "FPE", "KILL", "USR1", "SEGV",
		"USR2", "PIPE", "ALRM", "TERM", "STKFLT", "CHLD", "CONT", "STOP", "TSTP", "TTIN", "TTOU", "URG", "XCPU",
		"XFSZ", "VTALRM", "PROF", "WINCH", "IO", "PWR", "SYS", "RTMIN", "RTMAX"} {
		names.WriteString("SIG" + n + ",")
	}
	for i := 1; i <= 14; i++ {
		names.WriteString("SIGRTMIN+" + strconv.Itoa(i) + ",SIGRTMAX-" + strconv.Itoa(i) + ",")
	}
	for _, tc := range []struct {
		name, command string
		sets          bool
	}{
		{"long range", `trap '' {1..999999999}`, false},
		{"long range and EXIT", `trap '' {1..999999999} EXIT`, true},
		{"range to the last int64", `trap '' {1..9223372036854775807}`, false},
		{"range of two to the last int64", `trap '' {9223372036854775806..9223372036854775807}`, false},
		{"step over the last int64", `trap '' {1..9223372036854775807..9223372036854775807}`, false},
		{"step the expander does not negate", `trap '' {0..1..-9223372036854775808}`, false},
		{"2^8 words", `trap '' ` + long("{a,b}", 8), false},
		{"2^64 words", `trap '' ` + long("{a,b}", 64), false},
		{"2^64 words and EXIT", `trap '' ` + long("{a,b}", 64) + ` EXIT`, true},
		{"2^100000 words", `trap '' ` + long("{a,b}", 100_000), false},
		{"lists in lists", `trap '' ` + long("{a,", 1000) + "b" + long("}", 1000), false},
		{"product of ranges", `trap '' {1..9999}{1..9999}`, false},
		{"product of ranges and EXIT", `trap '' {1..9999}{1..9999} EXIT`, true},
		{"product of eight ranges", `trap '' ` + long("{1..9999}", 8), false},
		{"many ranges", `trap '' ` + long("{1..9999} ", 1000), false},
		{"long list", `trap '' {a` + long(",a", 100_000) + "}", false},
		{"open braces", `trap '' ` + long("{", 8000), false},
		{"closed braces without a list", `trap '' ` + long("{", 8000) + "a" + long("}", 8000), false},
		{"ranges of one", `trap '' ` + long("{1..1}", 8000), false},
		{"range times ranges of one", `trap '' {1..128}` + long("{1..1}", 80), false},
		{"many variables", `trap '' {a,b}{a,b}{a,b}{a,b}` + long("$a", 100_000), false},
		{"the costliest within the bounds", `trap '' {1..128}` + long("{1..1}", 7) + long("$a", 900), false},
		{"name of many words", `{1..999999999} trap '' EXIT`, false},

		{"as many words as the bound", `trap '' {0..127}`, true},
		{"one word more", `trap '' {0..128}`, false},
		{"words of two lists", `trap '' {1..100} {0..27}`, true},
		{"one word more in two lists", `trap '' {1..100} {0..28}`, false},
		{"a list past the bound leaves the next", `trap '' {1..9999} {EXIT,INT}`, true},
		{"braces to the bound", `trap '' ` + long("{1..1} ", 7) + "{0..0}", true},
		{"one brace more", `trap '' ` + long("{1..1} ", 8) + "{0..0}", false},
		{"one brace more in a word", `trap '' ` + long("{0..0}", 9), false},
		{"braces in quotes are not bound", `trap '` + long("{", 100) + `' "` + long("{", 100) + `" {EXIT,INT}`, true},
		{"as much text as the bound", `trap '' {EXIT,` + long("x", maxBraceText-8) + "}", true},
		{"one byte more", `trap '' {EXIT,` + long("x", maxBraceText-7) + "}", false},
		{"one part more", `trap '' {EXIT,` + long("x", maxBraceText-10) + "}$x$y", false},
		{"text of two lists", `trap '' {HUP,` + long("x", maxBraceText-20) + "} {EXIT,xxxxx}", true},
		{"one byte more in two lists", `trap '' {HUP,` + long("x", maxBraceText-20) + "} {EXIT,xxxxxx}", false},
		{"text without braces is not bound", `trap ` + long("x", 2*maxBraceText) + " {EXIT,INT}", true},
		{"all signals by name", `trap '' {` + names.String() + "DEBUG,ERR,RETURN,EXIT}", true},
		{"all signals by number", `trap '' {64..0}`, true},
		{"an unknown word is no option", `trap -{` + long(",", 200) + "} EXIT", true},
		{"an unknown word is an operand", `trap {1..9999} EXIT`, true},
		{"an unknown word is an action", `trap {1..9999} INT`, false},
		{"EXIT alone after an unknown word", `trap EXIT {1..9999}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file, err := syntax.NewParser().Parse(strings.NewReader(tc.command), "")
			require.NoError(t, err)
			call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr)
			require.True(t, ok)
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := rulestest.ProcessCPUTime(t)
			reader := trapReader{braces: true}
			sets := trapSetsExit(reader, call)
			took := rulestest.ProcessCPUTime(t) - start
			runtime.ReadMemStats(&after)
			assert.Equal(t, tc.sets, sets)
			assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(48<<20), "bytes allocated")
			assert.Less(t, took, 500*time.Millisecond)
			built := 0
			reader.built = func(*syntax.Word) { built++ }
			trapSetsExit(reader, call)
			assert.LessOrEqual(t, built, maxBraceWords, "words built")
		})
	}
}

// A first operand of a dash and more is options, and trap with options prints
// or fails: whichever the letters and however they are put together, it sets
// nothing. A lone dash resets, and the words after -- are operands.
func TestShellTrapInLoopOptions(t *testing.T) {
	shellWanted(t, "shell-trap-in-loop", "options.sh", `#!/bin/bash
for t in a b; do
	trap -p EXIT
	trap -P EXIT
	trap -l EXIT
	trap -lp EXIT
	trap -pl EXIT
	trap -pP EXIT
	trap -pp EXIT
	trap -p -l EXIT
	trap -p -- EXIT
	trap -p 'rm -f "$t"' EXIT
	trap -lp 'rm -f "$t"' EXIT
	trap '-lp' EXIT
	trap -"lp" EXIT
	trap -x EXIT
	trap --help EXIT
	trap -{l,p} EXIT
	trap {-p,EXIT}
	trap {,-p} EXIT
	trap -p {EXIT,INT}
	trap -l
done
for t in a b; do
	trap -- -p EXIT # want
	trap -- -lp EXIT # want
	trap -- -- EXIT # want
	trap -- - EXIT # want
	trap - EXIT # want
	trap - -p EXIT # want
	trap '' EXIT # want
	trap 'rm -f "$t"' -p EXIT # want
	trap +p EXIT # want
done
`)
	// A script the parser rejects is read by its steps.
	shellWanted(t, "shell-trap-in-loop", "steps.sh", `#!/bin/bash
for t in a b; do
	trap -lp EXIT
	trap -p EXIT
	trap 'rm -f "$t"' EXIT # want
	trap 'rm -f "$t"' {EXIT,INT} # want
	trap - EXIT # want
	trap -- -lp EXIT # want
done
if
`)
}

// A trap that removes the directory only after status zero keeps the log of
// a failed run; one that asks anything else does not.
func TestShellTrapKeepsFailedRun(t *testing.T) {
	for _, tc := range []struct {
		name, trap string
		keeps      bool
	}{
		{"if with a branch for the failure", `'if [[ $? == 0 ]]; then rm -rf "$work"; else echo "logs: $work" >&2; fi'`, true},
		{"saved status and ||", `'rc=$?; [[ $rc -ne 0 ]] || rm -rf "$work"'`, true},
		{"test command", `'[ "$?" -eq 0 ] && rm -rf "$work"'`, true},
		{"double quotes with escapes", `"[ \$? = 0 ] && rm -rf \"\$work\""`, true},
		{"arithmetic", `'code=$?; (( code )) || rm -rf "$work"'`, true},
		{"arithmetic comparison", `'(( $? == 0 )) && rm -rf "$work"'`, true},
		{"negated test", `'! [[ $? -gt 0 ]] && rm -rf "$work"'`, true},
		{"one more condition", `'[[ $? == 0 && -z $KEEP ]] && rm -rf "$work"'`, true},
		{"case", `'case $? in 0) rm -rf "$work" ;; *) echo "$work" ;; esac'`, true},
		{"exit before the removal", `'rc=$?; if [ $rc -ne 0 ]; then echo "$work"; exit $rc; fi; rm -rf "$work"'`, true},
		{"no condition", `'rm -rf "$work"'`, false},
		{"another condition", `'if [[ -z $KEEP ]]; then rm -rf "$work"; fi'`, false},
		{"either condition", `'[[ $? == 0 || -z $KEEP ]] && rm -rf "$work"'`, false},
		{"removal after a failure", `'[[ $? != 0 ]] && rm -rf "$work"'`, false},
		{"status of another command", `'stop_engine; [[ $? == 0 ]] && rm -rf "$work"'`, false},
		{"status of the message", `'echo done; if [[ $? == 0 ]]; then rm -rf "$work"; fi'`, false},
		{"both branches", `'if [[ $? == 0 ]]; then rm -rf "$work"; else rm -rf "$work"; fi'`, false},
		{"case without the status zero", `'case $? in 1) rm -rf "$work" ;; esac'`, false},
		{"overwritten status", `'rc=$?; rc=0; [[ $rc == 0 ]] && rm -rf "$work"'`, false},
		{"variable of the script", `'[[ $status == 0 ]] && rm -rf "$work"'`, false},
		{"arithmetic assignment", `'rc=$?; ((rc=0)) || :; [ "$rc" -eq 0 ] && rm -rf "$work"'`, false},
		{"let", `'rc=$?; let rc=0; [ "$rc" -eq 0 ] && rm -rf "$work"'`, false},
		{"removal inside a test", `'[[ $(rm -rf "$work"; echo ok) == ok ]]'`, false},
		{"removal inside a case word", `'case $(rm -rf "$work"; echo ok) in ok) : ;; esac'`, false},
		{"removal inside a redirection", `'cat <<< "$(rm -rf "$work")"'`, false},
		{"local outside a function", `'if local rc=$?; then :; else rm -rf "$work"; fi'`, false},
		{"zeros that are not the string 0", `'rc=00; [ "$rc" = 0 ] || rm -rf "$work"'`, false},
		{"test without its bracket", `'if [; then :; fi; rm -rf "$work"'`, false},
		{"status when the trap is set", `"[ $? = 0 ] && rm -rf $work"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := " # want"
			if tc.keeps {
				want = ""
			}
			shellWanted(t, "shell-trap-removes-results", "run.sh", `#!/usr/bin/env bash
set -euo pipefail
work=$(mktemp -d)
trap `+tc.trap+` EXIT`+want+`
engine run > "$work/log" 2>&1
cp "$work/log" "$logs/run.log"
`)
		})
	}
}

// Repro from a real project: the work directory was removed by trap on exit,
// and a failed run exited before the step that copied its log out - the log
// of the failure was lost.
func TestShellTrapRemovesResults(t *testing.T) {
	shellWanted(t, "shell-trap-removes-results", "run.sh", `#!/bin/bash
work=${TMPDIR:-/tmp}/run-$$
mkdir -p "$work"
trap 'rm -rf "$work"' EXIT # want
cp "$bin" "$work/engine"
engine run > "$work/log" 2>&1
rc=$?
[ $rc -eq 0 ] || { echo 'run failed'; exit $rc; }
cp "$work/log" "$logs/run.log"
`)
	shellWanted(t, "shell-trap-removes-results", "kept.sh", `#!/bin/bash
work=$(mktemp -d)
trap 'cp "$work/log" "$logs/" 2>/dev/null; rm -rf "$work"' EXIT
engine run > "$work/log" 2>&1 || exit 1
cp "$work/log" "$logs/run.log"
`)
	shellWanted(t, "shell-trap-removes-results", "scratch.sh", `#!/bin/bash
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fetch "$work" || exit 1
build "$work"
`)
	// A copy whose source and destination are both inside the directory
	// does not take anything out of it.
	shellWanted(t, "shell-trap-removes-results", "inside.sh", `#!/usr/bin/env bash
set -euo pipefail
tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT
printf 'a\n' > "$tmp_dir/in.txt"
cp "$tmp_dir/in.txt" "$tmp_dir/copy.txt"
mv -f "${tmp_dir}/copy.txt" "$tmp_dir/out.txt" 2>/dev/null
cp "$tmp_dir/out.txt" "$tmp_dir/last.txt" > "$log"
cat "$tmp_dir/out.txt"
`)
	shellWanted(t, "shell-trap-removes-results", "out.sh", `#!/usr/bin/env bash
set -euo pipefail
tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT # want
cp "$tmp_dir/in.txt" "$tmp_dir/copy.txt"
build "$tmp_dir"
cp "$tmp_dir/out.txt" "$dest/out.txt"
`)
	// A variable set to a path in the directory is a destination inside it;
	// one set elsewhere too is not.
	shellWanted(t, "shell-trap-removes-results", "inside_variable.sh", `#!/usr/bin/env bash
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export DATA="$tmp/data"
mkdir -p "$DATA"
cp "$tmp/ref" "$DATA/ref.bin"
`)
	shellWanted(t, "shell-trap-removes-results", "outside_variable.sh", `#!/usr/bin/env bash
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT # want
DATA="$tmp/data"
[[ -z $OUT ]] || DATA=$OUT
cp "$tmp/ref" "$DATA/ref.bin"
`)
	// A quoted path with blanks is one argument, and a ; inside quotes ends
	// no command.
	shellWanted(t, "shell-trap-removes-results", "blanks.sh", `#!/usr/bin/env bash
set -euo pipefail
tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT
cp "$tmp_dir/in.txt" "$tmp_dir/my copy.txt"
mv "$tmp_dir/a;b.txt" "$tmp_dir/c d.txt" && cat "$tmp_dir/c d.txt"
`)
	// -t and --target-directory name the destination; every other argument
	// is a source.
	shellWanted(t, "shell-trap-removes-results", "target.sh", `#!/usr/bin/env bash
set -euo pipefail
tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT # want
cp -t "$dest" "$tmp_dir/out.txt"
`)
	shellWanted(t, "shell-trap-removes-results", "target_long.sh", `#!/usr/bin/env bash
set -euo pipefail
tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT # want
mv -f --target-directory="$dest" "$tmp_dir/a.txt" "$tmp_dir/b.txt"
`)
	shellWanted(t, "shell-trap-removes-results", "target_inside.sh", `#!/usr/bin/env bash
set -euo pipefail
tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT
cp -at "$tmp_dir/keep" "$tmp_dir/a.txt"
mv --target-directory "${tmp_dir}/keep" "$tmp_dir/b.txt" 2>&1 | tee -a "$log"
`)
}

// Repro from a real project: flock held the lock for the script, and a
// background job the script started inherited the lock and held it for
// minutes after the script was done.
func TestShellLockInheritedByBackground(t *testing.T) {
	shellWanted(t, "shell-lock-inherited-by-background", "carousel.sh", `#!/bin/bash
[ -n "${LOCKED:-}" ] || exec env LOCKED=1 flock -w 300 "$LOCK" "$0" "$@" # want
open_replay
nohup "$0" __warm "$other" > /dev/null 2>&1 &
`)
	shellWanted(t, "shell-lock-inherited-by-background", "closed.sh", `#!/bin/bash
[ -n "${LOCKED:-}" ] || exec env LOCKED=1 flock -o -w 300 "$LOCK" "$0" "$@"
nohup "$0" __warm "$other" > /dev/null 2>&1 &
exec 9>"$LOCK"
flock -w "${2:-150}" 9
nohup ./warm.sh 9>&- > /dev/null 2>&1 &
`)
	shellWanted(t, "shell-lock-inherited-by-background", "slots.sh", `#!/bin/bash
ssh "$host" 'exec 9>>"$HOME/slot.lock"; flock -n 9 && echo free'
(
  flock 9
  ./run.sh > "$log" 2>&1
) 9> "$dir/locks/$name"
./other.sh &
`)
}

// Repro from a real project: a test holds a lock from a background subshell
// to see how the script under test waits for it. The descriptor is opened in
// the subshell, so nobody but its own jobs inherits it; the jobs inside it
// and those of a lock the script holds still do.
func TestShellLockHeldByBackgroundOnPurpose(t *testing.T) {
	const rule = "shell-lock-inherited-by-background"
	shellWanted(t, rule, "holder.sh", `#!/bin/bash
hold_lock() {
  (
    exec 201>"$WORK/deploy.lock"
    flock 201
    until [[ -e "$WORK/lock-free" ]]; do sleep 0.05; done
  ) &
  holder=$!
}
trap ': > "$WORK/lock-free"; wait; rm -rf "$WORK"' EXIT
hold_lock
./serve.sh &
`)
	shellWanted(t, rule, "command.sh", `#!/bin/bash
flock "$lock" bash -c 'touch "$1"; sleep 2' _ "$root/held" &
./serve.sh &
`)
	shellWanted(t, rule, "inside.sh", `#!/bin/bash
(
  exec 9>"$lock"
  flock 9 # want
  ./warm.sh &
  ./main.sh
) &
`)
	shellWanted(t, rule, "parent.sh", `#!/bin/bash
exec 9>"$lock"
(
  flock 9 # want
  ./main.sh
) &
./serve.sh &
`)
	shellWanted(t, rule, "closed.sh", `#!/bin/bash
exec 9>"$lock"
(
  flock -n 9 || exit 1 # want
  ./main.sh
  exec 9>&-
)
./serve.sh &
`)
	shellWanted(t, rule, "other.sh", `#!/bin/bash
exec 9>"$lock"
(
  exec 8>"$log"
  flock -n 9 || exit 1 # want
  ./main.sh >&8
)
./serve.sh &
`)
	shellWanted(t, rule, "quiet.sh", `#!/bin/bash
exec 9>"$lock"
(
  flock -n 9 2>/dev/null || exit 1 # want
  ./main.sh
)
./serve.sh &
`)
	shellWanted(t, rule, "quiet-closed.sh", `#!/bin/bash
exec 9>"$lock"
flock -n 9 2>/dev/null || exit 1
./serve.sh 9>&- &
`)
	shellWanted(t, rule, "function.sh", `#!/bin/bash
take() { exec 9>"$lock"; flock 9; } # want
take
./serve.sh &
`)
	shellWanted(t, rule, "self.sh", `#!/bin/bash
[ -n "${LOCKED:-}" ] || { LOCKED=1 flock "$lock" "$0" "$@" & exit; } # want
./serve.sh &
`)
}

// Repro from a real project: the locked entry restarted itself in the
// background, and the background branch changed the same containers with no
// lock at all.
func TestShellSelfRelaunchOutsideLock(t *testing.T) {
	shellWanted(t, "shell-self-relaunch-outside-lock", "carousel.sh", `#!/bin/bash
# Concurrent opens are serialized with flock.
[ -n "${LOCKED:-}" ] || exec env LOCKED=1 flock -o -w 300 "$LOCK" "$0" "$@"
open_replay
nohup "$0" __warm "$other" > /dev/null 2>&1 & # want
`)
	shellWanted(t, "shell-self-relaunch-outside-lock", "locks.sh", `#!/bin/bash
[ -n "${LOCKED:-}" ] || exec env LOCKED=1 flock -o -w 300 "$LOCK" "$0" "$@"
box_lock() { exec 8>"$RC/$1.lock"; flock -w 150 8; }
nohup "$0" __warm "$other" > /dev/null 2>&1 &
`)
	shellWanted(t, "shell-self-relaunch-outside-lock", "plain.sh", `#!/bin/bash
nohup "$0" __warm "$other" > /dev/null 2>&1 &
`)
}

// Repro from a real project: flock -w 30 ... || true went on without the
// lock after the timeout, as if it held it.
func TestShellLockFailureIgnored(t *testing.T) {
	shellWanted(t, "shell-lock-failure-ignored", "lobby.sh", `#!/bin/bash
lock_lobby() {
  exec 8>"$RC/lobby-$1.lock"
  flock -w 30 8
}
flock -w 30 9 || true # want
lock_lobby "$l" || : # want
lock_lobby "$l" || { echo busy >&2; exit 1; }
flock -n 9 || exit 0
`)
}

// Repro from a real project: a script checked out and rebased branches in a
// fixed shared worktree with no lock, and two runs rebased over each other.
func TestShellSharedWorktreeWithoutLock(t *testing.T) {
	shellWanted(t, "shell-shared-worktree-without-lock", "merge.sh", `#!/bin/bash
wt=${MERGE_WT:-$repo-98}
lock=$(git -C "$repo" rev-parse --git-path index.lock)
[ -e "$lock" ] && exit 2
cd "$wt"
git checkout -q -B merging "origin/$br" # want
git rebase origin/main
`)
	shellWanted(t, "shell-shared-worktree-without-lock", "locked.sh", `#!/bin/bash
wt=${MERGE_WT:-$repo-98}
exec 9>"$wt.lock"
flock -n 9 || exit 1
cd "$wt"
git checkout -q -B merging "origin/$br"
`)
	shellWanted(t, "shell-shared-worktree-without-lock", "own.sh", `#!/bin/bash
wt=$(mktemp -d)
git worktree add "$wt" origin/main
cd "$wt"
git checkout -q -B merging "origin/$br"
`)
}

// Repro from a real project: grep for "-launch -uid s2" in /proc/$p/cmdline -
// the arguments there are separated by NUL, so a pattern with a space never
// matched and every process was killed.
func TestShellCmdlinePatternWithSpace(t *testing.T) {
	shellWanted(t, "shell-cmdline-pattern-with-space", "kill.sh", `#!/bin/bash
for p in $(pgrep -f game); do
  grep -a -q -- "-launch -uid s2" /proc/$p/cmdline || kill -9 "$p" # want
  tr '\0' ' ' < /proc/$p/cmdline | grep -q -- "-launch -uid s2" || kill -9 "$p"
  grep -a -q -- "-launch" /proc/$p/cmdline || kill -9 "$p"
done
`)
}

// Repro from a real project: a wait loop started the menu again on every
// second it did not see the process, and the copies piled up.
func TestShellPollLoopRelaunches(t *testing.T) {
	shellWanted(t, "shell-poll-loop-relaunches", "menu.sh", `#!/bin/bash
for i in $(seq 1 60); do
  menu_ready && return 0
  [ -z "$(menu_proc)" ] && launch_menu # want
  sleep 1
done
for i in $(seq 1 60); do
  menu_ready && return 0
  if [ -z "$(menu_proc)" ] && [ $((i - last)) -ge 20 ]; then launch_menu; last=$i; fi
  sleep 1
done
for i in $(seq 1 10); do
  ping -c1 host && break
  sleep 1
done
`)
}

// Repro from a real project: a fixed sleep 8 after starting the stream, and
// the next step needed the viewer session that sometimes took longer.
func TestShellFixedSleepAfterStart(t *testing.T) {
	shellWanted(t, "shell-fixed-sleep-after-start", "watch.sh", `#!/bin/bash
start_stream "$app" &
sleep 8 # want
join_session
docker compose up -d
sleep 10 # want
curl -fs localhost/health
start_stream "$app" &
for i in $(seq 1 30); do session_up && break; sleep 1; done
sleep 1
say "opening"; start_stream "$app"; sleep 8 # want
for i in $(seq 1 20); do c=$(box_id); [ -n "$c" ] && break; sleep 2; done
[ -n "$c" ] || { echo "no box" >&2; return 1; }
sleep 8 # want
for i in $(seq 1 15); do gone && break; sleep 2; done
sleep 4
`)
	// Clicks on a timer: act, wait a fixed time, look once — a miss is a silent
	// wait, and a slow screen reads as a refusal.
	shellWanted(t, "shell-fixed-sleep-after-start", "clicks.sh", `#!/bin/bash
probe() {
    docker exec "$1" bash -c '
        python3 - <<"PY"
for y in range(28, 46, 2):
    print(y)
PY' 2>/dev/null || echo "0"
}
open_menu() {
    if [ -z "$(game_pid "$c")" ]; then
        click_at "$c" 'Launcher' 160 1078
        for i in $(seq 1 20); do [ -n "$(game_pid "$c")" ] && break; sleep 2; done
        [ -n "$(game_pid "$c")" ] || { echo "game did not start (click Play)"; return 1; }
        sleep 22 # want
    fi
    for try in 1 2 3 4 5; do
        click_at "$c" 'Game' 810 740
        sleep 8 # want
        menu_up "$c" && menu_shown "$c" && return 0
    done
    for i in 1 2 3; do
        click_at "$c" 'Login' 958 714; sleep 6 # want
        windows "$c" | grep -qx 'Launcher' && break
    done
    for try in $(seq 1 12); do sleep 8; menu_shown "$c" && break; done
    for i in $(seq 1 50); do
        ready "$a" && break
        sleep 3
    done
}
`)
}

func TestShellPgrepMatchesOwnScript(t *testing.T) {
	shellWanted(t, "shell-pgrep-matches-own-wrapper", "stream-watch.sh", `#!/bin/bash
P=$(pgrep -f stream-watch.sh) # want
Q=$(pgrep -f 'stream-watch.*' | head -1) # want
S=$(pgrep -f "bash stream-watch.sh" | head -1) # want
T=$(pgrep -f stream.watch | head -1) # want
U=$(pgrep -f "watch --child" | head -1)
V=$(pgrep -Af stream-watch.sh | head -1)
W=$(pgrep -vf stream-watch.sh | head -1)
X=$(pgrep -f '[s]tream-watch.sh' | head -1) # want
Y=$(pgrep -f stream-watch.sh|head -1) # want
Z=$(pgrep -f "stream-watch.sh") # want
B=$(pgrep -f stream-watch.sh	| head -1) # want
C=$(pgrep -f stream\.watch | head -1) # want
D=$(pgrep -f "stream\.watch" | head -1)
E=$(pgrep -f '^stream-watch' | head -1)
F=$(pgrep -f 'stream(watch' | head -1)
G=$(pgrep -lf stream-watch.sh | head -1) # want
`)
	// The path the script is started by is the one relative to the root,
	// not where the checkout lies: the root of a test is a temporary
	// directory named after the test.
	shellWanted(t, "shell-pgrep-matches-own-wrapper", "scripts/stream-watch.sh", `#!/bin/bash
P=$(pgrep -f scripts/stream-watch.sh | head -1) # want
Q=$(pgrep -f TestShellPgrepMatchesOwnScript | head -1)
`)
}

// The arguments are read by the shell parser: a value of an option, a
// redirection, a substitution and a comment are not taken for something else.
func TestShellPgrepArguments(t *testing.T) {
	shellWanted(t, "shell-pgrep-matches-own-wrapper", "arguments.sh", `#!/bin/bash
bash -c 'pkill -f -u $(id -u) worker; echo done' # want
bash -c 'pkill -f -u "$(id -u)" worker; echo done' # want
bash -c 'pgrep -f -d "-v" worker; true' # want
bash -c 'pgrep -f worker -dv; true' # want
bash -c 'pgrep -f worker > -A' # want
bash -c 'if pgrep -f worker >/dev/null 2>&1; then echo up; fi' # want
if bash -c 'pgrep -f worker >/dev/null 2>&1'; then # want
	n=$(bash -c 'pgrep -n -f worker | head -1') # want
fi
bash -c 'pgrep -f "-A" worker'
bash -c 'pgrep -fv worker; true'
bash -c 'pgrep -f # -A worker'
bash -c '# pgrep worker -f'
bash -c 'echo "pgrep worker -f"'
bash -c 'echo "$(pgrep worker -f)"' # want
bash -c 'trap "pkill -f worker" EXIT; true' # want
bash -c "trap \"pkill -f worker\" EXIT; true" # want
ssh node 'sudo /usr/bin/pkill -f worker; true' # want
bash -c "pkill -f -u \$(id -u) worker; echo done" # want
ssh node "pkill -f -u \$(id -u) worker; echo done" # want
ssh node "pkill -A -f -u \$(id -u) worker; echo done"
bash -c '
  echo "stop: pkill -f worker"
  pgrep -x foo || pkill -f -u $(id -u) worker # want
  pgrep -f \
    -A worker
  true'
`)
}

// Every command of a captured script counts, not the first of a line.
func TestShellPgrepInCapturedHeredoc(t *testing.T) {
	shellWanted(t, "shell-pgrep-matches-own-wrapper", "captured.sh", `#!/bin/bash
script=$(cat <<'END'
# pkill -f worker
echo "pkill -f worker"
pgrep -x foo || pkill -f worker; echo done # want
pgrep -f \
  -A worker
END
)
bash -c "$script"
`)
}
