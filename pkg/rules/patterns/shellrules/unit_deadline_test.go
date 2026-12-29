package shellrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/stretchr/testify/assert"
)

// unitFindings returns the findings in one unit file. systemd has no comment
// after a value, so the lines cannot be marked in the source.
func unitFindings(t *testing.T, path, source string) []string {
	t.Helper()
	return patterntest.ShellFindings(t, deadlineRule, map[string]string{path: source})
}

const oneshotHead = "[Unit]\nDescription=Nightly check\n\n[Service]\nType=oneshot\n"

// Repro from a real project: a daily check ran from a unit with
// TimeoutStartSec=3h. The wait for a free machine counted too, and after three
// hours systemd would kill the run with everything it had checked.
func TestRunKilledByDeadlineUnit(t *testing.T) {
	for _, line := range []string{
		"TimeoutStartSec=3h", "TimeoutStartSec=30min", "TimeoutStartSec = 1800", "TimeoutStartSec=1h 30min",
		"TimeoutStartSec=1h30m", "TimeoutStartSec=2 hours", "TimeoutStartSec=1d", "TimeoutSec=2h", "TimeoutStartSec=0.5h",
		"TimeoutStartSec=5min\nTimeoutStartSec=2h", "TimeoutStartSec=1h\nTimeoutSec=5min # systemd skips this value", "TimeoutStartSec=infinity\nTimeoutSec=2h",
	} {
		source := oneshotHead + "ExecStart=/usr/local/bin/check --all\n" + line + "\n"
		assert.Len(t, unitFindings(t, "deploy/nightly.service", source), 1, line)
	}
	assert.Equal(t, []string{"nightly.service:6"}, unitFindings(t, "nightly.service", oneshotHead+"TimeoutStartSec=3h\nExecStart=/usr/local/bin/check\n"))
	// A drop-in does not repeat the type of its unit.
	assert.Equal(t, []string{"cleanup.service.d/slow.conf:2"}, unitFindings(t, "cleanup.service.d/slow.conf", "[Service]\nTimeoutStartSec=5h\n"))
}

func TestRunKilledByDeadlineUnitLegit(t *testing.T) {
	for _, line := range []string{
		"", "TimeoutStartSec=infinity", "TimeoutStartSec=0", "TimeoutStartSec=2min", "TimeoutStartSec=120", "TimeoutStartSec=29min",
		"TimeoutStartSec=3h\nTimeoutStartSec=infinity", "TimeoutSec=2h\nTimeoutStartSec=5min", "TimeoutStopSec=2h",
		"# TimeoutStartSec=3h", "; TimeoutStartSec=3h", "TimeoutStartSec=@LIMIT@", "[Install]\nTimeoutStartSec=3h",
		"Environment=NOTE=long \\\nTimeoutStartSec=3h",
		"# nolint:run-killed-by-deadline the check saves each finished part\nTimeoutStartSec=3h",
	} {
		source := oneshotHead + "ExecStart=/usr/local/bin/check --all\n" + line + "\n"
		assert.Empty(t, unitFindings(t, "deploy/nightly.service", source), line)
	}
	// The start of a server is no run: the deadline ends with it.
	for _, kind := range []string{"", "Type=simple\n", "Type=notify\n"} {
		assert.Empty(t, unitFindings(t, "app.service", "[Service]\n"+kind+"ExecStart=/srv/app serve\nTimeoutStartSec=1h\n"), kind)
	}
	// A configuration file that is no drop-in of a service.
	assert.Empty(t, unitFindings(t, "etc/app.conf", "[Service]\nTimeoutStartSec=5h\n"))
}

// Repro from a real project: a script puts together the text of a command for
// another host, each job under timeout 1200; a job that was only slow was
// killed, and the whole batch returned an error.
func TestRunKilledByDeadlineLongScript(t *testing.T) {
	shellWanted(t, deadlineRule, "batch.sh", `#!/bin/bash
cmd='mkdir -p out; pids=();'
while read -r port name; do
	cmd+=" timeout --signal=TERM --kill-after=60 1200 tools/trace.sh -p $port -o $name" # want
	cmd+=" -e LOOP=1"
	cmd+=" </dev/null & pids+=(\$!);"
done <"$1"
ssh host "$cmd"
timeout 20m tools/collect.sh "$1" # want
timeout 10m bash "$dir/collect.sh" # want
timeout 20m bash -c 'exec ./collect.sh "$@"' _ "$@" # want
timeout "${LIMIT:-1h}" ./collect.sh # want
timeout 1h ssh host 'cd /app && ./collect.sh' # want
job="cd /app
timeout 0.5h ./collect.sh" # want
run_on host "$job"
local_job='timeout 5m npm run build' # want
$local_job
# One command or a wait, no run.
timeout 5m ./collect.sh
timeout 599 ./collect.sh
timeout 20m ./wait-for-app.sh
timeout 20m ./check-status.sh
timeout 0 ./collect.sh
timeout inf ./collect.sh
timeout "$UNKNOWN" ./collect.sh
timeout "$UNKNOWN" "$@"
timeout 4h pidstat -d -l 60
timeout 1h tail -f app.log
probe="timeout 30 ./collect.sh"
eval "$probe"
# A text that is only printed is no command.
examples='Examples:
  timeout 1200 ./collect.sh'
printf '%s\n' "$examples"
unused='timeout 1200 ./collect.sh'
`)
	// The script may set the variable in a branch, and a comment sets nothing:
	// a deadline whose length the call does not show still stops the build.
	shellWanted(t, deadlineRule, "branch.sh", `#!/bin/bash
LIMIT=30
if [[ $CI ]]; then
	LIMIT=0
fi
# LIMIT=0 disables the deadline
timeout "$LIMIT" make build # want
timeout "$LIMIT" ./deploy.sh # want
`)
	shellWanted(t, deadlineRule, "collect_test.sh", `#!/bin/bash
timeout 20m ./collect.sh
cmd="timeout 20m ./collect.sh"
`)
	shellWanted(t, deadlineRule, "tests/load.sh", `#!/bin/bash
timeout 20m bash "$root/bin/collect.sh"
`)
}
