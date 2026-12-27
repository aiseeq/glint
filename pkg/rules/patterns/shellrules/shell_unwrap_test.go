package shellrules

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
)

// commandWord gives the program behind the wrappers that run it, and the
// wrapper itself when it runs no program of its words.
func TestCommandWordBehindWrappers(t *testing.T) {
	for command, want := range map[string]string{
		"psql -c x":                             "psql",
		"if sudo psql":                          "psql",
		"PGPASSWORD=\"a b\" sudo psql":          "psql",
		"nohup psql":                            "psql",
		"stdbuf -oL psql":                       "psql",
		"env -iu HOME go test":                  "go",
		"exec -ca n go test":                    "go",
		"systemd-run --user --scope psql":       "psql",
		"timeout \"$T\" psql":                   "psql",
		"sudo -u -- X=1 psql":                   "X=1",
		"flock -w 30 /tmp/l psql":               "psql",
		"xargs -r psql":                         "psql",
		"env FOO-BAR=\"$X\" git fetch":          "git",
		"sudo -l psql":                          "sudo",
		"sudo -e /etc/hosts":                    "sudo",
		"command -v psql":                       "command",
		"nohup":                                 "nohup",
		"( sudo psql":                           "",
		"":                                      "",
		"FOO=1":                                 "FOO=1",
		"sudo -u \"$(id -un)\" \"/opt/a b\" -x": "\"/opt/a b\"",
	} {
		assert.Equal(t, want, commandWord(command), command)
	}
}

// unwrapStep keeps the text of the command as it is written.
func TestUnwrapStepKeepsText(t *testing.T) {
	program, via := unwrapStep("then  A=1 sudo  -u root\ttimeout 5   docker  logs 'a  b' 2>&1 ")
	assert.Equal(t, "docker  logs 'a  b' 2>&1", program)
	assert.Equal(t, []string{"sudo", "timeout"}, via)
}

// A producer behind any wrapper is still the producer of its pipeline.
func TestShellPipelineProducerBehindWrappers(t *testing.T) {
	shellWanted(t, "shell-status-of-pipe-tail", "load.sh", `#!/bin/bash
out=$(nohup psql -c "$q" | sort); [ -z "$out" ] && echo clean # want
out=$(stdbuf -oL psql -c "$q" | sort); [ -z "$out" ] && echo clean # want
out=$(psql -c "$q" | sudo xargs rm) || exit 1 # want
out=$(psql -c "$q" | timeout 60 xargs rm) || exit 1 # want
out=$(psql -c "$q" | timeout 60 rm) || exit 1
`)
}

// flock with a command wraps it: the lock not taken in time is still the
// failure that || true excuses.
func TestShellLockFailureIgnoredWithCommand(t *testing.T) {
	shellWanted(t, "shell-lock-failure-ignored", "lobby.sh", `#!/bin/bash
flock -w 30 /tmp/l make deploy || true # want
sudo flock -w 30 /tmp/l make deploy || true # want
flock -w 30 /tmp/l make deploy || exit 1
make deploy || true
`)
}

// The options of a wrapper may stand in one cluster, the last with a value.
func TestShellGrepFilterExitsBehindClusteredOptions(t *testing.T) {
	shellWanted(t, "shell-grep-filter-exits-on-empty", "list.sh", `#!/bin/bash
set -e
cat f | sudo -nu root grep -v x # want
cat f | sudo -nu root sort -u
`)
}

func TestShellCapturedLogsReaderBehindClusteredOptions(t *testing.T) {
	shellWanted(t, "shell-captured-function-writes-logs", "logs.sh", `#!/bin/bash
tail_logs() { sudo -nu root docker logs x 2>&1; }
nice_logs() { nohup nice -n 5 docker logs x 2>&1; }
own_logs() { sudo -nu root migrate x 2>&1; } # want
a=$(tail_logs)
b=$(nice_logs)
c=$(own_logs)
`)
}

func TestEffortBelowHighBehindWrappers(t *testing.T) {
	sh := rulestest.TextFile(t, "scripts/review.sh", `#!/bin/bash
sudo -nu bot claude -p --effort low "$p"
systemd-run --user --scope claude -p --effort low "$p"
timeout "$T" claude -p --effort low "$p"
env A.B="$X" claude -p --effort low "$p"
sudo -u "$user" claude -p --effort low "$p"
"$wrapper" claude -p --effort low "$p"
sudo "$option" claude -p --effort low "$p"
sudo -l claude --effort low
`)
	assert.Equal(t, []int{2, 3, 4, 5, 6}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(sh)))

	launch := rulestest.GoFile(t, "internal/judge/run.go", `package judge

import "os/exec"

func run(limit, wrapper, p string, args []string) {
	_ = exec.Command("sudo", "-nu", "bot", "claude", "--effort", "low", p).Run()
	_ = exec.Command("timeout", limit, "claude", "--effort", "low", p).Run()
	_ = exec.Command("systemd-run", "--scope", "codex", "exec", "-c", "model_reasoning_effort=low", p).Run()
	_ = exec.Command(wrapper, "claude", "--effort", "low", p).Run()
	_ = exec.Command("sudo", wrapper, "claude", "--effort", "low", p).Run()
	_ = exec.CommandContext()
	_ = exec.Command(args...)
}
`)
	assert.Equal(t, []int{6, 7, 8}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(launch)))
}

// The signal rule reads by itself the commands of a script that does not
// parse, and which documents an interpreter gets.
func TestCommandsInScriptBehindWrappers(t *testing.T) {
	for script, want := range map[string][]string{
		"kill 7":                                    {"kill 7"},
		"if ! X=1 kill 7":                           {"kill 7"},
		"sudo -nu root kill 7":                      {"kill 7"},
		"bash -c 'kill 7'":                          {"kill 7"},
		"bash -ec 'kill 7'":                         {"kill 7"},
		"bash -euo pipefail -c 'kill 7'":            {"kill 7"},
		"sudo -u root sh -c \"timeout 5 kill 7\"":   {"kill 7"},
		"trap 'kill 7' EXIT":                        {"kill 7"},
		"bash -oc pipefail 'kill 7'":                {"kill 7"},
		"bash script.sh -c 'kill 7'":                nil,
		"bash -c 'echo a' 'kill 7'":                 nil,
		"command -v kill":                           nil,
		"echo kill 7; bash; if":                     nil,
		"ssh host kill 7":                           nil,
		"kill 1; bash -xc 'true; kill 2' && kill 3": {"kill 1", "kill 2", "kill 3"},
	} {
		var got []string
		for _, command := range commandsInScript(script, 0, 0) {
			got = append(got, command.text)
			// The offset of a nested script is that of its quote.
			assert.Regexp(t, `^[ ']?kill `, script[command.offset:])
		}
		assert.Equal(t, want, got, script)
	}
	for line, want := range map[string]bool{
		"bash <<EOF":                true,
		"sudo -u root bash <<EOF":   true,
		"sudo -u bash cat <<EOF":    false,
		"timeout -k 5 60 sh <<EOF":  true,
		"nohup ssh host <<EOF":      true,
		"cat <<EOF":                 false,
		"cat <<EOF | sudo -n sh -s": true,
		"if":                        false,
	} {
		assert.Equal(t, want, shellHeredocFeedsInterpreter(line), line)
	}
}

func TestRunKilledByDeadlineScriptBehindShellOptions(t *testing.T) {
	shellWanted(t, "run-killed-by-deadline", "ci.sh", `#!/bin/bash
timeout 600 bash -euo pipefail deploy.sh # want
timeout 600 bash -x deploy.sh # want
timeout 600 bash "$DIR/deploy.sh" # want
timeout 600 bash -c 'echo deploy.sh'
timeout 600 bash -s deploy.sh
`)
}

func TestSignalImplicitTargetGoExecBehindWrappers(t *testing.T) {
	file, pkg := signalSourceTyped(t, "exec.go", `package sample

import "os/exec"

func run(user, option string) {
	_ = exec.Command("sudo", "-u", user, "sh", "-c", "kill 0").Run()
	_ = exec.Command("sudo", "-nu", "bot", "sh", "-c", "kill 0").Run()
	_ = exec.Command("timeout", "5", "/bin/bash", "-oc", "pipefail", "kill 0").Run()
	_ = exec.Command("bash", "-euo", "pipefail", "-c", "kill 0").Run()
	_ = exec.Command("sudo", option, "sh", "-c", "kill 0").Run()
	_ = exec.Command(option, "sh", "-c", "kill 0").Run()
	_ = exec.Command("sudo", "-l", "sh", "-c", "kill 0").Run()
	_ = exec.Command("bash", "-oc", "pipefail", "true", "kill 0").Run()
	_ = exec.Command("sudo", "-u", user).Run()
	_ = exec.Command("timeout", "5").Run()
	_ = exec.Command("bash", "kill 0").Run()
}
`)
	assert.Equal(t, []int{6, 7, 8, 9}, rulestest.ViolationLines(newSignalImplicitTargetRule().goTypedFile(file, pkg)))
}
