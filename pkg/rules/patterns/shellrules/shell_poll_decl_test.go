package shellrules

import "testing"

// A declaration or an assignment between a polling loop and the check of its
// outcome prepares the check: the command after it decides whether the
// timeout is handled.
func TestShellPollLoopFallsThroughDeclarationBeforeCheck(t *testing.T) {
	shellWanted(t, "shell-poll-loop-falls-through", "prepared.sh", `#!/bin/bash
restart_room() {
    local r=$1
    for i in $(seq 1 15); do docker ps --format '{{.Names}}' | grep -q "^$r" || break; sleep 2; done
    local names
    if names=$(docker ps --format '{{.Names}}'); then
        ! grep -q "^$r" <<< "$names" || echo "room $r still running" >&2
    else
        echo "docker ps failed: room $r not checked" >&2
    fi
}
wait_port() {
    for i in $(seq 1 30); do nc -z localhost "$1" && break; sleep 1; done
    local open=$(ss -ltn) state
    declare -i tries=30
    if ! grep -q ":$1 " <<< "$open"; then echo "port $1 closed" >&2; return 1; fi
}
wait_file() {
    for i in $(seq 1 30); do [ -s "$1" ] && break; sleep 1; done
    size=$(stat -c %s "$1" 2>/dev/null) # empty when missing
    [ -n "$size" ] || { echo "no $1" >&2; exit 1; }
}
probe_health() {
    for i in $(seq 1 15); do ready && break; sleep 2; done
    out=$(curl -sf http://h/health) || { echo "not ready" >&2; exit 1; }
}
probe_die() {
    for i in $(seq 1 15); do ready && break; sleep 2; done
    out=$(probe) || die "not ready"
}
probe_local() {
    for i in $(seq 1 15); do ready && break; sleep 2; done
    local out
    out=$(probe) || {
        echo "not ready" >&2
        return 1
    }
}
restart_room a; wait_port 80; wait_file /x; probe_health; probe_die; probe_local
`)
	// A declaration or assignment followed by no check leaves the timeout open.
	shellWanted(t, "shell-poll-loop-falls-through", "unchecked.sh", `#!/bin/bash
go_on() {
    for i in $(seq 1 15); do ready && break; sleep 2; done # want
    local names
    names=$(docker ps)
    echo "$names"
}
go_on
for i in $(seq 1 15); do ready && break; sleep 2; done # want
count=0
start_next
for i in $(seq 1 15); do ready && break; sleep 2; done # want
LC_ALL=C start_next
if [ -f /x ]; then echo x; fi
for i in $(seq 1 15); do ready && break; sleep 2; done # want
> /x
if [ -f /x ]; then echo x; fi
`)
}

// A text with no command or with two commands is not one preparing step.
func TestShellPollPreparesCheckOneCommand(t *testing.T) {
	for _, text := range []string{"# note", "", "a=1; start_next"} {
		if preparesCheck(text) {
			t.Errorf("preparesCheck(%q) = true", text)
		}
	}
}
