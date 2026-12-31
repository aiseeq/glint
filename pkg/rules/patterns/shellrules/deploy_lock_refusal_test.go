package shellrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/stretchr/testify/assert"
)

const lockRule = "deploy-lost-to-busy-lock"

func lockFindings(t *testing.T, files map[string]string) []string {
	t.Helper()
	return patterntest.ShellFindings(t, lockRule, files)
}

// Repro from a real project: the deploy built the image, sent it to the
// server and ran the switch there; a busy lock on the server ended the
// deploy, and the next one built and sent the image again.
func TestLockRefusalInScriptRunAfterWork(t *testing.T) {
	assert.Equal(t, []string{"ops/switch.sh:4"}, lockFindings(t, map[string]string{
		"ops/deploy.sh": `#!/bin/bash
docker save app:latest | gzip | ssh "$host" "gunzip | docker load" || exit 1
if ssh "$host" "cd $root && bash switch.sh --image '$image'"; then
  echo done
fi
`,
		"ops/switch.sh": `#!/bin/bash
fail() { echo "$1" >&2; exit 1; }
exec 200>"$lock"
if ! flock -n 200; then
  fail "another deploy runs"
fi
run_switch
`,
	}))
}

// The switch is run by a function of a sourced file, named after the options
// of source when it has any.
func TestLockRefusalThroughSourcedFunction(t *testing.T) {
	for _, source := range []string{". ops/vps/remote.sh", "source -- ops/vps/remote.sh", `source -p "$dir" remote.sh`} {
		assert.Equal(t, []string{"ops/vps/switch.sh:3"}, lockFindings(t, map[string]string{
			"ops/vps/deploy-test.sh": "#!/bin/bash\n" + source + `
docker build -t app .
if remote_switch "$host" "$version"; then echo ok; fi
`,
			"ops/vps/remote.sh": `remote_switch() {
  local host=$1 rc=0
  while true; do
    ssh -o BatchMode=yes "$host" "/opt/app/ops/vps/switch.sh --version $version" 2>"$pipe" || rc=$?
    break
  done
  return "$rc"
}
`,
			"ops/vps/switch.sh": `#!/bin/bash
exec 9>/var/lock/app
flock -w 30 9 || { echo busy; exit 1; }
`,
		}), source)
	}
}

func TestLockRefusalAfterOwnWork(t *testing.T) {
	shellWanted(t, lockRule, "deploy.sh", `#!/bin/bash
npm run build
flock -n 9 || exit 1 # want
`)
	shellWanted(t, lockRule, "deploy-main.sh", `#!/bin/bash
lock() { flock -w 60 9 || return 1; } # want
build() { go build ./...; }
main() {
  build
  lock || exit 1
}
main "$@"
`)
	shellWanted(t, lockRule, "deploy-else.sh", `#!/bin/bash
graft test
if flock -n 9; then # want
  echo got
else
  exit 3
fi
`)
}

// The forms of a try that gives up, each after the push of the image.
func TestLockRefusalForms(t *testing.T) {
	for _, try := range []string{
		"flock -n 9 || exit 1",
		"flock --timeout=30 9 || exit 1",
		"flock --wait 30 9 || exit 1",
		"flock -E 42 -n 9 || exit 42",
		"flock -w 5 9 || { echo busy; exit; }",
		"if ! flock -n 9; then exit 1; fi",
	} {
		shellWanted(t, lockRule, "deploy.sh", "#!/bin/bash\ndocker push app\n"+try+" # want\n")
	}
	// set -e ends the script on the failed try.
	shellWanted(t, lockRule, "deploy.sh", `#!/bin/bash
set -euo pipefail
docker push app
flock -n 9 # want
`)
	shellWanted(t, lockRule, "deploy.sh", `#!/bin/bash
set +e
docker push app
set -e
flock -n 9 # want
set +e
`)
	shellWanted(t, lockRule, "deploy.sh", `#!/bin/bash -e
docker push app
flock -n 9 # want
`)
	for _, try := range []string{
		"set -e\nif true; then\n  set +o errexit\nfi\nflock -n 9",
		"flock -n 9", // no set -e: the script goes on
		"! flock -n 9 || exit 1",
		"set -e; set +e\nflock -n 9",
		"flock 9 || exit 1",
		"flock -n 9 || exit 00",
		"flock -n 9 || echo busy",
		"flock -n 9 -c 'run' || true",
		// source with no file, or with an option it does not know, runs nothing.
		".\nflock -n 9 || echo busy",
		"source -x remote.sh\nflock -n 9 || echo busy",
	} {
		shellWanted(t, lockRule, "deploy.sh", "#!/bin/bash\ndocker push app\n"+try+"\n")
	}
}

// The function is walked again when the work done before it is another, or
// when its exit ends the script and not a subshell.
func TestLockRefusalInFunctionCalledTwice(t *testing.T) {
	for _, calls := range []string{
		"take\ndocker push app\ntake",
		"docker push app\n( take )\ntake",
	} {
		shellWanted(t, lockRule, "deploy.sh", `#!/bin/bash
take() {
  flock -n 9 || exit 1 # want
}
`+calls+"\n")
	}
}

// A script is walked on its own and again for the deploy that runs it.
func TestLockRefusalInScriptOfADeploy(t *testing.T) {
	assert.Equal(t, []string{"take.sh:2"}, lockFindings(t, map[string]string{
		"deploy.sh": "#!/bin/bash\nbash image.sh\n",
		"image.sh":  "#!/bin/bash\ndocker push app\nbash take.sh || exit 1\n",
		"take.sh":   "#!/bin/bash\nflock -n 9 || exit 1\n",
	}))
}

// The deploy goes on after the refusal, or the text does not tell that the
// work came before it.
func TestLockRefusalThatDoesNotEndTheDeploy(t *testing.T) {
	shellWanted(t, lockRule, "deploy-goes-on.sh", `#!/bin/bash
take_lock() { flock -w 30 9 || return 1; }
docker push app
if ! take_lock; then echo busy; fi
until (flock -n 9 || exit 1); do sleep 1; done
`)
	assert.Empty(t, lockFindings(t, map[string]string{
		"deploy.sh": `#!/bin/bash
docker save app | ssh "$host" "docker load"
until ssh "$host" "bash /app/switch.sh"; do echo busy; sleep 5; done
`,
		"switch.sh": "#!/bin/bash\nflock -n 9 || exit 1\n",
	}))
	shellWanted(t, lockRule, "deploy-modes.sh", `#!/bin/bash
if [ "$1" = build ]; then npm run build; fi
[ "$1" != push ] || docker push app
case $1 in
  test) graft test ;;
esac
if [ "$1" = deploy ]; then flock -n 9 || exit 1; fi
`)
	shellWanted(t, lockRule, "deploy-both.sh", `#!/bin/bash
if command -v zstd; then
  docker save app | zstd | ssh "$host" load
else
  docker save app | gzip | ssh "$host" load
fi
flock -n 9 || exit 1 # want
`)
}

// Two scripts of one name: the path tells which one the deploy runs.
func TestLockRefusalScriptByPath(t *testing.T) {
	assert.Equal(t, []string{"ops/switch.sh:2"}, lockFindings(t, map[string]string{
		"deploy.sh":       "#!/bin/bash\ndocker push app\nbash ops/switch.sh || exit 1\n",
		"ops/switch.sh":   "#!/bin/bash\nflock -n 9 || exit 1\n",
		"other/switch.sh": "#!/bin/bash\nflock -n 9 || exit 1\n",
	}))
}

func TestLockRefusalThatLosesNoWork(t *testing.T) {
	// At the entry, before any work.
	shellWanted(t, lockRule, "deploy-entry.sh", `#!/bin/bash
flock -n 9 || { echo busy; exit 1; }
npm run build
docker push app
`)
	// A wait with a message, and it goes on.
	shellWanted(t, lockRule, "deploy-wait.sh", `#!/bin/bash
npm run build
until flock -w 60 9; do echo "the lock is busy"; done
flock 8 || exit 1
flock -n 7 || exit 0
flock -n 6 || flock 6
`)
	// A branch that does not reach the lock.
	shellWanted(t, lockRule, "deploy-branch.sh", `#!/bin/bash
build() { npm run build; }
if [ "$1" = build ]; then
  build
  exit
fi
case $1 in
  push) docker push app; exit 0 ;;
esac
flock -n 9 || exit 1
`)
	shellWanted(t, lockRule, "deploy-die.sh", `#!/bin/bash
die() { echo "$*" >&2; exit 1; }
if ! npm run build; then
  die "no build"
fi
flock -n 9 || exit 1 # want
`)
	shellWanted(t, lockRule, "deploy-only.sh", `#!/bin/bash
finish() { npm run build; exit; }
[ -z "$1" ] || finish
flock -n 9 || exit 1
`)
	// The caller does its work after the script with the lock.
	assert.Empty(t, lockFindings(t, map[string]string{
		"deploy.sh": "#!/bin/bash\nbash tools/take.sh || exit 1\nnpm run build\n",
		"tools/take.sh": `#!/bin/bash
flock -n 9 || exit 1
`,
	}))
	// No deploy: the lock keeps a second measurement out.
	shellWanted(t, lockRule, "measure.sh", `#!/bin/bash
go build -o bin/measure ./cmd/measure
flock -n 9 || exit 2
`)
	// Two scripts of one name: the text does not tell which one runs.
	assert.Empty(t, lockFindings(t, map[string]string{
		"deploy.sh":    "#!/bin/bash\nnpm run build\nssh host \"bash /opt/run.sh\"\n",
		"a/run.sh":     "#!/bin/bash\nflock -n 9 || exit 1\n",
		"b/run.sh":     "#!/bin/bash\nflock -n 9 || exit 1\n",
		"lock_test.sh": "#!/bin/bash\nnpm run build\nflock -n 9 || exit 1\n",
	}))
}

// The options of docker stand before its command.
func TestLockRefusalAfterPushToAnotherHost(t *testing.T) {
	for command, found := range map[string]bool{"docker push app": true, "docker -H remote push image": true, "docker -H push images": false} {
		source := "#!/bin/bash\n" + command + "\nflock -n 9 || exit 1"
		if found {
			source += " # want"
		}
		shellWanted(t, lockRule, "deploy.sh", source+"\n")
	}
}
