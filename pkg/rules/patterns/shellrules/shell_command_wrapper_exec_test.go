package shellrules

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// After exec no shell is left: the status of the command is that of the
// script, and nothing runs after it.
func TestShellExecStatusIsTheScripts(t *testing.T) {
	shellWanted(t, "shell-pipe-producer-stderr-discarded", "fetch.sh", `#!/bin/bash
curl -s "$URL/list" 2>/dev/null > "$list" # want
sudo curl -s "$URL/list" 2>/dev/null > "$list" # want
exec curl -s "$URL" 2>/dev/null > "$out"
`)
	shellWanted(t, "shell-loop-ignores-step-failure", "steps.sh", `#!/bin/bash
for i in 1 2 3; do
  if [ "$i" = "$last" ]; then exec ./last.sh > "log$i" 2>&1; fi
  nice ./step.sh > "log$i" 2>&1 # want
done
echo done
`)
}

// A script handed to a remote shell loses a failure only where a command may
// fail unseen before another one.
func TestRemoteScriptErrexitHandledFailures(t *testing.T) {
	shellWanted(t, "remote-multiline-script-without-errexit", "handled.sh", `#!/bin/bash
exec ssh "$HOST" "C=\$(docker ps -q --filter name=$pfx | head -1)
[ -n \"\$C\" ] || { echo 'no container' >&2; exit 1; }
exec docker exec -i \"\$C\" run.sh"
ssh "$HOST" 'cd /srv/app || exit 1
  make build || exit 1
  make install'
ssh "$HOST" 'dir=/srv/app
  make -C "$dir" install'
ssh "$HOST" 'C=$(docker ps -q | head -1)
  [[ -n $C ]] || exit 1
  docker exec -i "$C" run.sh || { echo "failed" >&2; exit 1; }'
`)
	shellWanted(t, "remote-multiline-script-without-errexit", "lost.sh", `#!/bin/bash
ssh "$HOST" 'C=$(docker ps -q | head -1) # want
  exec docker exec -i "$C" run.sh'
ssh "$HOST" 'C=$(docker ps -q | head -1) # want
  [ -n "$D" ] || exit 1
  exec docker exec -i "$C" run.sh'
ssh "$HOST" 'C=$(docker ps -q | head -1) # want
  [ -n "$C" ] || echo "no container"
  exec docker exec -i "$C" run.sh'
ssh "$HOST" 'C=$(docker ps -q | head -1) # want
  [ -n "$C" ] && echo "$C"
  exec docker exec -i "$C" run.sh'
ssh "$HOST" 'C=$(docker ps -q | head -1) # want
  [ -n "$C" ] && exit 1
  exec docker exec -i "$C" run.sh'
ssh "$HOST" 'cd /srv/app || exit 1 # want
  make build
  make install'
ssh "$HOST" 'cd /srv/app || exit 1 && make build # want
  make install'
ssh "$HOST" 'C=$(docker ps -q | head -1) # want
  [ -n "$C" ] && exit 3'
exec ssh "$HOST" 'cd /srv/app # want
  make install'
ssh "$HOST" 'C=$(git rev-parse HEAD) # want
  docker run "app:$C" || exit 1'
ssh "$HOST" 'if [ -d /srv/app ]; then # want
    cd /srv/app
    make install
  fi'
ssh "$HOST" 'cd /srv/app || exit 1 # want
  for target in build install; do
    make "$target"
    echo "$target"
  done'
ssh "$HOST" 'cd /srv && { # want
    make build
    make install
  }'
ssh "$HOST" 'dir=/srv/app # want
  cd "$dir" && { make build
    make install
    exit 0; }'
ssh "$HOST" '{ # want
    cd /srv/app
    make install
  } || exit 1'
ssh "$HOST" 'cd /srv/app || { # want
    mkdir /srv/app
    cd /srv/app
  }
  make install'
ssh "$HOST" 'dir=/srv/app # want
  (cd "$dir"
    make install)'
ssh "$HOST" 'cat hosts | while read -r host; do # want
    ping "$host"
    echo "$host"
  done'
ssh "$HOST" 'case $1 in # want
    a) cd /srv/app
      make install ;;
  esac'
ssh "$HOST" 'cd /srv/app || exit 1 # want
  make install )'
`)
}

// The options before the script of bash -c, and what they turn on.
func TestShellCScriptOptions(t *testing.T) {
	shellWanted(t, "remote-multiline-script-without-errexit", "options.sh", `#!/bin/bash
bash -xc 'cd /srv/app # want
  make install'
bash -o pipefail -c 'cd /srv/app # want
  make install'
sudo /bin/bash -c 'cd /srv/app # want
  make install'
docker exec app sh -c 'cd /srv/app # want
  make install'
(bash -c 'cd /srv/app # want
  make install')
cmd=(bash -c 'cd /srv/app # want
  make install')
docker exec "$(docker ps -q | head -1)" sh -c 'cd /srv/app # want
  make install'
docker exec $(docker ps -q | head -1) sh -c 'cd /srv/app # want
  make install'
id="$(ssh "$(cat host)" "$(cat dir)/run" bash -c 'cd /srv/app # want
  make install')"
diff want <(bash -c 'cd /srv/app # want
  make install')
ssh "$HOST" bash -ec 'cd /srv/app # want
  make install'
bash -ec 'cd /srv/app
  make install'
bash -o errexit -c 'cd /srv/app
  make install'
ssh "$HOST" 'sudo bash -e -c "cd /srv/app
  make install"'
bash run.sh 'first
  second'
bash -c 'make install' 'first
  second'
bash_run -c 'first
  second'
`)
	shellWanted(t, "shell-c-script-split-by-quote", "split.sh", `#!/bin/bash
bash -ec 'jq -e '.data.healthy == true' out.json' # want
bash -o pipefail -c 'jq -e '.data.healthy == true' out.json' # want
sudo -u "$(id -un)" bash -c 'jq -e '.data.healthy == true' out.json' # want
bash -c 'echo "$0 $1"' 'a'b c
echo "bash -c 'a 'b c' d"
out="$(bash -c 'echo hi') done"
sleep 1; \
  bash -c 'jq -e '.data.healthy == true' out.json' # want
`)
	shellWanted(t, "shell-c-script-split-by-quote", "wrapper.sh", `#!/bin/bash
remote_sudo() { remote "sudo bash -ec '$*'"; } # want
said() { remote "echo '$*'"; }
direct() { bash -c '$*'; }
direct "grep DSN $ENV_FILE | sed 's/x/y/'"
remote_sudo "grep DSN $ENV_FILE | sed 's/x/y/'"
said "grep DSN $ENV_FILE | sed 's/x/y/'"
`)
}

// A command inside the script of bash -c stands where the script does,
// whatever options come before it.
func TestShellCommandsOffsetInScript(t *testing.T) {
	for _, line := range []string{"bash -c 'kill 7'", "bash -o pipefail -c 'kill 7'", "sudo sh -e -c 'kill 7'"} {
		commands := shellCommands(line)
		require.Len(t, commands, 1, line)
		assert.Equal(t, strings.Index(line, "'"), commands[0].offset, line)
	}
}
