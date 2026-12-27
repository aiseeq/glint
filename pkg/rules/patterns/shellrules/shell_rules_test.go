package shellrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A pattern naming the script itself, with no wrapper shell: the message
// names the script, and the advice is not the class that cures a wrapper.
func TestShellPgrepOwnScriptMessage(t *testing.T) {
	rule, ok := rules.Get("shell-pgrep-matches-own-wrapper")
	require.True(t, ok)
	ctx := rulestest.TextFile(t, "stream-watch.sh", "#!/bin/bash\nP=$(pgrep -f stream-watch.sh)\n")
	violations := rule.AnalyzeFile(ctx)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "command line of this script (bash stream-watch.sh)")
	assert.NotContains(t, violations[0].Message, "another shell")
	assert.NotContains(t, violations[0].Suggestion, "[s]")
}

// The status after a pipeline is the last command's: tee succeeds, and the
// failed test run passes the target.
func TestShellStatusOfPipeTail(t *testing.T) {
	assert.Equal(t, []string{"Makefile:2", "run.sh:3"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
		"Makefile": `test-unit:
  @(cd web && npx jest 2>&1 | tee -a ../logs/unit.log); code=$$?; \
  exit $$code
test-safe:
  @set -o pipefail; go test ./... | tee log; code=$$?; exit $$code
test-status:
  @go test ./... | tee log; code=$${PIPESTATUS[0]}; exit $$code
test-grep:
  @go test ./... | grep -v noise; code=$$?
`,
		"run.sh": `#!/bin/sh
go test ./... | tee out.log
if [ $? -ne 0 ]; then
  exit 1
fi
`,
	}))
	// A recipe written as bash -c '...' is the script bash runs.
	assert.Equal(t, []string{"Makefile:5"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
		"Makefile": `test-all:
  @bash -c ' \
  echo "start $$(date '"'"'+%H:%M'"'"')"; \
  cd backend && go test ./tests/integration 2>&1 | tee a.log >/dev/null; \
  result=$$?; \
  exit $$result \
  '
`,
	}))
	assert.Empty(t, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
		"Makefile": `SHELL := /bin/bash
.SHELLFLAGS := -eo pipefail -c
test:
  @go test ./... | tee log; code=$$?; exit $$code
`,
	}))
}

// app-2>/dev/null passes "app-2" to docker and sends stdout to /dev/null.
func TestShellRedirectGluedToWord(t *testing.T) {
	assert.Equal(t, []string{"Makefile:2", "stop.sh:1"}, patterntest.ShellFindings(t, "shell-redirect-glued-to-word", map[string]string{
		"Makefile": `stop:
  docker stop app-2>/dev/null || true
  docker rm app 2>/dev/null || true
  echo "file-2>x"
`,
		"stop.sh": "docker rm -f worker_1>/dev/null\nls dir 1>&2\n",
	}))
}

// The test reads $version before the same recipe line sets it.
func TestMakeVariableReadBeforeAssignment(t *testing.T) {
	assert.Equal(t, []string{"Makefile:2", "Makefile:8"}, patterntest.ShellFindings(t, "make-variable-read-before-assignment", map[string]string{
		"Makefile": `deploy:
  @if [ -z "$$version" ]; then echo none; fi; version=$$(cat VERSION); echo $$version
  @for f in a b; do echo $$f; done
  @name=x; echo $$name
  @echo '$$later'; later=1
check:
  @bash -c ' \
  if [ "$$ok" = 1 ] && [ $$sec_result -eq 0 ]; then echo pass; fi; \
  run-security; sec_result=$$? \
  '
`,
	}))
}

// The log lines of a captured function end up in the value its caller uses
// as a path.
func TestShellCapturedFunctionWritesLogs(t *testing.T) {
	assert.Equal(t, []string{"deploy.sh:13", "deploy.sh:3"}, patterntest.ShellFindings(t, "shell-captured-function-writes-logs", map[string]string{
		"deploy.sh": `#!/bin/bash
log() {
  echo "[deploy] $*"
}
warn() { echo "warn: $*" >&2; }
current_version() {
  log "reading version"
  warn "x"
  cat /opt/app/VERSION
}
v=$(current_version)
image_id() {
  docker build -q . 2>&1
}
id=$(image_id)
log "done"
`,
	}))
	// A call that sends the log to stderr itself keeps the value clean.
	assert.Empty(t, patterntest.ShellFindings(t, "shell-captured-function-writes-logs", map[string]string{
		"quiet.sh": `log_error() { echo "[error] $1"; }
port_for() {
  case "$1" in
    blue) echo 8081 ;;
    *) log_error "unknown: $1" >&2; return 1 ;;
  esac
}
if ! check_port; then log_error "x" >&2; fi
p=$(port_for blue)
`,
	}))
}

func TestShellCapturedFunctionCompoundRedirects(t *testing.T) {
	assert.Empty(t, patterntest.ShellFindings(t, "shell-captured-function-writes-logs", map[string]string{
		"oneline.sh": `#!/bin/bash
job() {
  local name=$1 brief=$2 out=$3 b tmp
  b=/tmp/$name.md
  tmp=$(mktemp "/tmp/.$name.XXXXXX") || return 1
  if grep -qxF "$H" "$brief"; then cat "$brief"; else cat "$brief"; printf 'Result file: %s\\n' "$out"; fi > "$tmp" &&
    mv "$tmp" "$b" || { rm -f "$tmp"; return 1; }
  echo "$b"
}
id=$(job a /tmp/b /tmp/c) || exit 1
echo "$id"
grouped() {
  local brief=$1 out=$2 tmp=$3
  { cat "$brief"; printf 'Result file: %s\\n' "$out"; } > "$tmp" &&
    echo "$tmp"
}
x=$(grouped a b c)
echo "$x"
`,
		"arith.sh": `#!/bin/bash
job() {
  local out=$1 f=$2 n
  n=$((1 << 2))
  if true; then
    printf 'Result file: %s\\n' "$out"
  fi > "$f"
  echo "$out"
}
x=$(job a b)
echo "$x"
`,
		"subshell.sh": `#!/bin/bash
job() {
  local out=$1 f=$2
  if true; then
    (cd /tmp && make)
    printf 'Result file: %s\\n' "$out"
  fi > "$f"
  echo "$out"
}
x=$(job a b)
echo "$x"
`,
		"multi.sh": `#!/bin/bash
ml_if() {
  local brief=$1 out=$2 tmp=$3
  if grep -q x "$brief"; then
    printf 'Result file: %s\\n' "$out"
  fi > "$tmp"
  echo "$tmp"
}
ml_group() {
  local brief=$1 out=$2 tmp=$3
  {
    printf 'Result file: %s\\n' "$out"
  } > "$tmp"
  echo "$tmp"
}
ml_while() {
  local out=$1 tmp=$2
  while read -r l; do printf 'Result file: %s\\n' "$l"; done < "$out" > "$tmp"
  echo "$tmp"
}
a=$(ml_if a b c); b=$(ml_group a b c); c=$(ml_while a b)
echo "$a $b $c"
`,
	}))
	assert.Equal(t, []string{"negative.sh:10", "negative.sh:16", "negative.sh:28", "negative.sh:4"}, patterntest.ShellFindings(t, "shell-captured-function-writes-logs", map[string]string{
		"negative.sh": `#!/bin/bash
plain_if() {
  local out=$1
  if [ -n "$out" ]; then printf 'Result file: %s\\n' "$out"; fi
  echo "$out"
}
err_if() {
  local out=$1 err=$2
  if [ -n "$out" ]; then
    printf 'Result file: %s\\n' "$out"
  fi 2> "$err"
  echo "$out"
}
in_while() {
  local in=$1
  while read -r l; do printf 'Result file: %s\\n' "$l"; done < "$in"
  echo "$in"
}
piped_group() {
  local out=$1
  { printf 'Result file: %s\\n' "$out"; } | tee /dev/null
  echo "$out"
}
nested_inner_only() {
  local out=$1 tmp=$2
  if [ -n "$out" ]; then
    { printf 'Saved: %s\\n' "$out"; } > "$tmp"
    printf 'Result file: %s\\n' "$out"
  fi
  echo "$out"
}
a=$(plain_if x); b=$(err_if x y); c=$(in_while x); d=$(piped_group x); e=$(nested_inner_only x y)
echo "$a $b $c $d $e"
`,
	}))
	assert.Equal(t, []string{"after-close.sh:16", "after-close.sh:4", "after-close.sh:9"}, patterntest.ShellFindings(t, "shell-captured-function-writes-logs", map[string]string{
		"after-close.sh": `#!/bin/bash
 tail_after_fi() {
  local out=$1 tmp=$2
  if [ -n "$out" ]; then printf 'Saved: %s\\n' "$out"; fi > "$tmp"; printf 'Result file: %s\\n' "$out"
  echo "$out"
}
tail_after_brace_var() {
  local out=$1 tmp=$2
  echo ${out} > "$tmp"; printf 'Result file: %s\\n' "$out"
  echo "$out"
}
tail_after_multiline() {
  local out=$1 tmp=$2
  {
    printf 'Saved: %s\\n' "$out"
  } > "$tmp"; printf 'Result file: %s\\n' "$out"
  echo "$out"
}
a=$(tail_after_fi x y); b=$(tail_after_brace_var x y); c=$(tail_after_multiline x y)
echo "$a $b $c"
`,
	}))
}

func TestShellCapturedFunctionRedirectParserBoundaries(t *testing.T) {
	assert.Equal(t, []string{
		"brace_word.sh:5",
		"done_argument.sh:5",
		"esac_argument.sh:6",
		"fd_restore.sh:5",
		"fi_argument.sh:5",
		"fi_dup_order.sh:5",
		"fi_dup_order.sh:6",
		"file_then_fd3.sh:5",
		"heredoc_dash.sh:8",
		"heredoc_valid.sh:7",
		"inside_fd3.sh:5",
		"nested_fd3.sh:6",
	}, patterntest.ShellFindings(t, "shell-captured-function-writes-logs", map[string]string{
		"brace_word.sh": `#!/bin/bash
job() {
  local out=abc f=/dev/null
echo { > "$f"
printf "Result file: %s\\n" "$out"
echo } > "$f"
  echo "$out"
}
x=$(job)
echo "$x"
`,
		"done_argument.sh": `#!/bin/bash
job() {
  local out=abc f=/dev/null
while read -r x; do
  printf "Result file: %s\\n" "$out"
  echo done > "$f"
done < /dev/null
  echo "$out"
}
x=$(job)
echo "$x"
`,
		"esac_argument.sh": `#!/bin/bash
job() {
  local out=abc f=/dev/null
case "$out" in
 *)
  printf "Result file: %s\\n" "$out"
  echo esac > "$f"
 ;;
esac
  echo "$out"
}
x=$(job)
echo "$x"
`,
		"fi_argument.sh": `#!/bin/bash
job() {
  local out=abc f=/dev/null
if true; then
  printf "Result file: %s\\n" "$out"
  echo fi > "$f"
fi
  echo "$out"
}
x=$(job)
echo "$x"
`,
		"fi_dup_order.sh": `#!/bin/bash
job() {
  local out=abc f=/dev/null
if true; then
  printf "Result file: %s\\n" "$out"
fi 2>&1 >&2
  echo "$out"
}
x=$(job)
echo "$x"
`,
		"fd_restore.sh": `#!/bin/bash
job() {
  local out=abc f=/dev/null
if true; then
  printf "Result file: %s\\n" "$out"
fi >&2 1>&3
  echo "$out"
}
x=$(job 3>&1)
echo "$x"
`,
		"file_then_fd3.sh": `#!/bin/bash
job() {
  local out=abc f=/dev/null
if true; then
  printf "Result file: %s\\n" "$out"
fi > "$f" 1>&3
  echo "$out"
}
x=$(job 3>&1)
echo "$x"
`,
		"heredoc_dash.sh": "#!/bin/bash\njob() {\n  local out=abc f=/dev/null\nif true; then\n\tcat <<-EOF > \"$f\"\n\tfi\n\tEOF\n  printf \"Result file: %s\\\\n\" \"$out\"\nfi\n  echo \"$out\"\n}\nx=$(job)\necho \"$x\"\n",
		"heredoc_valid.sh": `#!/bin/bash
job() {
  local out=abc f=/dev/null
cat <<EOF > "$f"
if
EOF
printf "Result file: %s\\n" "$out"
echo fi > "$f"
  echo "$out"
}
x=$(job)
echo "$x"
`,
		"inside_fd3.sh": `#!/bin/bash
job() {
  local out=abc f=/dev/null
if true; then
  printf "Result file: %s\\n" "$out" 1>&3
fi > "$f"
  echo "$out"
}
x=$(job 3>&1)
echo "$x"
`,
		"nested_fd3.sh": `#!/bin/bash
job() {
  local out=abc f=/dev/null
if true; then
  {
    printf "Result file: %s\\n" "$out"
  } 1>&3
fi > "$f"
  echo "$out"
}
x=$(job 3>&1)
echo "$x"
`,
	}))
	assert.Empty(t, patterntest.ShellFindings(t, "shell-captured-function-writes-logs", map[string]string{
		"silenced-extra.sh": `#!/bin/bash
job() {
  local out=abc
  if true; then
    printf "Result file: %s\\n" "$out"
  fi >&2 2>&1
  while false; do
    printf "Result file: %s\\n" "$out"
  done > /dev/null &
  echo "$out"
}
x=$(job)
echo "$x"
`,
	}))
}

// A bare wait returns 0 whatever the jobs returned.
func TestShellWaitIgnoresJobStatus(t *testing.T) {
	// wait "$pid" || true is not reported: the jobs may pass their outcome
	// through result files.
	assert.Equal(t, []string{"Makefile:11", "Makefile:5", "build.sh:3"}, patterntest.ShellFindings(t, "shell-wait-ignores-job-status", map[string]string{
		"build.sh": "build_a &\nbuild_b &\nwait\nwait \"$pid\" || true\n",
		"one.sh":   "build_a\nwait\n",
		"Makefile": `build:
  @wait
  @a & pa=$$!; b & pb=$$!; wait $$pa && wait $$pb
build-all:
  @a & b & wait
sync:
  @( \
    scp a host:/x/ & \
    scp b host:/x/ & \
    # wait for both \
    wait \
  ) || exit 1; \
  wait $$PID_A $$PID_B || true
`,
	}))
}

func TestSecretFileBackupLeftBesideOriginal(t *testing.T) {
	assert.Equal(t, []string{"copy.sh:1", "remote.sh:3", "rotate.sh:3"}, patterntest.ShellFindings(t, "secret-file-backup-left-beside-original", map[string]string{
		"rotate.sh": `#!/bin/sh
ENV_FILE=/srv/app/.env
cp -p "$ENV_FILE" "$ENV_FILE.bak-$(date +%Y%m%d)"
`,
		"copy.sh": `cp .env .env.orig
`,
		"remote.sh": `SECRET_PATH="/srv/app/.env.monitor"
ssh "$HOST" "set -e
sudo cp -p $SECRET_PATH $SECRET_PATH.bak-\\$(date +%Y%m%d-%H%M%S)
sudo sed -i '/^EMAIL_/d' $SECRET_PATH"
`,
	}))
	assert.Empty(t, patterntest.ShellFindings(t, "secret-file-backup-left-beside-original", map[string]string{
		"fixed.sh": `ENV_FILE=/srv/app/.env
backup_dir=$(mktemp -d)
cp "$ENV_FILE" "$backup_dir/env"
rm -f "$backup_dir/env"
`,
		"trap-cleanup.sh": `ENV_FILE=/srv/app/.env
trap 'rm -f "$ENV_FILE.bak"' EXIT
cp "$ENV_FILE" "$ENV_FILE.bak"
`,
		"ordinary.sh": `cp app.conf app.conf.bak
cp report.txt report.txt.bak
cp .env.example .env.example.bak
`,
	}))
	assert.Empty(t, patterntest.ShellFindings(t, "secret-file-backup-left-beside-original", map[string]string{
		"templates.sh": `cp credentials.json.example credentials.json.example.bak
ENV_FILE=.env.dist
cp "$ENV_FILE" "$ENV_FILE.bak"
cp .env.production.example .env.production.example.bak
ENV_FILE=.env.production.example
cp "$ENV_FILE" "$ENV_FILE.bak"
`,
	}))
}

// The check compares the version with the literal the script itself set.
func TestShellCheckAgainstOwnLiteral(t *testing.T) {
	assert.Equal(t, []string{"verify.sh:4"}, patterntest.ShellFindings(t, "shell-check-against-own-literal", map[string]string{
		"verify.sh": `#!/bin/bash
check_version() {
  local current_version="14"  # from the logs
  if [[ "$current_version" != "14" ]]; then
    exit 1
  fi
}
`,
		"modes.sh": `if [ -f blue ]; then
  MODE="blue"
else
  MODE="green"
fi
if [ "$MODE" != "green" ]; then echo blue; fi
STATUS="unknown"
STATUS=$(curl -s localhost/health)
if [ "$STATUS" != "unknown" ]; then echo ok; fi
`,
	}))
}

// gosec || true lets the security target pass whatever gosec finds.
func TestShellCheckFailureIgnored(t *testing.T) {
	assert.Equal(t, []string{"Makefile:2", "Makefile:3", "Makefile:4", "Makefile:5", "audit.sh:1"}, patterntest.ShellFindings(t, "shell-check-failure-ignored", map[string]string{
		"Makefile": `security:
  gosec ./... || true
  cd web && npm audit --audit-level=high || (echo "audit failed"; exit 0)
  -govulncheck ./...
  trivy fs . || echo "trivy found issues"
  golangci-lint run || exit 1
  gosec ./...
`,
		"audit.sh": "npm audit || :\n",
	}))
}

// psql goes on after a failed statement and exits 0.
func TestPsqlScriptWithoutOnErrorStop(t *testing.T) {
	assert.Equal(t, []string{"migrate.sh:1", "migrate.sh:2", "migrate.sh:3"}, patterntest.ShellFindings(t, "psql-script-without-on-error-stop", map[string]string{
		"migrate.sh": `psql -h db -U app -f schema.sql
cat seed.sql | ssh host "psql -U app app"
psql app < data.sql
psql -v ON_ERROR_STOP=1 -f schema.sql
psql -c "select 1"
cat > "$BIN/psql" <<'STUB'
`,
		"query.sh": `psql_args=(-U app -v ON_ERROR_STOP=1)
printf 'BEGIN;\n%s\nCOMMIT;\n' "$q" | psql "${psql_args[@]}"
psql "${psql_args[@]}" -f schema.sql
`,
	}))
}

// The word psql in the text grep looks for, echo prints or logger records starts nothing; a
// here-string or a file after it is grep's own input.
func TestPsqlInTheTextOfAnotherCommand(t *testing.T) {
	assert.Equal(t, []string{"run.sh:1", "run.sh:10", "run.sh:2", "run.sh:3", "run.sh:4", "run.sh:5", "run.sh:6", "run.sh:9", "traced.sh:5"}, patterntest.ShellFindings(t, "psql-script-without-on-error-stop", map[string]string{
		"check.sh": `grep -q 'psql exit 23' <<< "$out" || fail "no exit code of the load: $out"
if ! grep -q "psql failed" < "$log"; then exit 1; fi
sudo grep -c psql < /etc/services
echo "usage: psql -f schema.sql"
printf '%s\n' "run psql < data.sql first"
sed -n 1p "$log" | grep 'psql -f'
logger 'usage: psql -f schema.sql'
sudo logger -t load "psql -f schema.sql failed"
`,
		"run.sh": `sudo -u postgres psql -f schema.sql
docker exec -i db psql -U app < data.sql
echo "loaded: $(psql -f schema.sql)"
grep -q done <<< "$(psql -f schema.sql)"
echo "psql -f schema.sql" | ssh host bash
psql app <<EOF
select 1;
EOF
grep psql <(psql -f schema.sql 2>&1)
logger "loaded: $(psql -f schema.sql)"
`,
		"traced.sh": `logger() {
  echo "+ $*"
  "$@"
}
logger psql -f schema.sql
`,
	}))
}

// A failed read falls back to the old version, and the deploy records it as
// the new one.
func TestShellFailureFallbackValue(t *testing.T) {
	assert.Equal(t, []string{"sync.sh:1"}, patterntest.ShellFindings(t, "shell-failure-fallback-value", map[string]string{
		"sync.sh": "new_version=$(ssh host cat /opt/app/VERSION || echo \"$old_version\")\nx=$(cat f || echo \"\")\ny=$(cat f) || exit 1\n",
	}))
}

// After 30 failed health checks the switch still happens.
func TestShellPollLoopFallsThrough(t *testing.T) {
	assert.Equal(t, []string{"switch.sh:1"}, patterntest.ShellFindings(t, "shell-poll-loop-falls-through", map[string]string{
		"switch.sh": `for i in $(seq 1 30); do
  if curl -fs localhost:8081/health; then
    break
  fi
  sleep 2
done
switch_traffic green
`,
		"checked.sh": `for i in $(seq 1 30); do
  curl -fs localhost/health && break
  sleep 2
done
if ! curl -fs localhost/health; then exit 1; fi
ready=0
for i in {1..10}; do
  if pg_isready; then ready=1; break; fi
  sleep 1
done
[ "$ready" = 1 ] || exit 1
for i in $(seq 1 15); do
  kill -0 $PID || break
  if [ $i -eq 8 ]; then kill -9 $PID; fi
  sleep 0.1
done
rm -f pidfile
for i in $(seq 1 30); do
  if curl -fs localhost/health; then break; fi
  sleep 1
  if [ $i -gt 29 ]; then echo "timeout" >&2; return 1; fi
done
next_step
`,
	}))
}

// The build runs once; after the sources change the stale binary stays.
func TestShellBuildSkippedWhenBinaryExists(t *testing.T) {
	assert.Equal(t, []string{"Makefile:2"}, patterntest.ShellFindings(t, "shell-build-skipped-when-binary-exists", map[string]string{
		"Makefile": `tool:
  @if [ ! -x bin/tool ]; then go build -o bin/tool ./cmd/tool; fi
  @if [ ! -x bin/gen ]; then go install golang.org/x/tools/cmd/gen@latest; fi
  @if [ ! -x bin/x ] || [ cmd/x/main.go -nt bin/x ]; then go build -o bin/x ./cmd/x; fi
  @hash=$$(find . -name '*.go' | xargs cat | sha256sum); \
  if [ ! -f bin/app ] || [ "$$hash" != "$$(cat .hash)" ]; then go build -o bin/app ./cmd/app; fi
`,
	}))
}

// Overwriting a running binary in place: the service on the host crashes or
// runs a half-written file.
func TestShellBinaryCopiedOverInPlace(t *testing.T) {
	assert.Equal(t, []string{"Makefile:2"}, patterntest.ShellFindings(t, "shell-binary-copied-over-in-place", map[string]string{
		"Makefile": `deploy-agent:
  scp bin/agent $(HOST):/opt/app/bin/agent
  scp bin/agent $(HOST):/opt/app/bin/agent.new && ssh $(HOST) mv /opt/app/bin/agent.new /opt/app/bin/agent
  scp bin/agent $(HOST):/tmp/agent
  scp bin/agent $(HOST):/opt/app/bin/ ; ssh $(HOST) 'install -m 755 x y'
`,
	}))
}

// The local env file reaches the remote host, including when staged for merging.
func TestShellLocalEnvCopiedToRemote(t *testing.T) {
	assert.Equal(t, []string{"deploy.sh:1", "deploy.sh:2", "deploy.sh:5"}, patterntest.ShellFindings(t, "shell-local-env-copied-to-remote", map[string]string{
		"deploy.sh": "scp .env \"$HOST:/opt/app/.env\"\nrsync -az ./.env.prod $HOST:/opt/app/\nscp .env.example $HOST:/opt/app/\nscp $HOST:/opt/app/.env ./backup.env\nscp .env $HOST:/opt/app/shared/.env.new &\n",
	}))
}

// A sibling script renamed away: the rollback fails exactly when it is needed.
func TestShellScriptReferenceMissing(t *testing.T) {
	assert.Equal(t, []string{"ops/rollback.sh:3"}, patterntest.ShellFindings(t, "shell-script-reference-missing", map[string]string{
		"ops/rollback.sh": `#!/bin/bash
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
"$SCRIPT_DIR/switch-nginx-fixed.sh" blue
"$SCRIPT_DIR/switch-nginx.sh" blue
if [ -x "$SCRIPT_DIR/optional.sh" ]; then "$SCRIPT_DIR/optional.sh"; fi
ssh host "$REMOTE_DIR/remote.sh"
"$OTHER/elsewhere.sh"
`,
		"ops/switch-nginx.sh": "echo switch\n",
	}))
}

// Script-looking text passed as an argument is data, while a shell source
// command is still a real sibling script reference.
func TestShellScriptReferenceMissingIgnoresQuotedData(t *testing.T) {
	assert.Equal(t, []string{"check.sh:4"}, patterntest.ShellFindings(t, "shell-script-reference-missing", map[string]string{
		"check.sh": `#!/bin/bash
deploy_with '# shellcheck source=helper.sh' '. "$(dirname "$0")/helper.sh"'
printf '#!/usr/bin/env bash\n. "$(dirname "$0")/helper.sh"\n' > mid.sh
. "$(dirname "$0")/missing.sh"
`,
	}))
}

// The database password is in the repository and in the process list.
func TestShellDBPasswordLiteral(t *testing.T) {
	assert.Equal(t, []string{"Makefile:2", "Makefile:3", "Makefile:4"}, patterntest.ShellFindings(t, "shell-db-password-literal", map[string]string{
		"Makefile": `migrate:
  ssh host "./migrate -db 'host=127.0.0.1 user=app password=app dbname=app sslmode=disable' up"
  PGPASSWORD=secret psql -h db -U app
  migrate -database postgres://app:app@localhost/app up
  PGPASSWORD="$$DB_PASSWORD" psql -h db
  migrate -database "postgres://app:$$DB_PASSWORD@localhost/app" up
  ./tool --password=$$PASS --user=x
`,
	}))
}

// A captured function ends in grep | head | cut without pipefail: an
// unreadable file (grep status 2) gives the caller an empty value and
// status 0, the same as a missing key. pipefail set only inside a heredoc
// for a remote shell does not cover the script.
func TestShellStatusOfPipeTailInCapturedFunction(t *testing.T) {
	assert.Equal(t, []string{"lib.sh:4"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
		"lib.sh": `#!/bin/bash
local_dsn() {
    if [ -n "${DSN:-}" ]; then printf '%s' "$DSN"; return; fi
    [ -f "$ROOT/.env" ] && grep -E '^DSN=' "$ROOT/.env" | head -1 | cut -d= -f2-
}
names() {
    printf '%s\n' a b c | sort
}
dsn="$(local_dsn)"
list="$(names)"
out=$(ssh_cmd "bash -s" <<'REMOTE'
set -euo pipefail
ls /srv
REMOTE
)
`,
	}))
	assert.Empty(t, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
		"lib.sh": `#!/bin/bash
set -o pipefail
local_dsn() {
    grep -E '^DSN=' "$ROOT/.env" | head -1 | cut -d= -f2-
}
dsn="$(local_dsn)"
`,
	}))
}

func TestShellStatusOfPipeTailCommentAtListBoundary(t *testing.T) {
	assert.Empty(t, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
		"top.sh":      "true;curl -fsS u | jq . # c\necho x\n",
		"block.sh":    "{ true;curl -fsS u | jq . # c\necho x\n}\n",
		"function.sh": "f() {\ntrue;curl -fsS u | jq . # c\necho x\n}\n",
	}))
}

func TestShellStatusOfPipeTailCommentInProcessSubstitution(t *testing.T) {
	assert.Equal(t, []string{"for.sh:2", "select.sh:2"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
		"for.sh":    "#!/bin/bash\nfor f in <(curl -fsS u | jq . # c\n); do echo a; echo b; done\n",
		"select.sh": "#!/bin/bash\nselect f in <(curl -fsS u | jq . # c\n); do echo a; echo b; done\n",
	}))
}

func TestShellStatusOfPipeTailHeredocBeforeExit(t *testing.T) {
	files := map[string]string{
		"top.sh":      "#!/bin/bash\ncat <<EOF; curl -fsS u | jq . # c\nbody\nEOF\nexit\n",
		"function.sh": "#!/bin/bash\nf() {\n  cat <<EOF; curl -fsS u | jq . # c\nbody\nEOF\n  exit\n}\n",
	}
	assert.Equal(t, []string{"function.sh:3", "top.sh:2"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", files))
}

// stderr merged into a captured value that is then compared exactly: a
// warning the remote prints ("could not change directory") makes the value
// match no case.
func TestShellCapturedStderrComparedExactly(t *testing.T) {
	assert.Equal(t, []string{"preflight.sh:3"}, patterntest.ShellFindings(t, "shell-captured-function-writes-logs", map[string]string{
		"preflight.sh": `#!/bin/bash
check() {
    result=$(ssh_cmd "sudo -u app psql '$DSN' -XqAt -c \"SELECT true\"" 2>&1) || rc=$?
    case "$result" in
        t) return 1 ;;
        f) return 0 ;;
    esac
    log=$(make build 2>&1)
    printf '%s\n' "$log"
}
`,
	}))
}

// A local variable of one function is not the variable another function
// compares, and a value assigned again is not the captured one.
func TestShellCapturedStderrComparedInItsScope(t *testing.T) {
	assert.Empty(t, patterntest.ShellFindings(t, "shell-captured-function-writes-logs", map[string]string{
		"scoped.sh": `#!/bin/bash
run_build() {
    local output
    output=$(make build 2>&1)
    printf '%s\n' "$output"
}
read_mode() {
    local output
    output=$(cat mode.txt)
    case "$output" in
        on) return 0 ;;
    esac
}
`,
		"reassigned.sh": `#!/bin/bash
out=$(make build 2>&1)
printf '%s\n' "$out"
out=$(cat mode.txt)
case "$out" in
    on) exit 0 ;;
esac
`,
	}))
	// A global set in one function is the value another one compares.
	assert.Equal(t, []string{"global.sh:3"}, patterntest.ShellFindings(t, "shell-captured-function-writes-logs", map[string]string{
		"global.sh": `#!/bin/bash
fetch_state() {
    state=$(remote_state 2>&1)
}
check_state() {
    case "$state" in
        ready) return 0 ;;
    esac
}
`,
	}))
}

// A function whose opening brace is followed only by a comment reads like
// one whose brace ends the line: the loop inside it is seen like any other,
// and so is a loop after it, which a brace taken for an unclosed group hid.
func TestShellGroupClosedByBraceOnItsOwnLine(t *testing.T) {
	assert.Equal(t, []string{"carousel.sh:10", "carousel.sh:3"}, patterntest.ShellFindings(t, "shell-poll-loop-falls-through", map[string]string{
		"carousel.sh": `wait_session() { # waits for the compositor
  local i
  for i in $(seq 1 40); do
    pgrep -x sway >/dev/null && break
    sleep 1
  done
  start_player
}

for i in $(seq 1 30); do
  curl -fs localhost/health && break
  sleep 2
done
switch_traffic
`,
	}))
}

// Two captured functions call one logger: its line is reported once, and the
// message names the first of them in the script, on every run.
func TestShellCapturedFunctionWritesLogsNamesFirstCaller(t *testing.T) {
	rule, ok := rules.Get("shell-captured-function-writes-logs")
	require.True(t, ok)
	source := `#!/bin/bash
log_info() { echo "[setup] $*"; }
find_config_dir() {
  log_info "looking for config"
  echo /etc/app
}
find_domain() {
  log_info "looking for domain"
  echo example.org
}
dir=$(find_config_dir)
domain=$(find_domain)
`
	for run := range 32 {
		violations := rule.AnalyzeFile(rulestest.TextFile(t, "setup.sh", source))
		require.Len(t, violations, 1)
		assert.Contains(t, violations[0].Message, "find_config_dir calls it", "run %d", run)
	}
}
