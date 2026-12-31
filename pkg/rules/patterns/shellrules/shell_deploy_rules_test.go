package shellrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/stretchr/testify/assert"
)

// Under set -e a failed command before the last && does not stop the script:
// the success log after the list is printed whatever happened.
func TestShellAndListFailurePasses(t *testing.T) {
	assert.Equal(t, []string{"switch.sh:12", "switch.sh:6"}, patterntest.ShellFindings(t, "shell-and-list-failure-passes", map[string]string{
		"switch.sh": `#!/bin/bash
set -euo pipefail

switch_proxy() {
    sudo sed -i "s/old/new/" "$conf"
    sudo proxy -t && sudo proxy -s reload
    log_success "Proxy switched"
    stop_old
}

cd "$dir"
sudo proxy -t && sudo proxy -s reload
echo "Proxy switched to $port"
`,
	}))
	// The list is the last command, a condition, or followed by a fallback;
	// a script without set -e does not stop on any failure.
	assert.Empty(t, patterntest.ShellFindings(t, "shell-and-list-failure-passes", map[string]string{
		"ok.sh": `#!/bin/bash
set -e
if sudo proxy -t && sudo proxy -s reload; then
    log_success "switched"
fi
sudo proxy -t && sudo proxy -s reload || { log_error "failed"; exit 1; }
log_success "switched"
[[ -f "$conf" ]] && source "$conf"
log_info "loaded"
check() {
    sudo proxy -t && sudo proxy -s reload
}
`,
		"loose.sh": `#!/bin/bash
sudo proxy -t && sudo proxy -s reload
echo "switched"
`,
	}))
}

// A list whose last command ends the script is a check: the message after it is
// printed when nothing bad was found.
func TestShellAndListFailurePassesCheck(t *testing.T) {
	assert.Empty(t, patterntest.ShellFindings(t, "shell-and-list-failure-passes", map[string]string{
		"check.sh": `#!/bin/bash
set -euo pipefail
fail() {
    echo "FAIL: $1" >&2
    exit 1
}
verify() {
    grep -q extra out.txt && return 1
    echo "ok"
}
grep -q extra out.txt && fail "extra line"
echo "check: ok"
grep -q extra out.txt && grep -q more out.txt && exit 2
echo "check: ok"
`,
	}))
	assert.Equal(t, []string{"check.sh:5", "check.sh:7", "check.sh:9"}, patterntest.ShellFindings(t, "shell-and-list-failure-passes", map[string]string{
		"check.sh": `#!/bin/bash
set -euo pipefail
warn() { echo "WARN: $1" >&2; }
failed() { [[ -n "$1" ]] && exit 1; }
grep -q extra out.txt && warn "extra line"
echo "check: ok"
proxy -t && exit 0
echo "switched"
proxy -t && failed "$1"
echo "switched"
`,
	}))
}

// docker ps includes restarting containers, and its name filter matches
// substrings, so grepping its output is not a running-state check.
func TestDockerPSNameFilterAsRunningCheck(t *testing.T) {
	assert.Equal(t, []string{"format.sh:1", "legacy.sh:1", "legacy.sh:2", "rollback.sh:1", "run.sh:1"}, patterntest.ShellFindings(t, "docker-ps-name-filter-as-running-check", map[string]string{
		"rollback.sh": `if ! docker ps --filter "name=$container_name" | grep -q "$container_name"; then
    docker start "$container_name"
fi
`,
		"legacy.sh": `if docker ps | grep -q "$name"; then echo up; fi
if sudo docker ps | grep -q "$name"; then echo up; fi
`,
		"format.sh": `if docker ps --format "{{.Names}}" | grep -q "$NAME"; then echo "Container $NAME is running"; fi
`,
		"run.sh": `if ! docker ps --filter "name=$c" | grep -q "$c"; then docker run --name "$c" image; fi
`,
	}))
	assert.Empty(t, patterntest.ShellFindings(t, "docker-ps-name-filter-as-running-check", map[string]string{
		"inspect.sh": `status=$(docker container inspect -f '{{.State.Status}}' "$name")
if [[ "$status" == running ]]; then echo up; fi
`,
		"ids.sh": `docker ps -q --filter "name=$name" > "$ids"
`,
		"other.sh": `docker ps | grep -q healthy
`,
	}))
}

func TestDockerPSNameFilterAsRunningCheckIgnoresStatusFilter(t *testing.T) {
	assert.Empty(t, patterntest.ShellFindings(t, "docker-ps-name-filter-as-running-check", map[string]string{
		"long.sh": `docker ps --filter "name=$c" --filter "status=running" | grep -q "$c"
`,
		"short.sh": `docker ps -f name="$c" -f status=running | grep -q "$c"
`,
		"equals.sh": `docker ps --filter=name="$c" --filter=status=running | grep -q "$c"
`,
	}))
}

func TestDockerPSNameFilterAsRunningCheckBeforeTeardown(t *testing.T) {
	assert.Empty(t, patterntest.ShellFindings(t, "docker-ps-name-filter-as-running-check", map[string]string{
		"stop.sh": `if docker ps -q --filter "name=$c" | grep -q .; then
    echo "stopping"
    docker stop "$c"
fi
`,
		"rm.sh": `if docker ps -q --filter "name=$c" | grep -q .; then log_info "removing"; docker rm -f "$c"; fi
`,
		"kill.sh": `if docker ps -q --filter "name=$c" | grep -q .; then docker kill "$c"; fi
`,
		"sudo.sh": `if sudo docker ps -q --filter "name=$c" | grep -q "$c"; then sudo docker stop "$c"; fi
`,
		"compose.sh": `if docker ps -q --filter "name=$c" | grep -q .; then log_info "down"; docker compose down; fi
`,
		"legacy-compose.sh": `if docker ps -q --filter "name=$c" | grep -q .; then docker-compose down; fi
`,
		"compose-var.sh": `if docker ps -q --filter "name=$c" | grep -q .; then echo down; "$DOCKER_COMPOSE" down; fi
`,
		"compose-dir.sh": `if docker ps -q --filter name=app-stage | grep -q .; then
    cd "$STAGE_DIR"
    $DOCKER_COMPOSE down
fi
`,
	}))
}

// A single health request right after starting a container fails on a cold
// start and aborts the operation that needed the container.
func TestShellHealthCheckWithoutWait(t *testing.T) {
	assert.Equal(t, []string{"Makefile:3", "rollback.sh:5"}, patterntest.ShellFindings(t, "shell-health-check-without-wait", map[string]string{
		"rollback.sh": `#!/bin/bash
if ! docker ps --filter "name=$c" | grep -q .; then
    docker start "$c" >/dev/null
fi
if ! curl -f -s "http://127.0.0.1:$port/api/health" > /dev/null; then
    log_error "not healthy"
    exit 1
fi
`,
		"Makefile": `up:
  @docker compose up -d api
  @curl -fsS http://localhost:8080/healthz
`,
	}))
	assert.Empty(t, patterntest.ShellFindings(t, "shell-health-check-without-wait", map[string]string{
		"wait.sh": `#!/bin/bash
docker start "$c"
for i in $(seq 1 30); do
    if curl -fs "http://127.0.0.1:$port/api/health" >/dev/null; then
        break
    fi
    sleep 2
done
systemctl restart app
curl --retry 10 --retry-connrefused -fs http://localhost/health
docker run -d --name x img
sleep 5
curl -fs http://localhost/health
`,
	}))
}

// A make variable the caller sets on the command line, pasted inside single
// quotes, breaks the shell word at its first apostrophe.
func TestMakeVariableInSingleQuotes(t *testing.T) {
	assert.Equal(t, []string{"Makefile:5"}, patterntest.ShellFindings(t, "make-variable-in-single-quotes", map[string]string{
		"Makefile": `API_BODY ?=
API_PATH ?=

request:
  @body=$$(printf '%s' '$(API_BODY)' | base64 -w0); \
  curl -X POST "$(API_PATH)" -d "$$body"
`,
	}))
	assert.Empty(t, patterntest.ShellFindings(t, "make-variable-in-single-quotes", map[string]string{
		"Makefile": `export API_BODY_ENV = $(API_BODY)
COLOR := \033[0;32m

request:
  @printf '%s' "$$API_BODY_ENV" | base64 -w0
  @printf '$(COLOR)done\n'
  @path='$(API_PATH)'; echo "$$path"
`,
		// A value the makefile fixes itself carries no apostrophe.
		"keys.mk": `KEY_COMMENT := monitor-backup-check

keys:
  @ssh $(HOST) 'ssh-keygen -q -N "" -C $(KEY_COMMENT) -f $(KEY)'
`,
	}))
}

// export NAME=$(cmd) returns export's status: a failed command passes and the
// variable is empty.
func TestShellExportMasksSubstitutionStatus(t *testing.T) {
	assert.Equal(t, []string{"Makefile:3", "run.sh:4"}, patterntest.ShellFindings(t, "shell-export-masks-substitution-status", map[string]string{
		"Makefile": `reference:
  @set -a; . ./.env; set +a; \
    export ADMIN_TOKEN=$$(python3 tools/make-token.py); \
    cd backend && go test ./tests/ -run TestReference
`,
		"run.sh": `#!/bin/bash
set -euo pipefail
run() {
    local answer=$(curl -fsS "$url")
    printf '%s\n' "$answer"
}
`,
	}))
	assert.Empty(t, patterntest.ShellFindings(t, "shell-export-masks-substitution-status", map[string]string{
		"Makefile": `reference:
  @export ADMIN_TOKEN=$$(python3 tools/make-token.py); \
    if [ -z "$$ADMIN_TOKEN" ]; then echo "no token" >&2; exit 1; fi; \
    go test ./...
`,
		"ok.sh": `#!/bin/bash
export ROOT=$(dirname "$0")
local stamp=$(date +%s)
export TOKEN
TOKEN=$(python3 make-token.py)
readonly HOST=$(hostname)
`,
		// A value compared, a capture with its own fallback, a value only
		// shown in a message: the script already decides what an empty means.
		"status.sh": `#!/bin/bash
status() {
    local code=$(curl -s -o /dev/null -w "%{http_code}" "$url")
    if [ "$code" = "200" ]; then log_success "up"; fi
    local tail=$(docker logs "$name" 2>&1 | tail -5 || echo "")
    printf '%s\n' "$tail"
    local state=$(docker ps --filter "name=$name" --format "{{.Status}}")
    log_info "Container: $state"
    local active=$(get_active)
    [[ "$active" == "blue" ]] && echo green
    local recent=$(docker logs "$name" 2>&1 | tail -50)
    notify "$recent"
}
get_active() { cat "$state_file"; }
`,
	}))
}

// A body passed whole as one argument or one variable of a remote command
// line hits the per-argument limit once the data grows.
func TestShellPayloadAsArgument(t *testing.T) {
	assert.Equal(t, []string{"check.sh:5", "helpers.sh:11", "helpers.sh:5"}, patterntest.ShellFindings(t, "shell-payload-as-argument", map[string]string{
		"helpers.sh": `#!/bin/bash
local_api() {
    local method="$1" path="$2" body="${3:-}"
    local args=(-sfS -X "$method")
    args+=(-H 'Content-Type: application/json' --data-binary "$body")
    curl "${args[@]}" "${base}${path}"
}
remote_api() {
    local body="${3:-}" body_b64=''
    body_b64=$(printf '%s' "$body" | base64 -w0)
    ssh "$host" "CHECK_PATH='$2' CHECK_BODY_B64='$body_b64' bash -s" < check.sh
}
`,
		"check.sh": `#!/bin/bash
API_BODY=""
API_BODY=$(printf '%s' "$API_BODY_B64" | base64 -d)
curl_args=(-sfS -X POST)
curl_args+=(--data-binary "$API_BODY")
curl "${curl_args[@]}" "$url"
`,
	}))
	assert.Empty(t, patterntest.ShellFindings(t, "shell-payload-as-argument", map[string]string{
		"ok.sh": `#!/bin/bash
payload=$(jq -n --arg name "$name" '{name: $name}')
curl -fsS -X POST -d "$payload" "$url"
send() {
    local body="$1"
    printf '%s' "$body" | curl -fsS --data-binary @- "$url"
    printf '%s' "$body" > "$file"
    curl -fsS --data-binary "@$file" "$url"
}
dump() {
    local db="$1"
    need=$(sudo -u postgres psql -d "$db" -tAc "SELECT 1")
}
`,
	}))
}

// The stderr of a service call that feeds a pipe is thrown away: the consumer
// gets an empty input, and the reason of the failure is lost.
func TestShellPipeProducerStderrDiscarded(t *testing.T) {
	assert.Equal(t, []string{"flags.sh:13", "flags.sh:5"}, patterntest.ShellFindings(t, "shell-pipe-producer-stderr-discarded", map[string]string{
		"flags.sh": `#!/bin/bash
api_get() {
    local path="$1"
    if [ "$env" = "prod" ]; then
        make -C "$root" --no-print-directory api-request PATH_ARG="$path" 2>/dev/null
        return
    fi
    curl -sfS "${base}${path}"
}
status() {
    api_get "/journal" | python3 render.py status
}
curl -fsS "$url" 2>/dev/null | jq '.items'
`,
	}))
	assert.Empty(t, patterntest.ShellFindings(t, "shell-pipe-producer-stderr-discarded", map[string]string{
		"ok.sh": `#!/bin/bash
count=$(ls "$dir" 2>/dev/null | wc -l)
grep -r TODO src 2>/dev/null | head
fetch() {
    curl -sfS "$url" 2>/dev/null
}
answer=$(fetch)
curl -fsS "$url" 2>"$log" | jq .
curl -sf "$url/health" 2>/dev/null | jq '.status' || echo "not reachable"
if ! curl -s -o /dev/null -w "%{http_code}" "$url" 2>/dev/null | grep -q 200; then
    echo "server not running"
fi
ssh "$host" "docker ps -q 2>/dev/null" | wc -l
`,
	}))
}

// Under set -u a variable assigned only in a case arm is unbound when the
// input lacks that key, while its siblings are initialized before the loop.
func TestShellVariableUnsetUnderNounset(t *testing.T) {
	assert.Equal(t, []string{"sync-env.sh:14"}, patterntest.ShellFindings(t, "shell-variable-unset-under-nounset", map[string]string{
		"sync-env.sh": `#!/usr/bin/env bash
set -euo pipefail
public_key=""
provider=""
clients=""
while IFS='=' read -r key value; do
    case "$key" in
        PUBLIC_KEY) public_key="$value" ;;
        PROVIDER) provider="$value" ;;
        CLIENTS) clients="$value" ;;
        CLIENT_WRITES) client_writes="$value" ;;
    esac
done < "$file"
CLIENT_WRITES="$client_writes" awk '{print}' "$env_file"
`,
	}))
	assert.Empty(t, patterntest.ShellFindings(t, "shell-variable-unset-under-nounset", map[string]string{
		"ok.sh": `#!/usr/bin/env bash
set -euo pipefail
public_key=""
provider=""
client_writes=""
while IFS='=' read -r key value; do
    case "$key" in
        PUBLIC_KEY) public_key="$value" ;;
        PROVIDER) provider="$value" ;;
        CLIENT_WRITES) client_writes="$value" ;;
        EXTRA) extra="$value" ;;
    esac
done < "$file"
echo "$client_writes ${extra:-}"
`,
		"line.sh": `#!/usr/bin/env bash
set -u
name=$(basename "$0")
fmt=""
case "$cmd" in
    ps)
        all=0 quiet=0 name="" fmt=""
        case "$1" in
            -a) all=1 ;;
            -q) quiet=1 ;;
            --name) name=$2 ;;
            --format) fmt=$2 ;;
        esac
        echo "$all $quiet $name $fmt"
        ;;
esac
`,
		"loose.sh": `#!/usr/bin/env bash
a=""
b=""
case "$1" in
    x) a=1 ;;
    y) b=1 ;;
    z) c=1 ;;
esac
echo "$c"
`,
	}))
}

// A quote inside bash -c '...' closes the script: the rest of the command
// becomes extra arguments of bash and never runs.
func TestShellCScriptSplitByQuote(t *testing.T) {
	assert.Equal(t, []string{"Makefile:2"}, patterntest.ShellFindings(t, "shell-c-script-split-by-quote", map[string]string{
		"Makefile": `deploy:
  @bash -c ' \
    set -e; \
    HEALTH=$$(curl -sf http://127.0.0.1/api/health); \
    if echo "$$HEALTH" | jq -e '.data.healthy == true' > /dev/null; then \
      echo ok; \
    fi; \
    echo phase 7'
`,
	}))
	assert.Empty(t, patterntest.ShellFindings(t, "shell-c-script-split-by-quote", map[string]string{
		"Makefile": `deploy:
  @bash -c ' \
    if echo "$$HEALTH" | jq -e ".data.healthy == true" > /dev/null; then \
      echo ok; \
    fi'
quoted:
  @bash -c 'echo '"'"'quoted'"'"' and '\''more'\'''
args:
  @bash -c 'echo "$$0 $$1"' first second
`,
	}))
}

// A secret in a command's arguments is visible in ps to every user of the
// host while the command runs.
func TestSecretInCommandArgument(t *testing.T) {
	assert.Equal(t, []string{"bootstrap.sh:2", "bootstrap.sh:3", "check.sh:3", "helpers.sh:3"}, patterntest.ShellFindings(t, "secret-in-command-argument", map[string]string{
		"check.sh": `#!/bin/bash
TOKEN=$(python3 make-token.py)
curl_args=(-sfS -X "$API_METHOD" -H "Cookie: admin_token=$TOKEN")
curl "${curl_args[@]}" "$url"
`,
		"helpers.sh": `local_call() {
    local method="$1"
    local args=(-sfS -X "$method" -H "Cookie: admin_token=$local_token")
    curl "${args[@]}" "$base"
}
`,
		"bootstrap.sh": `#!/bin/bash
sudo -u postgres psql -c "CREATE USER $DB_USER WITH PASSWORD '$DB_PASSWORD';"
curl -fsS -H "Authorization: Bearer $api_token" "$url"
`,
	}))
	assert.Empty(t, patterntest.ShellFindings(t, "secret-in-command-argument", map[string]string{
		"ok.sh": `#!/bin/bash
printf 'Cookie: admin_token=%s\n' "$TOKEN" > "$header_file"
curl -fsS -H "@$header_file" "$url"
sudo -u postgres psql <<SQL
CREATE USER $DB_USER WITH PASSWORD '$DB_PASSWORD';
SQL
curl -fsS -H "X-Request-Id: $request_id" "$url"
echo "token file: $TOKEN_FILE"
`,
	}))
}

// A secret header is a secret whatever its variable is called, and a secret
// handed to an interpreter or a curl body as an argument is in ps as well.
func TestSecretInCommandArgumentInterpreterAndBody(t *testing.T) {
	assert.Equal(t, []string{"login.sh:10", "login.sh:4", "login.sh:7", "login.sh:9"}, patterntest.ShellFindings(t, "secret-in-command-argument", map[string]string{
		"login.sh": `#!/bin/bash
http() {
    local -a args=(-s -X "$1")
    [ -n "${STORE_TOKEN_HEADER-}" ] && args+=(-H "X-Store-Token: ${STORE_TOKEN_HEADER}")
    curl "${args[@]}" "$2"
}
body=$(python3 -c 'import json,sys; print(json.dumps({"id": sys.argv[1], "secret": sys.argv[2]}))' \
    "$role_id" "$secret_id")
node sign.js --key "$PRIVATE_KEY"
curl -fsS --data-binary "{\"password\": \"$ADMIN_PASSWORD\"}" "$url"
`,
	}))
	assert.Empty(t, patterntest.ShellFindings(t, "secret-in-command-argument", map[string]string{
		"ok.sh": `#!/bin/bash
SECRET_ID="$secret_id" python3 -c 'import os; print(os.environ["SECRET_ID"])'
python3 - "$role_id" <<'PY'
import sys
PY
printf '%s' "$body" | curl -fsS --data-binary @- "$url"
curl -fsS --data-binary "@$payload_file" "$url"
python3 tool.py --token-file "$TOKEN_FILE"
`,
	}))
}

// A generated secret applied to a database or service before it is written
// anywhere is lost when the script stops in between; a rerun makes another.
func TestGeneratedSecretUsedBeforeSaved(t *testing.T) {
	assert.Equal(t, []string{"bootstrap.sh:6"}, patterntest.ShellFindings(t, "generated-secret-used-before-saved", map[string]string{
		"bootstrap.sh": `#!/bin/bash
set -e
DB_PASSWORD="${DB_PASSWORD:-$(openssl rand -base64 32 | tr -dc 'a-zA-Z0-9' | head -c 32)}"
DB_USER=app

sudo -u postgres psql -c "CREATE USER $DB_USER WITH PASSWORD '$DB_PASSWORD';"
certbot certonly --nginx -d "$domain"
cat > "$root/.env" << ENVEOF
DB_PASSWORD=$DB_PASSWORD
ENVEOF
`,
	}))
	assert.Empty(t, patterntest.ShellFindings(t, "generated-secret-used-before-saved", map[string]string{
		"saved.sh": `#!/bin/bash
DB_PASSWORD=$(openssl rand -hex 24)
printf 'DB_PASSWORD=%s\n' "$DB_PASSWORD" > "$secret_file"
chmod 600 "$secret_file"
sudo -u postgres psql -c "CREATE USER app WITH PASSWORD '$DB_PASSWORD';"
`,
		"heredoc.sh": `#!/bin/bash
JWT_SECRET=$(openssl rand -base64 48)
cat > "$root/.env" <<EOF
JWT_SECRET=$JWT_SECRET
EOF
docker compose up -d
`,
	}))
}

// jq -r prints the string null for a missing key and exits 0: the getter
// hands "null" on as the value, and a comparison or a name built from it
// takes a wrong turn.
func TestShellJqNullPassesAsValue(t *testing.T) {
	assert.Equal(t, []string{"deploy.sh:5", "deploy.sh:9"}, patterntest.ShellFindings(t, "shell-jq-null-passes-as-value", map[string]string{
		"deploy.sh": `#!/bin/bash
set -euo pipefail

get_active_color() {
    jq -r '.active_color' "$STATE_FILE"
}

deploy() {
    local image=$(jq -r '.image.tag' "$STATE_FILE")
    docker run --name "app-$image" "registry/app:$image"
    local active=$(get_active_color)
    if [[ "$active" == "blue" ]]; then
        target=green
    else
        target=blue
    fi
}
`,
	}))
	// -e fails on null, // gives the missing key a value, the script checks
	// for null, the other branch of the test fails or warns, the value is only
	// printed, or a namesake local of another function is the one tested.
	assert.Empty(t, patterntest.ShellFindings(t, "shell-jq-null-passes-as-value", map[string]string{
		"ok.sh": `#!/bin/bash
get_active_color() {
    jq -er '.active_color' "$STATE_FILE"
}
active=$(get_active_color)
[[ "$active" == "blue" ]] && target=green
tag=$(jq -r '.image.tag // empty' "$STATE_FILE")
[[ "$tag" == "latest" ]] && exit 1
port=$(jq -r '.port' "$STATE_FILE")
if [[ -z "$port" || "$port" == "null" ]]; then exit 1; fi
[[ "$port" == "8081" ]] && echo blue
version=$(jq -r '.version' "$STATE_FILE")
echo "deployed version: $version"
names=$(jq -r '.services[].name' "$STATE_FILE")
[[ "$names" == "" ]] && exit 1
check_health() {
    local health=$(curl -s "$url" | jq -r '.data.status')
    if [[ "$health" == "healthy" ]]; then
        log_ok "healthy"
    else
        log_warn "$health"
    fi
    local rollback=$(jq -r '.rollback_available' "$STATE_FILE")
    if [[ "$rollback" != "true" ]]; then
        log_error "No rollback available"
        exit 1
    fi
}
show_state() {
    local active=$(jq -r '.active_environment' "$STATE_FILE")
    echo "active: $active"
}
pick() {
    local active=$1
    if [[ "$active" == "blue" ]]; then echo green; else echo blue; fi
}
status() {
    local active=$(jq -r '.active_environment' "$STATE_FILE")
    local active_port=$(jq -r '.active_port' "$STATE_FILE")
    if [[ "$active_port" != "8081" && "$active_port" != "8082" ]]; then
        log_error "bad port: $active_port"
        exit 1
    fi
    curl -f "http://localhost:${active_port}/health"
    echo "active: $active-$active_port"
}
`,
	}))
}

// A getter that prints a literal when its state file is missing hides the
// missing state: the caller acts on the made-up value as on the real one.
func TestShellGetterDefaultOnMissingFile(t *testing.T) {
	assert.Equal(t, []string{"deploy.sh:12", "deploy.sh:19", "deploy.sh:6"}, patterntest.ShellFindings(t, "shell-getter-default-on-missing-file", map[string]string{
		"deploy.sh": `#!/bin/bash
get_active_color() {
    if [[ -f "$STATE_FILE" ]]; then
        jq -er '.active_color' "$STATE_FILE"
    else
        echo "blue"
    fi
}

get_release() {
    if [ ! -f "$RELEASE_FILE" ]; then
        echo none
        return 0
    fi
    cat "$RELEASE_FILE"
}

get_port() {
    [[ -r "$PORT_FILE" ]] || { echo "8081"; return; }
    cat "$PORT_FILE"
}

active=$(get_active_color)
release=$(get_release)
port=$(get_port)
`,
	}))
	// The missing file is an error, the default is not a literal, or nobody
	// captures the function's output.
	assert.Empty(t, patterntest.ShellFindings(t, "shell-getter-default-on-missing-file", map[string]string{
		"ok.sh": `#!/bin/bash
get_active_color() {
    if [[ -f "$STATE_FILE" ]]; then
        jq -er '.active_color' "$STATE_FILE"
    else
        echo "state file $STATE_FILE is missing" >&2
        return 1
    fi
}

get_branch() {
    if [[ -f "$BRANCH_FILE" ]]; then
        cat "$BRANCH_FILE"
    else
        echo "$DEFAULT_BRANCH"
    fi
}

show_status() {
    if [[ -f "$STATE_FILE" ]]; then
        cat "$STATE_FILE"
    else
        echo "no deployments yet"
    fi
}

has_image() { [[ -f "$IMAGES/$1" ]] && echo yes || echo no; }
present=$(has_image app)

active=$(get_active_color)
branch=$(get_branch)
show_status
`,
	}))
}

// A DSN with a password in a test script is a fixture of the test.
func TestShellDBPasswordLiteralSkipsTestScripts(t *testing.T) {
	assert.Empty(t, patterntest.ShellFindings(t, "shell-db-password-literal", map[string]string{
		"scripts/loader_test.sh": "#!/bin/bash\nDSN='postgres://app:p%40ss@127.0.0.1:5432/app'\n",
	}))
	assert.Equal(t, []string{"scripts/loader.sh:2"}, patterntest.ShellFindings(t, "shell-db-password-literal", map[string]string{
		"scripts/loader.sh": "#!/bin/bash\nDSN='postgres://app:secret@127.0.0.1:5432/app'\n",
	}))
}

// A printf format writes the DSN from its arguments: %s is the place of the
// password. A sed that extracts the password from a DSN matches it with a
// pattern. Neither writes a password.
func TestShellDBPasswordLiteralSkipsFormatsAndExtractions(t *testing.T) {
	assert.Equal(t, []string{"scripts/viewer.sh:5"}, patterntest.ShellFindings(t, "shell-db-password-literal", map[string]string{
		"scripts/viewer.sh": `#!/bin/bash
printf 'VIEWER_DATABASE_URL=postgres://%s:%s@127.0.0.1:5432/%s?sslmode=disable\n' "$ROLE" "$db_pass" "$DB" > "$ENV_FILE"
db_pass=$(sed -n "s#^VIEWER_DATABASE_URL=postgres://$ROLE:\([^@]*\)@.*#\1#p" "$ENV_FILE")
old=$(sed -n 's#.*postgres://app:\(.\+\)@.*#\1#p' "$ENV_FILE")
printf 'VIEWER_DATABASE_URL=postgres://%s:hunter2@127.0.0.1/%s\n' "$ROLE" "$DB"
`,
	}))
}

// A wrapper pastes its arguments into '...' of a remote bash -c: a caller
// whose command holds a single quote closes the script early. A wrapper that
// quotes with printf %q, and one whose callers pass no quote, are left alone.
func TestShellCScriptSplitByQuoteInWrapper(t *testing.T) {
	assert.Equal(t, []string{"deploy.sh:2"}, patterntest.ShellFindings(t, "shell-c-script-split-by-quote", map[string]string{
		"deploy.sh": `#!/bin/bash
remote_sudo() { remote "sudo bash -c '$*'"; }
quoted_sudo() { remote "sudo bash -c $(printf '%q' "$*")"; }
plain_sudo() { remote "sudo bash -c '$*'"; }
remote_sudo "mv /tmp/new $APP_BIN && chmod +x $APP_BIN"
PASS=$(remote_sudo "grep DSN $ENV_FILE | sed 's/.*:\([^@]*\)@.*/\1/'")
quoted_sudo "grep DSN $ENV_FILE | sed 's/x/y/'"
plain_sudo "systemctl restart app"
`,
	}))
}

// A secret scanner lists the shape of a password as a regular expression:
// a class, a counted repetition - no password is written there.
func TestShellDBPasswordLiteralSkipsRegexpPatterns(t *testing.T) {
	assert.Empty(t, patterntest.ShellFindings(t, "shell-db-password-literal", map[string]string{
		"scripts/scan.sh": "#!/usr/bin/env bash\nset -euo pipefail\npatterns=(\n    'PGPASS" + "WORD=[A-Za-z0-9_./+=-]{20,}'\n    'host=\\S+ password=[^[:space:]]{12,}'\n)\nprintf '%s\\n' \"${patterns[@]}\"\n",
	}))
	assert.Equal(t, []string{"scripts/load.sh:2"}, patterntest.ShellFindings(t, "shell-db-password-literal", map[string]string{
		"scripts/load.sh": "#!/usr/bin/env bash\nPGPASS" + "WORD=s3cr3tP4ssw0rdValue123 psql -h 127.0.0.1\n",
	}))
}
