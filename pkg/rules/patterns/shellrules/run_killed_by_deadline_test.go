package shellrules

import (
	"fmt"
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/stretchr/testify/assert"
)

const deadlineRule = "run-killed-by-deadline"

// graftRuleWanted runs a rule over a .graft.yaml file and compares its
// findings with the lines marked "# want".
func graftRuleWanted(t *testing.T, rule, source string) {
	t.Helper()
	root := t.TempDir()
	patterntest.WriteProjectFile(t, root, ".graft.yaml", source)
	got := patterntest.ShellFindingsIn(t, rule, root, ".graft.yaml")
	var want []string
	for i, line := range strings.Split(source, "\n") {
		if strings.Contains(line, "# want") {
			want = append(want, fmt.Sprintf(".graft.yaml:%d", i+1))
		}
	}
	assert.ElementsMatch(t, want, got)
}

// Repro from a real project: a package that ran for more than 10 minutes on
// a busy machine was killed by the default deadline of go test, 99% done.
func TestRunKilledByDeadlineGraftGoTest(t *testing.T) {
	graftRuleWanted(t, deadlineRule, `gate:
  - go test ./... # want
  - {task: test}
tasks:
  test:
    desc: go test ./... runs under timeout 10m
    usage: <go test flags, e.g. -timeout 5m>
    run: ['go test -json -timeout 0 -p {threads} {args} ./...']
  line:
    run:
      - go test -p {threads} {args} ./... # want
      - go test -timeout=20m ./... # want
      - go test -timeout 0s ./...
      - go test --timeout=0 ./...
      - go test -timeout 0 -timeout 5m ./... # want
      - go test -c -o bin/app.test ./cmd/app
      - go vet ./...
      - go -C backend test ./... # want
      - go test ./... -args -timeout 0 # want
  list:
    run:
      - [go, test, ./...] # want
      - [go, test, -timeout, '0', ./...]
      - [go, test, -timeout=30m, ./...] # want
  shell:
    run:
      - sh: go test ./... # want
      - sh: 'cd backend && go test -timeout 0 ./...'
      - sh: |
          set -eu
          go test ./a -timeout 0
          go test ./b # want
      - sh: go test -timeout "$T" ./...
  flags:
    env: {GOFLAGS: -timeout=0}
    run:
      - go test ./...
      - go test -timeout 5m ./... # want
  flags-deadline:
    env: {GOFLAGS: '-tags=x -timeout=5m'}
    run: [go test ./...] # want
deploy:
  targets:
    test: {run: [bash, -c, go test ./...]} # want
services:
  app: {run: timeout 5 ./bin/app}
`)
}

func TestRunKilledByDeadlineScriptGoTest(t *testing.T) {
	shellWanted(t, deadlineRule, "run.sh", `#!/bin/bash
go test ./... # want
go test -timeout 0 ./...
GOFLAGS=-timeout=0 go test ./...
env GOFLAGS=-timeout=0 go test ./...
GOFLAGS=-tags=x go test ./... # want
graft exec --heavy -- go test ./... # want
graft exec --heavy -- go test -timeout 0 ./...
ssh host "cd /src && go test ./..." # want
bash -c 'go test -timeout 0 ./...'
pc_run "$host" go test ./x # want
pc_run "$host" go test -timeout 0 ./x
echo go test ./...
warn "go test failed"
cat <<DOC
go test ./...
DOC
# go test ./...
git grep go test
go test "$@"  # want
`)
	// A deadline that the text does not give.
	shellWanted(t, deadlineRule, "array.sh", `#!/bin/bash
args=(-timeout 0 -count=1)
go test "${args[@]}" ./...
`)
	shellWanted(t, deadlineRule, "array-deadline.sh", `#!/bin/bash
args=(-timeout 30m -count=1)
go test "${args[@]}" ./... # want
`)
	// The value before the call counts, also of a variable.
	shellWanted(t, deadlineRule, "array-later.sh", `#!/bin/bash
args=(-timeout 30m)
go test "${args[@]}" ./... # want
args=(-timeout 0)
args+=(-v)
go test "${args[@]}" ./...
T=60m
go test -timeout "$T" ./... # want
go test -timeout "${LIMIT:-20m}" ./... # want
go test -timeout "${LIMIT:-0}" ./...
T=0
go test -timeout "$T" ./...
go test -timeout "$UNSET" ./...
`)
	shellWanted(t, deadlineRule, "exported.sh", `#!/bin/bash
go test ./a # want
export GOFLAGS="-timeout=0 -tags=x"
go test ./b
`)
	// A deadline commented as a decision.
	shellWanted(t, deadlineRule, "hang.sh", `#!/bin/bash
# nolint:run-killed-by-deadline the test is about the deadline itself
go test -timeout 5s ./hang
`)
}

func TestRunKilledByDeadlineTimeout(t *testing.T) {
	shellWanted(t, deadlineRule, "deploy.sh", `#!/bin/bash
timeout 10m npm run build # want
timeout -k 5 600 ./deploy.sh prod # want
timeout --signal=KILL 1h graft gate # want
# The options end where timeout ends them: -vk takes the next word, and the
# zero is the wait before KILL, not the deadline.
timeout -vk 0s 10s make test # want
timeout -v -k 0s 10s make test # want
gtimeout -k 5 10m make test # want
timeout -vk 5 0 make test
timeout 30m ssh host 'cd /app && bash deploy-blue-green.sh' # want
timeout 600 bash -c 'go build ./... && ./run-tests.sh' # want
timeout "$LIMIT" make test # want
timeout 20m docker build . # want
timeout 20m docker -H remote build . # want
timeout 20m podman --log-level debug image build . # want
timeout 5m npx playwright test # want
# A script that checks a build may build itself: a long deadline tells a run.
timeout 1200 ./check-build.sh # want
timeout 20m bash scripts/release-check.sh prod # want
timeout 0 npm run build
timeout "${LIMIT:-0}" npm run build
# One request or a wait, no run.
timeout 10 curl -fsS https://example.com/health
timeout 5 ssh host true
timeout 10 docker ps
timeout 10 docker -H build ps
timeout 10 docker compose logs
timeout 30 ./check-deploy.sh
timeout 9m ./check-build.sh
timeout "$LIMIT" ./check-build.sh
# A long wait for work done elsewhere, or a look at it.
timeout 20m ./wait-for-deploy.sh
timeout 20m ./deploy-status.sh
timeout 20m ./check-deploy-status.sh
timeout 20m ./check-status.sh
timeout 20m ./check.sh
timeout 30 bash wait-for-app.sh
timeout 5 graft deploy-status
timeout 5 graft stats
timeout 10 npx playwright --version
timeout 10 playwright install
timeout 10 npx jest --version
timeout 10 pytest --help
timeout 5 ./bin/app
timeout 10 git fetch
timeout 60 npm view app version
timeout "$t" "$@"
`)
	// A test of a script runs it under a deadline to see what it does.
	shellWanted(t, deadlineRule, "deploy_test.sh", `#!/bin/bash
timeout 5 bash deploy.sh
timeout 5 ./build.sh
`)
	// In a directory of tests a script may be the one under test; a run of
	// the suite by its own tool is not.
	shellWanted(t, deadlineRule, "tests/load.sh", `#!/bin/bash
timeout 10 bash "$root/bin/load-test.sh" 30 lost >"$d/out" 2>"$d/err" || rc=$?
timeout 30m go test -timeout 0 ./... # want
timeout 10 make test # want
`)
	shellWanted(t, deadlineRule, "latest/load.sh", `#!/bin/bash
timeout 10 bash bin/load-test.sh # want
`)
	graftRuleWanted(t, deadlineRule, `tasks:
  e2e:
    run:
      - timeout 30m npx playwright test # want
      - [timeout, 20m, npm, run, build] # want
      - [timeout, 20m, sh, -c, 'cd web && npm run build'] # want
      - sh: timeout 1h bash tools/e2e.sh # want
      - timeout 5 curl -fsS localhost/health
`)
}
