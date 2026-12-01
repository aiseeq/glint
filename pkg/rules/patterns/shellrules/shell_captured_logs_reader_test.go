package shellrules

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
)

// A container log reader writes the container's stderr to its own stderr:
// 2>&1 is how a captured function returns the whole log, not a log of the
// function leaking into the value.
func TestShellCapturedFunctionContainerLogsReaderKeepsStderr(t *testing.T) {
	assert.Empty(t, patterntest.ShellFindings(t, "shell-captured-function-writes-logs", map[string]string{
		"tail.sh": `#!/bin/bash
container_tail() {
    local name
    name=$(docker ps --format '{{.Names}}' | grep -x -m1 app || true)
    [ -z "$name" ] || docker logs --tail 2000 --since "$1" "$name" 2>&1
}
sudo_tail() { sudo -n docker logs --since "$1" app 2>&1; }
container_logs() { docker container logs app 2>&1; }
podman_tail() { podman logs --tail 50 app 2>&1; }
nerdctl_tail() { nerdctl logs app 2>&1; }
wrapped() {
    env LC_ALL=C timeout 10s docker logs app 2>&1
    command docker logs app 2>&1
    sudo -u deploy docker logs app 2>&1
    DOCKER_HOST=ssh://h docker --context prod logs app 2>&1
    podman container logs app 2>&1 | grep -v debug
}
log=$(container_tail 6s) || exit 1
a=$(sudo_tail 2s)
b=$(container_logs)
c=$(podman_tail)
d=$(nerdctl_tail)
e=$(wrapped)
grep -q fatal <<< "$log$a$b$c$d$e"
`,
	}))
}

// Other commands that merge stderr into a captured value stay findings:
// docker ps or build put their own errors there, and kubectl logs already
// prints the container log on stdout.
func TestShellCapturedFunctionOtherMergesStayFindings(t *testing.T) {
	assert.Equal(t, []string{"merge.sh:1", "merge.sh:2", "merge.sh:3", "merge.sh:4", "merge.sh:5", "merge.sh:6", "merge.sh:7", "merge.sh:8"}, patterntest.ShellFindings(t, "shell-captured-function-writes-logs", map[string]string{
		"merge.sh": `names() { docker ps --format '{{.Names}}' 2>&1; }
image() { docker build -q . 2>&1; }
page() { curl -fsS https://example.test/x 2>&1; }
pod_log() { kubectl logs pod-a 2>&1; }
words() { echo docker logs 2>&1; }
inside() { docker exec app tail /srv/logs 2>&1; }
sent() { docker logs app | curl -fsS -d @- https://example.test 2>&1; }
both() { docker logs app 2>&1 | curl -fsS -d @- https://example.test 2>&1; }
n=$(names); i=$(image); p=$(page); k=$(pod_log); w=$(words); x=$(inside); s=$(sent); b=$(both)
`,
	}))
}
