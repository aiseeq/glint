package shellrules

import (
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// goDeadlineWanted compares the findings in one Go file with its lines
// marked "// want".
func goDeadlineWanted(t *testing.T, body string) {
	t.Helper()
	source := `package runner

import (
	"context"
	"errors"
	"os/exec"
	"time"
)

var _ = errors.Join
var _ = exec.Command
var _ = time.Second
` + body
	rule, ok := rules.Get(deadlineRule)
	if !assert.True(t, ok) {
		return
	}
	var want []int
	for i, line := range strings.Split(source, "\n") {
		if strings.Contains(line, "// want") {
			want = append(want, i+1)
		}
	}
	assert.ElementsMatch(t, want, rulestest.GoProjectRuleLines(t, rule.(rules.GoProjectRule), "runner.go", source))
}

// Repro from a real project: four jobs waited for a busy machine under one
// deadline, and those still running at its end were stopped.
func TestRunKilledByDeadlineGoBatch(t *testing.T) {
	goDeadlineWanted(t, `
var batchTimeout = 4 * time.Hour

func batch(ids []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), batchTimeout) // want
	defer cancel()
	work, fail := context.WithCancel(ctx)
	defer fail()
	done := make(chan error, len(ids))
	for _, id := range ids {
		go func() { done <- waitJob(work, id) }()
	}
	var err error
	for range ids {
		err = errors.Join(err, <-done)
	}
	return err
}

func waitJob(ctx context.Context, id string) error {
	err := exec.CommandContext(ctx, "jobs", "wait", id).Run()
	if ctx.Err() != nil {
		return errors.Join(err, stopJob(id))
	}
	return err
}

func stopJob(id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return exec.CommandContext(ctx, "jobs", "stop", id).Run()
}
`)
}

func TestRunKilledByDeadlineGoCommands(t *testing.T) {
	goDeadlineWanted(t, `
func tests(pkgs []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute) // want
	defer cancel()
	args := append([]string{"test", "-timeout", "0"}, pkgs...)
	return exec.CommandContext(ctx, "go", args...).Run()
}

func script(dir string) error {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(time.Hour)) // want
	defer cancel()
	return runCommand(ctx, dir, "sh", "-c", "go vet ./... && go build ./...")
}

func deploy(host string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute) // want
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "scripts/deploy.sh", host)
	return cmd.Run()
}

func renamed(key any) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour) // want
	defer cancel()
	child := ctx
	return exec.CommandContext(context.WithValue(child, key, 1), "go", "build", "./...").Run()
}

func second() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour) // want
	defer cancel()
	return errors.Join(work(ctx, context.Background()), work(context.Background(), ctx))
}

func work(_, b context.Context) error {
	return exec.CommandContext(b, "go", "test", "./...").Run()
}

func queued() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour) // want
	defer cancel()
	return build(ctx)
}

func build(ctx context.Context) error {
	return exec.CommandContext(ctx, "graft", "exec", "--heavy", "--", "go", "test", "./...").Run()
}

func runCommand(ctx context.Context, dir, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	return cmd.Run()
}
`)
}

func TestRunKilledByDeadlineGoLegitimate(t *testing.T) {
	goDeadlineWanted(t, `
// One short command.
func version() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "go", "env", "GOVERSION").Run()
}

// The deadline ends the wait alone, the job goes on.
func waitAndTell(id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	return exec.CommandContext(ctx, "jobs", "wait", id).Run()
}

// A stop of its own is bounded.
func stop(id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return exec.CommandContext(ctx, "jobs", "stop", id).Run()
}

// Cancelled by a person, not by time.
func cancellable(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	return exec.CommandContext(ctx, "go", "test", "./...").Run()
}

// The deadline bounds the entry; the run has the caller's context.
func admitted(ctx context.Context) error {
	entry, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if err := exec.CommandContext(entry, "machine", "free").Run(); err != nil {
		return err
	}
	return exec.CommandContext(ctx, "go", "test", "./...").Run()
}

// The run is over when the deadline starts, and it is cut off from it.
func after(ctx context.Context) error {
	if err := exec.CommandContext(ctx, "go", "build", "./...").Run(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if err := exec.CommandContext(ctx, "notify", "built").Run(); err != nil {
		return err
	}
	free := context.WithoutCancel(ctx)
	return exec.CommandContext(free, "go", "test", "./...").Run()
}

// Another job is stopped, the one waited for goes on.
func replace(old, id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	if err := exec.Command("jobs", "stop", old).Run(); err != nil {
		return err
	}
	return exec.CommandContext(ctx, "jobs", "wait", id).Run()
}

// The variable gets the context without the deadline back.
func restored(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, time.Minute)
	defer cancel()
	if err := exec.CommandContext(ctx, "machine", "free").Run(); err != nil {
		return err
	}
	ctx = parent
	return exec.CommandContext(ctx, "go", "build", "./...").Run()
}

func detached() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return exec.CommandContext(detach(ctx), "go", "build", "./...").Run()
}

func detach(ctx context.Context) context.Context { return context.WithoutCancel(ctx) }

// Words that are written down, not run.
func recorded() []string {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return logRun(ctx, "go", "test", "./...")
}

func logRun(_ context.Context, words ...string) []string { return words }

// A name of a script that is not run.
func upload(put func(context.Context, string, string) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return put(ctx, "scripts/deploy.sh", "/opt/deploy.sh")
}
`)
}
