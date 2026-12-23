package timerules

import (
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// Repro from a real project: a night of jobs waited for a busy machine under
// one deadline, and those still running at its end were stopped.
func TestLongContextDeadline(t *testing.T) {
	const source = `package night

import (
	"context"
	"errors"
	"time"
)

const (
	testsLimit = 20 * time.Minute
	hours      = 2
)

var batchLimit = 4 * time.Hour

var queueLimit = testsLimit

func batch(jobs []string) (err error) {
	ctx, cancel := context.WithTimeout(context.Background(), batchLimit) // want
	defer cancel()
	for _, job := range jobs {
		err = errors.Join(err, wait(ctx, job))
	}
	return err
}

func spelled(ctx context.Context) error {
	ctx, cancel := context.WithTimeoutCause(ctx, 30*time.Minute, errors.New("night is over")) // want
	defer cancel()
	return wait(ctx, "all")
}

func summed(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, testsLimit+queueLimit+time.Minute) // want
	defer cancel()
	return wait(ctx, "all")
}

func converted(ctx context.Context) error {
	n := hours
	ctx, cancel := context.WithTimeout(ctx, time.Duration(n)*time.Hour) // want
	defer cancel()
	return wait(ctx, "all")
}

func until(ctx context.Context) error {
	end := time.Now().Add(batchLimit)
	ctx, cancel := context.WithDeadline(ctx, end) // want
	defer cancel()
	next, stop := context.WithDeadline(ctx, time.Now().Add(time.Hour)) // want
	defer stop()
	return wait(next, "all")
}

func declared(ctx context.Context) error {
	var limit = 2 * time.Hour
	ctx, cancel := context.WithTimeout(ctx, limit) // want
	defer cancel()
	return wait(ctx, "all")
}

func lowered(ctx context.Context) error {
	var limit = 35 * time.Minute
	limit -= 30 * time.Minute
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	return wait(ctx, "one")
}

func short(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, testsLimit)
	defer cancel()
	next, stop := context.WithDeadline(ctx, time.Now().Add(time.Minute))
	defer stop()
	return wait(next, "one")
}

type config struct{ limit time.Duration }

// A length the code does not show.
func asked(ctx context.Context, c config, limit time.Duration, end time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	ctx, stop := context.WithTimeout(ctx, c.limit+time.Hour)
	defer stop()
	ctx, last := context.WithDeadline(ctx, end)
	defer last()
	return wait(ctx, "all")
}

func chosen(ctx context.Context, quick bool) error {
	limit := time.Hour
	if quick {
		limit = time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	return wait(ctx, "all")
}

func defaulted(ctx context.Context, limit time.Duration) error {
	if limit == 0 {
		limit = time.Hour
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	return wait(ctx, "all")
}

func plain(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	return wait(ctx, "all")
}

func wait(ctx context.Context, _ string) error { <-ctx.Done(); return ctx.Err() }
`
	var want []int
	for i, line := range strings.Split(source, "\n") {
		if strings.Contains(line, "// want") {
			want = append(want, i+1)
		}
	}
	assert.ElementsMatch(t, want, rulestest.GoProjectRuleLines(t, NewLongContextDeadlineRule(), "night/night.go", source))
}

// The limit is declared in another file of the package.
func TestLongContextDeadlineOfOtherFile(t *testing.T) {
	assert.Equal(t, []string{"night/run.go:9"}, rulestest.ProjectRulePlaces(t, NewLongContextDeadlineRule(), map[string]string{
		"night/limits.go": "package night\n\nimport \"time\"\n\nvar batchLimit = 4 * time.Hour\n",
		"night/run.go": `package night

import (
	"context"
	"time"
)

func batch(run func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), batchLimit+time.Minute)
	defer cancel()
	return run(ctx)
}
`,
	}))
}
