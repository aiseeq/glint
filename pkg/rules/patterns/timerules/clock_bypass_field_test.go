package timerules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A type that takes its clock from a field reads the standard one in a method:
// the moment escapes the clock a test sets.
func TestClockBypassFieldClock(t *testing.T) {
	violations, err := NewClockBypassRule().AnalyzeGoProject(rulestest.Project(t, map[string]string{
		"go.mod": "module example.test/project\n\ngo 1.24\n",
		"store/store.go": `package store

import "time"

type Clock interface{ Now() time.Time }

type Store struct {
	now func() time.Time
	at  time.Time
}

func NewStore() *Store { return &Store{now: time.Now, at: time.Now()} }

func (s *Store) Touch()  { s.at = s.now() }
func (s *Store) Record() { s.at = time.Now() }
func (s Store) Expired() bool {
	limit := s.at.Add(time.Hour)
	return time.Now().After(limit)
}

type Queue struct {
	timeSource Clock
	at         time.Time
}

func (q *Queue) Push() { q.at = time.Now() }

type Embedded struct {
	Clock *Queue
	clock Clock
}

func (e *Embedded) Push() { func() { _ = time.Now().UTC() }() }

func (s *Store) Late() bool {
	now := time.Now()
	return now.After(s.at)
}

func (s *Store) Save(put func(at time.Time)) {
	at := time.Now()
	put(at)
}

func (s *Store) Close() { defer func() { s.at = time.Now() }() }
`,
	}))
	require.NoError(t, err)
	assert.Equal(t, []string{"store/store.go:15", "store/store.go:18", "store/store.go:26", "store/store.go:33", "store/store.go:36", "store/store.go:41", "store/store.go:45"}, patterntest.FoundLines(violations))
	assert.Contains(t, violations[0].Message, "the field now")
}

// The standard clock stands in for a clock that is not set, measures an
// interval and gives the deadline of a connection; a type with no clock and a
// type that is a clock read it by right.
func TestClockBypassFieldClockNegatives(t *testing.T) {
	violations, err := NewClockBypassRule().AnalyzeGoProject(rulestest.Project(t, map[string]string{
		"go.mod": "module example.test/project\n\ngo 1.24\n",
		"store/store.go": `package store

import (
	"context"
	"net"
	"time"
)

type Store struct {
	now  func() time.Time
	conn net.Conn
	at   time.Time
}

func (s *Store) moment() time.Time {
	if s.now == nil {
		return time.Now()
	}
	return s.now()
}

func (s *Store) SetDefaults() { s.now = time.Now }

func (s *Store) Work() time.Duration {
	start := time.Now()
	s.at = s.now()
	return time.Since(start)
}

func (s *Store) Read(ctx context.Context) error {
	ctx, cancel := context.WithDeadline(ctx, time.Now().Add(time.Second))
	defer cancel()
	_ = ctx
	return s.conn.SetReadDeadline(time.Now().Add(time.Second))
}

func (s *Store) Bound(ctx context.Context) (context.Context, context.CancelFunc) {
	deadline := time.Now().Add(time.Second)
	if own, ok := ctx.Deadline(); ok && own.Before(deadline) {
		deadline = own
	}
	return context.WithDeadline(ctx, deadline)
}

func (s *Store) Load(log func(time.Duration)) {
	defer func(begin time.Time) { log(time.Since(begin)) }(time.Now())
	defer observe("load", time.Now())
	start := time.Now()
	defer observe("stat", start)
	began := time.Now()
	observe("list", began)
}

func observe(string, time.Time) {}

type metrics interface{ Observe(op string, start time.Time, err error) }

func (s *Store) Observed(m metrics) (err error) {
	start := time.Now()
	defer func() { m.Observe("load", start, err) }()
	before := time.Now()
	m.Observe("stat", before, nil)
	return nil
}

func (s *Store) Steps(log func(time.Duration)) {
	t0 := time.Now()
	t1 := time.Now()
	log(t1.Sub(t0))
	last := time.Now()
	for range 10 {
		if time.Since(last) > time.Second {
			last = time.Now()
		}
	}
}

func (s *Store) Moment() time.Time {
	now := s.now
	if now == nil {
		return time.Now()
	}
	return now()
}

func (s *Store) Wait(limit time.Duration) bool {
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		if s.at.IsZero() {
			return true
		}
	}
	return time.Until(deadline) > 0
}

func (s *Store) Hold(timer *time.Timer) bool {
	return timer.Stop() && time.Now().Before(s.at)
}

type Poller struct {
	pollingNow func() time.Time
	boot       func() time.Time
	at         time.Time
}

func (p *Poller) Touch() { p.at = time.Now() }

type Plain struct {
	at    time.Time
	parse func(string) time.Time
}

func (p *Plain) Touch() { p.at = time.Now() }

type shifted struct{ now func() time.Time }

func (c *shifted) Now() time.Time      { return c.now() }
func (c *shifted) Drift() time.Duration { return time.Since(c.now()) }
func (c *shifted) Real() time.Time     { return time.Now() }
`,
	}))
	require.NoError(t, err)
	assert.Empty(t, patterntest.FoundLines(violations))
}

// The bound of a window is counted from the clock of the type, whatever the
// variable and the parameter are called; the start of a measured interval is not
// shifted.
func TestClockBypassFieldClockWindow(t *testing.T) {
	violations, err := NewClockBypassRule().AnalyzeGoProject(rulestest.Project(t, map[string]string{
		"go.mod": "module example.test/project\n\ngo 1.24\n",
		"limit/limit.go": `package limit

import "time"

type repo interface {
	CountSince(since time.Time) int
	Record(start time.Time)
}

type Limiter struct {
	now  func() time.Time
	repo repo
}

func (l *Limiter) Allowed() bool {
	since := time.Now().Add(-time.Hour)
	return l.repo.CountSince(since) < 10
}

func (l *Limiter) AllowedCutoff() bool {
	cutoff := time.Now().UTC().Truncate(time.Hour)
	return l.repo.CountSince(cutoff) < 10
}

func (l *Limiter) Measured() {
	start := (time.Now().UTC())
	l.repo.Record(start)
}
`,
	}))
	require.NoError(t, err)
	assert.Equal(t, []string{"limit/limit.go:16", "limit/limit.go:21"}, patterntest.FoundLines(violations))
}

// The type of package main is the whole program: its clock serves one part.
func TestClockBypassFieldClockMain(t *testing.T) {
	violations, err := NewClockBypassRule().AnalyzeGoProject(rulestest.Project(t, map[string]string{
		"go.mod": "module example.test/project\n\ngo 1.24\n",
		"main.go": `package main

import "time"

type app struct {
	now func() time.Time
	at  time.Time
}

func (a *app) touch() { a.at = time.Now() }

func main() { (&app{now: time.Now}).touch() }
`,
	}))
	require.NoError(t, err)
	assert.Empty(t, patterntest.FoundLines(violations))
}
