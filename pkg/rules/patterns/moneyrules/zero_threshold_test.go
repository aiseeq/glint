package moneyrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A threshold configured as 0 means "off" — the webhook check knows it, the
// inactivity check compares against 0 and warns after every success.
func TestZeroThresholdNotHonored(t *testing.T) {
	violations, err := NewZeroThresholdNotHonoredRule().AnalyzeGoProject(rulestest.Project(t, map[string]string{
		"health/monitor.go": `package health

import "time"

type Thresholds struct {
	Inactivity        time.Duration
	WebhookInactivity time.Duration
	Timeout           time.Duration
	Failures          int
	Retries           int
}

var defaults = map[string]Thresholds{
	"api":  {Inactivity: time.Hour, WebhookInactivity: 12 * time.Hour, Timeout: time.Second, Failures: 3, Retries: 2},
	"mail": {Inactivity: 0, WebhookInactivity: 0, Timeout: time.Second, Failures: 0, Retries: 0},
}

type Status struct {
	LastSuccess, LastWebhook time.Time
	Failures, Attempts       int
	Warning                  bool
}

func checkInactivity(s *Status, t Thresholds, now time.Time) {
	if now.Sub(s.LastSuccess) <= t.Inactivity {
		return
	}
	s.Warning = true
}

func checkWebhook(s *Status, t Thresholds, now time.Time) {
	if t.WebhookInactivity <= 0 {
		return
	}
	if now.Sub(s.LastWebhook) <= t.WebhookInactivity {
		return
	}
	s.Warning = true
}

func checkFailures(s *Status, t Thresholds) {
	if s.Failures >= t.Failures {
		s.Warning = true
	}
}

func slow(elapsed time.Duration, t Thresholds) bool {
	return elapsed > t.Timeout
}

func byFailures(ts []Thresholds) func(i, j int) bool {
	return func(i, j int) bool { return ts[i].Failures < ts[j].Failures }
}

func retry(s *Status, t Thresholds) bool {
	if t.Retries == 0 {
		return false
	}
	return s.Attempts < t.Retries
}
`,
	}))
	require.NoError(t, err)
	assert.Equal(t, []string{"health/monitor.go:25", "health/monitor.go:42"}, patterntest.FoundLines(violations))
}

// A sign check (x < 0) says a negative value is invalid, not that 0 means
// off: a point whose coordinates are only checked against the edge of the
// map is a position, and 0 is a place on it. Seen as a box test.
func TestZeroThresholdNotHonoredSignCheckIsNoOff(t *testing.T) {
	violations, err := NewZeroThresholdNotHonoredRule().AnalyzeGoProject(rulestest.Project(t, map[string]string{
		"geo/box.go": `package geo

type Point struct{ X, Y int32 }

var steps = []Point{{X: 0, Y: -3}, {X: 2, Y: 0}}

func onMap(pt Point) bool { return !(pt.X < 0 || pt.Y < 0) && pt.X >= 0 }

type box struct{ minX, minY, maxX, maxY int32 }

func (b box) inside(p Point) bool {
	return p.X >= b.minX && p.X <= b.maxX && p.Y >= b.minY && p.Y <= b.maxY
}

func clamp(x0, y0, x1, y1 int32, p Point) bool {
	return p.X < x0 || p.X > x1 || p.Y < y0 || p.Y > y1
}
`,
	}))
	require.NoError(t, err)
	assert.Empty(t, patterntest.FoundLines(violations))
}

// The window probes of the review: a threshold of 0 (off) against both
// ends of a window is still reported once the struct checks a field for 0.
func TestZeroThresholdNotHonoredWindowOfThreshold(t *testing.T) {
	violations, err := NewZeroThresholdNotHonoredRule().AnalyzeGoProject(rulestest.Project(t, map[string]string{
		"alerts/limits.go": `package alerts

import "time"

type Limits struct {
	Errors, Warnings int
	Latency          time.Duration
}

var Quiet = Limits{Errors: 0, Warnings: 0, Latency: 0}

func (l Limits) Silent() bool { return l.Warnings == 0 }

type window struct {
	minErrors, maxErrors   int
	minLatency, maxLatency time.Duration
}

func flapping(w window, l Limits) bool {
	return w.minErrors <= l.Errors && w.maxErrors > l.Errors
}

func level(w window, l Limits) int {
	if w.minLatency > l.Latency {
		return 2
	}
	if w.maxLatency < l.Latency {
		return 0
	}
	return 1
}
`,
	}))
	require.NoError(t, err)
	assert.Equal(t, []string{"alerts/limits.go:20", "alerts/limits.go:20", "alerts/limits.go:24", "alerts/limits.go:27"}, patterntest.FoundLines(violations))
}
