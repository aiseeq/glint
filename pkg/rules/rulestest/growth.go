package rulestest

import (
	"math"
	"syscall"
	"testing"
	"time"
)

// GrowthAtScale compares the fastest of three runs at n and at scale times
// n, in CPU time of the process: a loaded machine delays the run, it does not make
// the run do more work, so the ratio does not follow the load (a wall clock
// did: 14.11, load 25, a linear path measured 8.3 times for 4 times the input).
// The limit sits between the scale and its square, so a path gone quadratic
// fails.
func GrowthAtScale(t *testing.T, operation func(int), n, scale int) float64 {
	t.Helper()
	fastest := func(size int) time.Duration {
		best := time.Duration(math.MaxInt64)
		for range 3 {
			start := ProcessCPUTime(t)
			operation(size)
			best = min(best, ProcessCPUTime(t)-start)
		}
		return best
	}
	smallRun := fastest(n)
	t.Logf("SMALLRUN %s %.0f", t.Name(), float64(smallRun)/float64(time.Microsecond))
	small := max(smallRun, 100*time.Microsecond)
	return float64(fastest(scale*n)) / float64(small)
}

// ProcessCPUTime is the user and system time the test process has used, the
// garbage collector's threads included.
func ProcessCPUTime(t *testing.T) time.Duration {
	t.Helper()
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		t.Fatalf("read the CPU time of the process: %v", err)
	}
	return time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
}
