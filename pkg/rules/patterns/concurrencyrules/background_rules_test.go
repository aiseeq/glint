package concurrencyrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/stretchr/testify/assert"
)

// A polling goroutine with no recover dies with the whole server on one bad
// provider response; so does a goroutine an HTTP handler leaves running after
// it answered, outside the middleware's recover.
func TestBackgroundGoroutineWithoutRecover(t *testing.T) {
	assert.Equal(t, []string{"svc/poll.go:24", "svc/poll.go:34", "svc/poll.go:61"}, patterntest.TypedFuncFindings(t, NewBackgroundGoroutineWithoutRecoverRule(), map[string]string{
		"guard/guard.go": `package guard

func Recover(name string) {
	if r := recover(); r != nil {
		println(name)
	}
}

func Run(name string, f func()) {
	defer Recover(name)
	f()
}
`,
		"svc/poll.go": `package svc

import (
	"net/http"
	"time"

	"example.com/rulestest/guard"
)

type Service struct {
	ticker *time.Ticker
	done   chan struct{}
}

func (s *Service) refresh() {}

func (s *Service) loop() {
	for range s.ticker.C {
		s.refresh()
	}
}

func (s *Service) Start() {
	go func() {
		for {
			select {
			case <-s.ticker.C:
				s.refresh()
			case <-s.done:
				return
			}
		}
	}()
	go s.loop()
	go func() {
		defer guard.Recover("guarded")
		for range s.ticker.C {
			s.refresh()
		}
	}()
	go func() {
		for range s.ticker.C {
			guard.Run("iteration", s.refresh)
		}
	}()
	go s.refresh()
	go func() {
		defer func() {
			if r := recover(); r != nil {
				println("recovered")
			}
		}()
		for {
			s.refresh()
		}
	}()
}

func (s *Service) Handle(w http.ResponseWriter, req *http.Request) {
	w.WriteHeader(http.StatusAccepted)
	go func() {
		s.refresh()
	}()
}
`,
	}))
}

// A getter that builds a package-level value on first use without sync races
// its concurrent first callers: two instances, a torn read.
func TestLazyGlobalInitWithoutSync(t *testing.T) {
	assert.Equal(t, []string{"logs/logs.go:26"}, patterntest.TypedFuncFindings(t, NewLazyGlobalInitWithoutSyncRule(), map[string]string{
		"logs/logs.go": `package logs

import "sync"

type Logger struct{ name string }

func newLogger() *Logger { return &Logger{name: "default"} }

var (
	shared     *Logger
	guarded    *Logger
	guardedMu  sync.Mutex
	once       *Logger
	onceGuard  sync.Once
	registry   map[string]*Logger
	configured *Logger
)

func init() {
	if configured == nil {
		configured = newLogger()
	}
}

func Shared() *Logger {
	if shared == nil {
		shared = newLogger()
	}
	return shared
}

func Guarded() *Logger {
	guardedMu.Lock()
	defer guardedMu.Unlock()
	if guarded == nil {
		guarded = newLogger()
	}
	return guarded
}

func Once() *Logger {
	onceGuard.Do(func() { once = newLogger() })
	return once
}

func Lookup(name string) *Logger {
	local := registry[name]
	if local == nil {
		local = newLogger()
	}
	return local
}
`,
	}))
}

// A fee sized for one period and dated today, written from a polling loop
// with no check that today's entry exists, is booked on every tick: several
// times a day.
func TestDatedEntryEveryTick(t *testing.T) {
	assert.Equal(t, []string{"fees/poll.go:24"}, patterntest.TypedFuncFindings(t, NewDatedEntryEveryTickRule(), map[string]string{
		"fees/fees.go": `package fees

import "time"

type Entry struct {
	Account string
	Amount  float64
	Date    string
}

type Ledger struct{}

func (l *Ledger) RecordEntry(e *Entry) error { return nil }
func (l *Ledger) LatestDate(account string) string { return "" }

type Fees struct{ ledger *Ledger }

func (f *Fees) Accrue(account string, rate float64) error {
	today := time.Now().UTC().Format("2006-01-02")
	entry := &Entry{Account: account, Amount: rate / 365, Date: today}
	return f.ledger.RecordEntry(entry)
}

func (f *Fees) AccrueOnce(account string, rate float64) error {
	today := time.Now().UTC().Format("2006-01-02")
	if f.ledger.LatestDate(account) == today {
		return nil
	}
	return f.ledger.RecordEntry(&Entry{Account: account, Amount: rate / 365, Date: today})
}
`,
		"fees/poll.go": `package fees

import "time"

type Poller struct {
	fees     *Fees
	accounts []string
	ledger   *Ledger
}

func (p *Poller) refreshPrices() {}

func (p *Poller) snapshots() {
	for _, account := range p.accounts {
		_ = p.fees.Accrue(account, 0.02)
	}
}

func (p *Poller) Start(interval time.Duration) {
	ticker := time.NewTicker(interval)
	go func() {
		for range ticker.C {
			p.refreshPrices()
			p.snapshots()
			for _, account := range p.accounts {
				_ = p.fees.AccrueOnce(account, 0.02)
			}
		}
	}()
}

func (p *Poller) Daily() {
	today := time.Now().UTC().Format("2006-01-02")
	ticker := time.NewTicker(time.Hour)
	for {
		select {
		case <-ticker.C:
			for _, account := range p.accounts {
				if p.ledger.LatestDate(account) != today {
					_ = p.fees.Accrue(account, 0.02)
				}
			}
		}
	}
}
`,
	}))
}

// A recover helper of another module guards the goroutine as a helper of the
// project does: its body is read from the dependency's source.
func TestBackgroundGoroutineRecoverFromDependency(t *testing.T) {
	assert.Equal(t, []string{"svc/poll.go:104", "svc/poll.go:115", "svc/poll.go:34", "svc/poll.go:40", "svc/poll.go:45", "svc/poll.go:52"}, patterntest.TypedFuncFindings(t, NewBackgroundGoroutineWithoutRecoverRule(), map[string]string{
		"go.mod": "module example.com/rulestest\n\ngo 1.24\n\n" +
			"require (\n\tgithub.com/shopspring/decimal v0.0.0\n\texample.com/safe v0.0.0\n)\n\n" +
			"replace github.com/shopspring/decimal => ./third_party/decimal\n\n" +
			"replace example.com/safe => ./third_party/safe\n\n" +
			"require example.com/odd v0.0.0\n\nreplace example.com/odd => ./third_party/odd\n\n" +
			"require guardlib v0.0.0\n\nreplace guardlib => ./third_party/guardlib\n",
		"third_party/guardlib/go.mod": "module guardlib\n\ngo 1.24\n",
		"third_party/guardlib/guard.go": `package guardlib

func Run(f func()) {
	defer func() { _ = recover() }()
	f()
}
`,
		"third_party/safe/go.mod": "module example.com/safe\n\ngo 1.24\n",
		"third_party/odd/go.mod":  "module example.com/odd\n\ngo 1.24\n",
		"third_party/odd/recover.go": `package odd

func recover() any { return nil }
`,
		"third_party/odd/catch.go": `package odd

func Catch() {
	if r := recover(); r != nil {
		println("caught")
	}
}
`,
		"third_party/safe/safe.go": `package safe

func Recover(name string, onPanic func(any)) {
	if r := recover(); r != nil && onPanic != nil {
		onPanic(r)
	}
}

func Run(name string, f func()) {
	defer Recover(name, nil)
	f()
}

func Trace(name string) { println(name) }

func RunWith(Recover func(), f func()) {
	defer Recover()
	f()
}

func RunAll(fs ...func()) {
	defer func() { _ = recover() }()
	for _, f := range fs {
		f()
	}
}

type Job struct {
	Name string
	Fn   func()
}

func RunJob(j Job) {
	defer func() { _ = recover() }()
	j.Fn()
}

type Runner interface{ Run() }

func RunRunner(r Runner) {
	defer func() { _ = recover() }()
	r.Run()
}

type Task func()

func (t Task) Safe() {
	defer func() { _ = recover() }()
	t()
}

func GenericF[F ~func()](f F) {
	defer func() { _ = recover() }()
	f()
}
`,
		"svc/poll.go": `package svc

import (
	"go/parser"
	"go/token"
	"log/slog"
	"sync"
	"time"

	"example.com/odd"
	"example.com/safe"
	"guardlib"
)

type Cache struct {
	ticker *time.Ticker
	name   string
}

func (c *Cache) refresh() {}

func (c *Cache) Start() {
	go func() {
		defer safe.Recover("warmer:"+c.name, nil)
		for range c.ticker.C {
			c.refresh()
		}
	}()
	go func() {
		for range c.ticker.C {
			safe.Run("iteration", c.refresh)
		}
	}()
	go func() {
		defer safe.Trace("traced")
		for range c.ticker.C {
			c.refresh()
		}
	}()
	go func() {
		for range c.ticker.C {
			safe.RunWith(func() {}, c.refresh)
		}
	}()
	go func() {
		defer odd.Catch()
		for range c.ticker.C {
			c.refresh()
		}
	}()

	go func() {
		for range c.ticker.C {
			_, _ = parser.ParseExprFrom(token.NewFileSet(), "x", "1", 0)
			c.refresh()
		}
	}()
}

type runner struct{ c *Cache }

func (r runner) Run() { r.c.refresh() }

// Each hands the guard the work it runs: no finding.
func (c *Cache) Guarded(fns []func()) {
	go func() {
		for range c.ticker.C {
			safe.RunAll(fns...)
		}
	}()
	go func() {
		for range c.ticker.C {
			safe.RunJob(safe.Job{Fn: c.refresh})
		}
	}()
	go func() {
		for range c.ticker.C {
			safe.RunRunner(runner{c})
		}
	}()
	go func() {
		for range c.ticker.C {
			safe.Task(c.refresh).Safe()
		}
	}()
	go func() {
		for range c.ticker.C {
			guardlib.Run(c.refresh)
		}
	}()
}

func StartGeneric[F ~func()](ticker *time.Ticker, f F) {
	go func() {
		for range ticker.C {
			safe.GenericF(f)
		}
	}()
}

// Resolve's recover covers the LogValue call it makes, not the refresh after
// it: a function of the standard library guards nothing.
func (c *Cache) Resolving(v slog.Value) {
	go func() {
		for range c.ticker.C {
			_ = v.Resolve()
			c.refresh()
		}
	}()
}

// The recover of OnceFunc guards the call of its function, not the deferring
// goroutine.
func (c *Cache) Once() {
	go func() {
		defer sync.OnceFunc(c.refresh)
		for range c.ticker.C {
			c.refresh()
		}
	}()
}
`,
	}))
}

// A polling goroutine the starting function stops and waits for accompanies
// one piece of work. One whose channel nobody receives from or a select only
// checks, one a service
// keeps in its fields, and one a handler starts are left to themselves.
func TestBackgroundGoroutineAwaitedByItsStarter(t *testing.T) {
	assert.Equal(t, []string{"svc/notify.go:102", "svc/notify.go:182", "svc/notify.go:199", "svc/notify.go:217", "svc/notify.go:51", "svc/notify.go:68", "svc/notify.go:85"}, patterntest.TypedFuncFindings(t, NewBackgroundGoroutineWithoutRecoverRule(), map[string]string{
		"svc/notify.go": `package svc

import (
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

func notifyWhileRunning(log io.Writer) (stop func()) {
	done, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				fmt.Fprintln(log, "still running")
			}
		}
	}()
	return func() { close(done); <-finished }
}

func work(log io.Writer, run func()) {
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			case <-time.After(time.Minute):
				fmt.Fprintln(log, "still running")
			}
		}
	}()
	run()
	close(done)
	wg.Wait()
}

func startUnawaited(log io.Writer) (stop func()) {
	done, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		for {
			select {
			case <-done:
				return
			case <-time.After(time.Minute):
				fmt.Fprintln(log, "still running")
			}
		}
	}()
	return func() { close(done) }
}

type Service struct{ finished, done chan struct{} }

func (s *Service) Start(log io.Writer) {
	go func() {
		defer close(s.finished)
		for {
			select {
			case <-s.done:
				return
			case <-time.After(time.Minute):
				fmt.Fprintln(log, "still running")
			}
		}
	}()
}

func (s *Service) Stop() { close(s.done); <-s.finished }

func handle(w http.ResponseWriter, r *http.Request) {
	done, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		for {
			select {
			case <-done:
				return
			case <-time.After(time.Minute):
				fmt.Fprintln(w, "still running")
			}
		}
	}()
	close(done)
	<-finished
}

func startChecked(log io.Writer) {
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for range time.Tick(time.Minute) {
			fmt.Fprintln(log, "still running")
		}
	}()
	select {
	case <-finished:
		fmt.Fprintln(log, "already stopped")
	default:
	}
}

func startBounded(log io.Writer, stop chan struct{}) {
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for {
			select {
			case <-stop:
				return
			case <-time.After(time.Minute):
				fmt.Fprintln(log, "still running")
			}
		}
	}()
	select {
	case <-finished:
	case <-time.After(time.Hour):
	}
}

func startDrained(log io.Writer, ready chan struct{}) {
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for range time.Tick(time.Minute) {
			fmt.Fprintln(log, "still running")
		}
	}()
	select {
	case <-ready:
	default:
		<-finished
	}
}

func startPolled(log io.Writer, stop chan struct{}) {
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for range time.Tick(time.Minute) {
			fmt.Fprintln(log, "still running")
		}
	}()
	close(stop)
	for {
		select {
		case <-finished:
			return
		default:
			time.Sleep(time.Millisecond)
		}
	}
}

func startRanged(log io.Writer) {
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for range time.Tick(time.Minute) {
			fmt.Fprintln(log, "still running")
		}
	}()
	for range finished {
	}
}

func startTried(log io.Writer) {
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for range time.Tick(time.Minute) {
			fmt.Fprintln(log, "still running")
		}
	}()
	for range 3 {
		select {
		case <-finished:
			return
		default:
		}
	}
}

func startBroken(log io.Writer) {
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for range time.Tick(time.Minute) {
			fmt.Fprintln(log, "still running")
		}
	}()
	for {
		select {
		case <-finished:
			break
		default:
		}
		return
	}
}

func startCounted(log io.Writer) {
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for range time.Tick(time.Minute) {
			fmt.Fprintln(log, "still running")
		}
	}()
	for i := 0; ; i++ {
		select {
		case <-finished:
			return
		default:
		}
		if i == 3 {
			return
		}
	}
}
`,
	}))
}
