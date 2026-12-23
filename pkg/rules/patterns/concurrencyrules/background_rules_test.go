package concurrencyrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/gorules"
	"github.com/aiseeq/glint/pkg/rules/patterns/httprules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/patterns/timerules"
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

// A calendar date cut from a time in the process's zone shifts by a day
// around midnight depending on where the binary runs; a date stored or
// compared with UTC-based dates takes it UTC.
func TestDateFromLocalClock(t *testing.T) {
	assert.Equal(t, []string{"ledger/ledger.go:23", "ledger/ledger.go:24", "ledger/ledger.go:26"}, patterntest.TypedFuncFindings(t, timerules.NewDateFromLocalClockRule(), map[string]string{
		"ledger/ledger.go": `package ledger

import "time"

type Transfer struct {
	ID        string    ` + "`db:\"id\"`" + `
	Timestamp time.Time ` + "`db:\"timestamp\"`" + `
}

type Window struct {
	From time.Time
}

type Entry struct {
	Date string
}

const stamp = "2006-01-02 15:04:05"

func record(tr *Transfer, w Window, loc *time.Location) []Entry {
	now := time.Now()
	entries := []Entry{
		{Date: time.Now().Format("2006-01-02")},
		{Date: time.Now().AddDate(0, 0, -1).Format(time.DateOnly)},
		{Date: time.Now().UTC().Format("2006-01-02")},
		{Date: now.Format("2006-01-02")},
		{Date: now.UTC().Format("2006-01-02")},
		{Date: time.Now().In(loc).Format("2006-01-02")},
		{Date: time.Now().Format(stamp)},
		{Date: w.From.Format("2006-01-02")},
		{Date: tr.Timestamp.Format("2006-01-02")},
		{Date: tr.Timestamp.UTC().Format("2006-01-02")},
	}
	return entries
}
`,
	}))
}

// A validator that fills defaults into the zero fields of what it checks
// restores the default over the operator's choice when an update path calls
// it: a cleared field comes back.
func TestValidatorFillsDefaultsOnUpdate(t *testing.T) {
	assert.Equal(t, []string{"core/core.go:32"}, patterntest.TypedFuncFindings(t, gorules.NewValidatorFillsDefaultsOnUpdateRule(), map[string]string{
		"core/core.go": `package core

import "errors"

const defaultZone = "UTC"

type Account struct {
	ID       string
	Limit    float64
	Zone     string
	Currency string
}

type Service struct{}

func (s *Service) save(a *Account) error { return nil }

func (s *Service) CreateAccount(a *Account) error {
	if err := validateAccount(a); err != nil {
		return err
	}
	return s.save(a)
}

func (s *Service) UpdateAccount(a *Account) error {
	if a.ID == "" {
		return errors.New("id is required")
	}
	if err := checkCurrency(a); err != nil {
		return err
	}
	if err := validateAccount(a); err != nil {
		return err
	}
	return s.save(a)
}

func validateAccount(a *Account) error {
	if a.Limit == 0 {
		a.Limit = 30
	}
	if a.Zone == "" {
		a.Zone = defaultZone
	}
	if a.Limit < 0 {
		return errors.New("limit must be positive")
	}
	return nil
}

func checkCurrency(a *Account) error {
	if a.Currency == "" {
		return errors.New("currency is required")
	}
	return nil
}
`,
	}))
}

// A date glued into a reference or a file name, or only logged, carries the
// host's day harmlessly.
func TestDateFromLocalClockText(t *testing.T) {
	assert.Empty(t, patterntest.TypedFuncFindings(t, timerules.NewDateFromLocalClockRule(), map[string]string{
		"refs/refs.go": `package refs

import (
	"fmt"
	"log/slog"
	"time"
)

func Reference(id string) string {
	return "REF-" + time.Now().Format("20060102") + "-" + id
}

func StateFile(dir string) string {
	today := time.Now().Format("2006-01-02")
	slog.Info("state file", "day", today)
	return fmt.Sprintf("%s/state-%s.json", dir, today)
}
`,
	}))
}

// An update handler that decodes value fields and builds the entity from
// scratch overwrites every field the request left out with its zero value.
func TestUpdateHandlerResetsOmittedFields(t *testing.T) {
	assert.Equal(t, []string{"api/api.go:46"}, patterntest.TypedFuncFindings(t, httprules.NewUpdateHandlerResetsOmittedFieldsRule(), map[string]string{
		"api/api.go": `package api

import (
	"encoding/json"
	"net/http"
)

type Position struct {
	ID     string
	Name   string
	Amount float64
	Status string
}

func NewPosition(name string, amount float64) *Position {
	return &Position{Name: name, Amount: amount}
}

type Service struct{}

func (s *Service) UpdatePosition(p *Position) error         { return nil }
func (s *Service) GetPosition(id string) (*Position, error) { return &Position{ID: id}, nil }

type Router struct{ svc *Service }

type updateRequest struct {
	Name   string  ` + "`json:\"name\"`" + `
	Amount float64 ` + "`json:\"amount\"`" + `
	Status string  ` + "`json:\"status\"`" + `
}

type patchRequest struct {
	Name   *string  ` + "`json:\"name\"`" + `
	Amount *float64 ` + "`json:\"amount\"`" + `
}

func (r *Router) update(w http.ResponseWriter, req *http.Request) {
	var body updateRequest
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	pos := NewPosition(body.Name, body.Amount)
	pos.ID = req.PathValue("id")
	pos.Status = body.Status
	if err := r.svc.UpdatePosition(pos); err != nil {
		http.Error(w, "update failed", http.StatusInternalServerError)
	}
}

func (r *Router) updateLoaded(w http.ResponseWriter, req *http.Request) {
	var body updateRequest
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	pos, err := r.svc.GetPosition(req.PathValue("id"))
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	pos.Name = body.Name
	_ = r.svc.UpdatePosition(pos)
}

func (r *Router) patch(w http.ResponseWriter, req *http.Request) {
	var body patchRequest
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	pos := &Position{ID: req.PathValue("id")}
	if body.Name != nil {
		pos.Name = *body.Name
	}
	_ = r.svc.UpdatePosition(pos)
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
// one piece of work. One whose channel nobody receives from, one a service
// keeps in its fields, and one a handler starts are left to themselves.
func TestBackgroundGoroutineAwaitedByItsStarter(t *testing.T) {
	assert.Equal(t, []string{"svc/notify.go:51", "svc/notify.go:68", "svc/notify.go:85"}, patterntest.TypedFuncFindings(t, NewBackgroundGoroutineWithoutRecoverRule(), map[string]string{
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
`,
	}))
}
