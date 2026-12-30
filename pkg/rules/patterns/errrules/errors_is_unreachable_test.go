package errrules

import (
	"slices"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A layer that answers "not found" with its own sentinel, or with text, leaves
// a caller's check for the driver's sentinel dead: the check never matches,
// and a missing record leaves as a server error.
func TestErrorsIsTargetUnreachable(t *testing.T) {
	violations, err := NewErrorsIsTargetUnreachableRule().AnalyzeGoProject(rulestest.Project(t, map[string]string{
		"store/store.go": `package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

var ErrNotFound = errors.New("not found")

var ErrAbsent = ErrNotFound

type Helper struct{}

func (h *Helper) Wrap(err error, op string) error {
	if err == nil {
		return nil
	}
	if err == sql.ErrNoRows {
		return fmt.Errorf("%s: no record", op)
	}
	return fmt.Errorf("%s: %w", op, err)
}

type Repo struct {
	db     *sql.DB
	helper *Helper
}

func (r *Repo) Touch(ctx context.Context, id string) error {
	_, err := r.db.ExecContext(ctx, "UPDATE items SET seen = true WHERE id = $1", id)
	if err != nil {
		return r.helper.Wrap(err, "touch")
	}
	return nil
}

func (r *Repo) Find(ctx context.Context, id string) (string, error) {
	var name string
	err := r.db.QueryRowContext(ctx, "SELECT name FROM items WHERE id = $1", id).Scan(&name)
	if err != nil {
		if err == sql.ErrNoRows {
			return "", ErrAbsent
		}
		return "", r.helper.Wrap(err, "find")
	}
	return name, nil
}

func (r *Repo) Load(ctx context.Context, id string) (string, error) {
	var name string
	if err := r.db.QueryRowContext(ctx, "SELECT name FROM items WHERE id = $1", id).Scan(&name); err != nil {
		return "", fmt.Errorf("load: %w", err)
	}
	return name, nil
}

func (r *Repo) Mark(ctx context.Context, id string) error {
	res, err := r.db.ExecContext(ctx, "UPDATE items SET marked = true WHERE id = $1", id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("item %s not found", id)
	}
	return nil
}

type Status string

type Code struct{ value string }

func (c *Code) Scan(src any) error {
	if src == nil {
		return ErrNotFound
	}
	return nil
}

func (r *Repo) State(ctx context.Context, id string) (Status, error) {
	var state Status
	err := r.db.QueryRowContext(ctx, "SELECT state FROM items WHERE id = $1", id).Scan(&state)
	return state, err
}

func (r *Repo) Coded(ctx context.Context, id string) (Code, error) {
	var code Code
	err := r.db.QueryRowContext(ctx, "SELECT code FROM items WHERE id = $1", id).Scan(&code)
	return code, err
}

type MissingError struct{ cause error }

func (e *MissingError) Error() string { return "missing" }

func (e *MissingError) Unwrap() error { return e.cause }

func (r *Repo) Drop(ctx context.Context, id string) error {
	if id == "" {
		return &MissingError{}
	}
	return nil
}
`,
		"service/service.go": `package service

import (
	"context"
	"database/sql"
	"errors"
	"net/http"

	"example.com/rulestest/store"
)

type Store interface {
	Touch(ctx context.Context, id string) error
	Find(ctx context.Context, id string) (string, error)
	Load(ctx context.Context, id string) (string, error)
	Mark(ctx context.Context, id string) error
	Drop(ctx context.Context, id string) error
	State(ctx context.Context, id string) (store.Status, error)
	Coded(ctx context.Context, id string) (store.Code, error)
}

var ErrMissing = errors.New("missing")

type Service struct{ store Store }

func (s *Service) Touch(ctx context.Context, id string) error {
	err := s.store.Touch(ctx, id)
	if err == sql.ErrNoRows {
		return ErrMissing
	}
	return err
}

func (s *Service) Find(ctx context.Context, id string) error {
	_, err := s.store.Find(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrMissing
	}
	if errors.Is(err, store.ErrNotFound) {
		return ErrMissing
	}
	return err
}

func (s *Service) Load(ctx context.Context, id string) error {
	_, err := s.store.Load(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrMissing
	}
	return err
}

func (s *Service) Mark(ctx context.Context, id string) error {
	if err := s.store.Mark(ctx, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrMissing
		}
		return err
	}
	return nil
}

func (s *Service) Drop(ctx context.Context, id string) error {
	err := s.store.Drop(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return ErrMissing
	}
	return err
}

func (s *Service) State(ctx context.Context, id string) error {
	_, err := s.store.State(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return ErrMissing
	}
	return err
}

func (s *Service) Coded(ctx context.Context, id string) error {
	_, err := s.store.Coded(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return ErrMissing
	}
	return err
}

func (s *Service) Serve(srv *http.Server) error {
	err := srv.ListenAndServe()
	if errors.Is(err, store.ErrNotFound) {
		return ErrMissing
	}
	return err
}

func (s *Service) Run(ctx context.Context, run func() error) error {
	err := run()
	if errors.Is(err, store.ErrNotFound) {
		return ErrMissing
	}
	return err
}

type CodeError struct{ Code string }

func (e *CodeError) Error() string { return e.Code }

type Result struct{ Err *CodeError }

func NotFound(r Result) bool {
	return errors.Is(r.Err, store.ErrNotFound)
}

type LinkedError struct{ cause error }

func (e *LinkedError) Error() string { return "linked" }

func (e *LinkedError) Unwrap() error { return e.cause }

type Linked struct{ Err *LinkedError }

func LinkedNotFound(r Linked) bool {
	return errors.Is(r.Err, store.ErrNotFound)
}

var setupFailure error

func Setup(ok bool) {
	if !ok {
		setupFailure = errors.New("setup failed")
	}
}

func Ready() error {
	if setupFailure != nil {
		return setupFailure
	}
	return nil
}
`,
	}))
	require.NoError(t, err)
	assert.Equal(t, []string{"service/service.go:110", "service/service.go:28", "service/service.go:36", "service/service.go:55", "service/service.go:73"}, patterntest.FoundLines(violations))
}

func TestErrorsIsTargetUnreachableHandledThenMutatedThroughAddress(t *testing.T) {
	for _, mutation := range []struct {
		name string
		code string
	}{
		{
			name: "call with address",
			code: "s.store.Fill(&err)",
		},
		{
			name: "assignment through pointer",
			code: "p := &err\n\t*p = store.ErrMissing",
		},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			violations, err := NewErrorsIsTargetUnreachableRule().AnalyzeGoProject(rulestest.Project(t, map[string]string{
				"store/store.go": `package store

import "errors"

var ErrMissing = errors.New("missing")

type Store struct{}

func (*Store) Report() error { return ErrMissing }
func (*Store) Fill(err *error) { *err = ErrMissing }
`,
				"service/service.go": `package service

import (
	"errors"

	"example.com/rulestest/store"
)

type Service struct{ store *store.Store }

func (s *Service) Submit() error {
	err := s.store.Report()
	if errors.Is(err, store.ErrMissing) {
		return nil
	}
	` + mutation.code + `
	return err
}
`,
				"api/api.go": `package api

import (
	"errors"

	"example.com/rulestest/service"
	"example.com/rulestest/store"
)

type Handler struct{ service *service.Service }

func (h *Handler) Check() error {
	err := h.service.Submit()
	if errors.Is(err, store.ErrMissing) {
		return nil
	}
	return err
}
`,
			}))
			require.NoError(t, err)
			assert.Empty(t, patterntest.FoundLines(violations))
		})
	}
}

func TestErrorsIsTargetUnreachableHandledThenUntouched(t *testing.T) {
	violations, err := NewErrorsIsTargetUnreachableRule().AnalyzeGoProject(rulestest.Project(t, map[string]string{
		"store/store.go": `package store

import "errors"

var ErrMissing = errors.New("missing")

type Store struct{}

func (*Store) Report() error { return ErrMissing }
`,
		"service/service.go": `package service

import (
	"errors"

	"example.com/rulestest/store"
)

type Service struct{ store *store.Store }

func (s *Service) Submit() error {
	err := s.store.Report()
	if errors.Is(err, store.ErrMissing) {
		return nil
	}
	return err
}
`,
		"api/api.go": `package api

import (
	"errors"

	"example.com/rulestest/service"
	"example.com/rulestest/store"
)

type Handler struct{ service *service.Service }

func (h *Handler) Check() error {
	err := h.service.Submit()
	if errors.Is(err, store.ErrMissing) {
		return nil
	}
	return err
}
`,
	}))
	require.NoError(t, err)
	assert.Equal(t, []string{"api/api.go:14"}, patterntest.FoundLines(violations))
}

// A library returns the project's error when the project handed it one: the
// cause of a cancellation, a function under a type name of the library's, a
// value behind the library's interface, an error itself. A plain library call
// has no way to a sentinel of the project.
func TestErrorsIsTargetUnreachableErrorHandedToLibrary(t *testing.T) {
	const head = `package jobs

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
)

var ErrStalled = errors.New("job stalled")

type Visit = fs.WalkDirFunc

type Visitor fs.WalkDirFunc

type Job struct {
	visit   fs.WalkDirFunc
	alias   Visit
	visitor Visitor
}

func (j *Job) step(string, fs.DirEntry, error) error { return ErrStalled }

type feed struct{}

func (feed) Read([]byte) (int, error) { return 0, ErrStalled }

type brokenFeed struct{ feed }

func (brokenFeed) Error() string { return "broken" }

var _ = []any{context.Cause, io.ReadAll, http.ListenAndServe, os.Remove, filepath.WalkDir}

`
	tests := map[string]struct {
		signature, assign string
		dead              bool
	}{
		"cause of a cancellation":      {"ctx context.Context", "err := context.Cause(ctx)", false},
		"field of a library func type": {"j *Job", `err := filepath.WalkDir(".", j.visit)`, false},
		"field of an alias":            {"j *Job", `err := filepath.WalkDir(".", j.alias)`, false},
		"field of a project func type": {"j *Job", `err := filepath.WalkDir(".", fs.WalkDirFunc(j.visitor))`, false},
		"variable of a func type":      {"visit fs.WalkDirFunc", `err := filepath.WalkDir(".", visit)`, false},
		"method value":                 {"j *Job", `err := filepath.WalkDir(".", j.step)`, false},
		"interface of the library":     {"r io.WriterTo", "_, err := r.WriteTo(os.Stdout)", false},
		"argument behind an interface": {"r io.Reader", "_, err := io.Copy(io.Discard, r)", false},
		"error with a method":          {"", "_, err := io.ReadAll(brokenFeed{})", false},
		"wrapped by the library":       {"feed feed", "wrapped := io.NopCloser(feed)\n\t_, err := io.ReadAll(wrapped)", false},
		"value of the library":         {"path string", "file := http.Dir(path)\n\topened, _ := file.Open(path)\n\terr := opened.Close()", true},
		"value assigned after the use": {"own http.File", "opened, _ := http.Dir(\".\").Open(\".\")\n\terr := opened.Close()\n\topened = own\n\t_ = opened", true},
		"value of either":              {"own http.File", "opened, _ := http.Dir(\".\").Open(\".\")\n\tif own != nil {\n\t\topened = own\n\t}\n\terr := opened.Close()", false},
		"error handed over":            {"j *Job", `err := errors.Unwrap(j.step("", nil, nil))`, false},
		"plain call":                   {"path string", "err := os.Remove(path)", true},
		"call without a callback":      {"addr string", "err := http.ListenAndServe(addr, nil)", true},
		"context is no way to a cause": {"ctx context.Context", "_, err := http.NewRequestWithContext(ctx, http.MethodGet, \"/\", nil)", true},
		"unwrapped error of a library": {"path string", "err := errors.Unwrap(os.Remove(path))", true},
	}
	sources := map[string]map[string]string{}
	for name, test := range tests {
		sources[name] = map[string]string{"jobs/jobs.go": head + "func Check(" + test.signature + ") bool {\n\t" + test.assign + "\n\treturn errors.Is(err, ErrStalled)\n}\n"}
	}
	found := rulestest.RunRuleOnCases(t, NewErrorsIsTargetUnreachableRule(), nil, sources)
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			violations := found[name]
			if test.dead {
				assert.Len(t, violations, 1)
			} else {
				assert.Empty(t, patterntest.FoundLines(violations))
			}
		})
	}
}

// What a closure, or code handed the variable's address, stores is not
// followed: the variable may hold any error once that code could have run.
func TestErrorsIsTargetUnreachableVariableWrittenOutOfSight(t *testing.T) {
	const head = `package jobs

import (
	"errors"
	"fmt"
)

var ErrBusy = errors.New("busy")

func load() error { return fmt.Errorf("load: %w", ErrBusy) }

func other() error { return errors.New("other") }

func run(work func()) { work() }

func subscribe(work func()) (func(), error) { return work, nil }

func fill(err *error, count *int) { *err, *count = load(), 1 }

func track(err *error) func() { *err = load(); return func() {} }

type linked struct{ cause error }

func (l *linked) Error() string { return "linked" }

func (l *linked) Unwrap() error { return l.cause }

type plain struct{}

func (*plain) Error() string { return "plain" }

`
	tests := map[string]struct {
		body string
		dead bool
	}{
		"closure, then wrapped": {`err := errors.New("panicked")
	run(func() { err = load() })
	if late {
		err = fmt.Errorf("too late: %w", err)
	}
	return errors.Is(err, ErrBusy)`, false},
		"closure alone": {`err := other()
	run(func() { err = load() })
	return errors.Is(err, ErrBusy)`, false},
		"closure kept in a variable": {`var err error
	reload := func() { err = load() }
	err = other()
	reload()
	return errors.Is(err, ErrBusy)`, false},
		"deferred inside a closure": {`err := other()
	run(func() { defer func() { err = load() }() })
	return errors.Is(err, ErrBusy)`, false},
		"closure later in the loop": {`err := other()
	for range 2 {
		if errors.Is(err, ErrBusy) {
			return true
		}
		run(func() { err = load() })
	}
	return false`, false},
		"closure kept by the call whose result is assigned": {`var err error
	var stop func()
	stop, err = subscribe(func() { err = load() })
	stop()
	return errors.Is(err, ErrBusy)`, false},
		"range outside a closure": {`var err error
	for _, err = range []error{load()} {
	}
	return errors.Is(err, ErrBusy)`, false},
		"check inside the range": {`err := other()
	for _, err = range []error{load()} {
		if errors.Is(err, ErrBusy) {
			return true
		}
	}
	return false`, false},
		"range in a branch": {`err := other()
	if late {
		for _, err = range []error{load()} {
		}
	}
	return errors.Is(err, ErrBusy)`, false},
		"range inside a closure": {`err := other()
	run(func() {
		for _, err = range []error{load()} {
		}
	})
	return errors.Is(err, ErrBusy)`, false},
		"parentheses inside a closure": {`err := other()
	run(func() { (err) = load() })
	return errors.Is(err, ErrBusy)`, false},
		"parentheses": {`err := other()
	(err) = load()
	return errors.Is(err, ErrBusy)`, false},
		"call that makes the deferred one": {`err := other()
	defer track(&err)()
	return errors.Is(err, ErrBusy)`, false},
		"closure run for the argument of a deferred call": {`err := other()
	defer fmt.Sprint(func() int { err = load(); return 1 }())
	return errors.Is(err, ErrBusy)`, false},
		"guard, then assigned in an inner block": {`err := load()
	if errors.Is(err, ErrBusy) {
		return true
	}
	if late {
		err = load()
		return errors.Is(err, ErrBusy)
	}
	return false`, false},
		"guard, then assigned in a case": {`err := load()
	if errors.Is(err, ErrBusy) {
		return true
	}
	switch {
	case late:
		err = load()
		return errors.Is(err, ErrBusy)
	}
	return false`, false},
		"guard, then assigned in the init of an if": {`err := load()
	if errors.Is(err, ErrBusy) {
		return true
	}
	if err = load(); late {
		return errors.Is(err, ErrBusy)
	}
	return false`, false},
		"guard, then assigned further down the loop": {`err := load()
	if errors.Is(err, ErrBusy) {
		return true
	}
	for range 2 {
		if errors.Is(err, ErrBusy) {
			return true
		}
		err = load()
	}
	return false`, false},
		"wrapped again by each iteration": {`err := other()
	for range 2 {
		err = fmt.Errorf("w: %w", err)
		if errors.Is(err, ErrBusy) {
			return true
		}
		err = errors.Join(err, load())
	}
	return false`, false},
		"assigned outside the closure of the check": {`err := other()
	check := func() bool { return errors.Is(err, ErrBusy) }
	err = load()
	return check()`, false},
		"never assigned it, checked in a closure": {`err := other()
	check := func() bool { return errors.Is(err, ErrBusy) }
	return check()`, true},
		"never assigned it further down the loop": {`err := other()
	for range 2 {
		if errors.Is(err, ErrBusy) {
			return true
		}
		err = other()
	}
	return false`, true},
		"range over its own variable": {`err := other()
	for _, err := range []error{load()} {
		fmt.Println(err)
	}
	return errors.Is(err, ErrBusy)`, true},
		"address handed to the deferred call": {`err := other()
	defer track(&err)
	return errors.Is(err, ErrBusy)`, true},
		"address": {`err, count := other(), 0
	fill(&err, &count)
	return errors.Is(err, ErrBusy)`, false},
		"address of an error type that wraps": {`var link *linked
	if !errors.As(load(), &link) {
		return false
	}
	return errors.Is(fmt.Errorf("w: %w", link), ErrBusy)`, false},
		"field of an error type that wraps": {`var link linked
	link.cause = load()
	err := error(&link)
	return errors.Is(err, ErrBusy)`, false},
		"address of an error type that holds no other": {`var bare *plain
	if !errors.As(load(), &bare) {
		return false
	}
	return errors.Is(fmt.Errorf("w: %w", bare), ErrBusy)`, true},
		"no closure": {`err := errors.New("panicked")
	if late {
		err = fmt.Errorf("too late: %w", err)
	}
	return errors.Is(err, ErrBusy)`, true},
		"closure only reads": {`err := other()
	run(func() { fmt.Println(err) })
	return errors.Is(err, ErrBusy)`, true},
		"closure has its own variable": {`err := other()
	run(func() { err := load(); fmt.Println(err) })
	return errors.Is(err, ErrBusy)`, true},
		"closure after the check": {`err := other()
	busy := errors.Is(err, ErrBusy)
	run(func() { err = load() })
	return busy`, true},
		"deferred closure": {`err := other()
	defer func() { err = load() }()
	return errors.Is(err, ErrBusy)`, true},
		"check inside the closure": {`var err error
	busy := false
	run(func() {
		err = other()
		busy = errors.Is(err, ErrBusy)
	})
	return busy`, true},
	}
	sources := map[string]map[string]string{}
	for name, test := range tests {
		sources[name] = map[string]string{"jobs/jobs.go": head + "func Check(late bool) bool {\n\t" + test.body + "\n}\n"}
	}
	found := rulestest.RunRuleOnCases(t, NewErrorsIsTargetUnreachableRule(), nil, sources)
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			if test.dead {
				assert.Len(t, found[name], 1)
			} else {
				assert.Empty(t, patterntest.FoundLines(found[name]))
			}
		})
	}
}

// A parameter a closure assigns is not only what the caller handed over.
func TestErrorsIsTargetUnreachableParameterWrittenByClosure(t *testing.T) {
	violations, err := NewErrorsIsTargetUnreachableRule().AnalyzeGoProject(rulestest.Project(t, map[string]string{
		"jobs/jobs.go": `package jobs

import "errors"

var ErrBusy = errors.New("busy")

func run(work func()) { work() }

func settle(err error) error {
	run(func() { err = ErrBusy })
	return err
}

func pass(err error) error {
	run(func() { println(err.Error()) })
	return err
}

func Settled() bool { return errors.Is(settle(errors.New("other")), ErrBusy) }

func Passed() bool { return errors.Is(pass(errors.New("other")), ErrBusy) }
`,
	}))
	require.NoError(t, err)
	assert.Equal(t, []string{"jobs/jobs.go:21"}, patterntest.FoundLines(violations))
}

// A return writes the named result a deferred closure reads.
func TestErrorsIsTargetUnreachableNamedResultReadByDefer(t *testing.T) {
	violations, err := NewErrorsIsTargetUnreachableRule().AnalyzeGoProject(rulestest.Project(t, map[string]string{
		"jobs/jobs.go": `package jobs

import "errors"

var ErrBusy = errors.New("busy")

func Returned() (code int, err error) {
	defer func() {
		if errors.Is(err, ErrBusy) {
			println("busy")
		}
	}()
	return 1, ErrBusy
}

func Never() (code int, err error) {
	defer func() {
		if errors.Is(err, ErrBusy) {
			println("busy")
		}
	}()
	return 1, errors.New("other")
}
`,
	}))
	require.NoError(t, err)
	assert.Equal(t, []string{"jobs/jobs.go:18"}, patterntest.FoundLines(violations))
}

// A deferred call that writes a named result changes what the caller gets.
func TestErrorsIsTargetUnreachableNamedResultWrittenByDefer(t *testing.T) {
	const head = `package jobs

import (
	"errors"
	"fmt"
)

var ErrBusy = errors.New("busy")

func other() error { return errors.New("other") }

func fill(err *error) { *err = ErrBusy; fmt.Println(*err) }

`
	tests := map[string]struct {
		work string
		dead bool
	}{
		"recovered panic": {`func work() (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: %v", ErrBusy, r)
		}
	}()
	return other()
}`, false},
		"bare return": {`func work() (err error) {
	defer func() { err = ErrBusy }()
	err = other()
	return
}`, false},
		"address": {`func work() (err error) {
	defer fill(&err)
	return other()
}`, false},
		"deferred closure kept in a variable": {`func work() (err error) {
	done := func() { err = ErrBusy }
	defer done()
	return other()
}`, false},
		"address kept by a deferred value": {`type tx struct{ err *error }

func (t tx) end() { *t.err = ErrBusy }

func work() (err error) {
	t := tx{&err}
	defer t.end()
	return other()
}`, false},
		"closure without a defer": {`func work() (err error) {
	func() { err = ErrBusy }()
	return other()
}`, true},
		"defer only reads the result": {`func work() (err error) {
	defer func() { fmt.Println(err) }()
	return other()
}`, true},
		"defer writes a local": {`func work() error {
	err := other()
	defer func() { err = ErrBusy }()
	return err
}`, true},
		"defer of a nested function": {`func work() (err error) {
	func() {
		var err error
		defer func() { err = ErrBusy }()
		fmt.Println(err)
	}()
	return other()
}`, true},
	}
	sources := map[string]map[string]string{}
	for name, test := range tests {
		sources[name] = map[string]string{"jobs/jobs.go": head + test.work + "\n\nfunc Check() bool { return errors.Is(work(), ErrBusy) }\n"}
	}
	found := rulestest.RunRuleOnCases(t, NewErrorsIsTargetUnreachableRule(), nil, sources)
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			if test.dead {
				assert.Len(t, found[name], 1)
			} else {
				assert.Empty(t, patterntest.FoundLines(found[name]))
			}
		})
	}
}

// A sentinel declared as a value of a concrete error type without Unwrap or
// Is is matched by any equal value of that type; one made by errors.New never
// is.
func TestErrorsIsTargetUnreachableConcreteSentinel(t *testing.T) {
	const head = `package jobs

import "errors"

type emptyErr struct{}

func (*emptyErr) Error() string { return "empty" }

type pointerErr struct{ code int }

func (e *pointerErr) Error() string { return "pointer" }

type valueErr struct{ code int }

func (e valueErr) Error() string { return "value" }

type codeErr = valueErr

type blankErr struct{}

func (blankErr) Error() string { return "blank" }

type kindErr[T any] struct{ kind T }

func (e kindErr[T]) Error() string { return "kind" }

func kind[T any](v T) error { return kindErr[T]{v} }

func declared() error { return valueErr{1} }

func reload() error { return ErrPointer }

`
	// A file that declares sentinels alone has no function.
	const sentinels = `package jobs

import "errors"

var (
	ErrText              = errors.New("text")
	ErrPointer           = &pointerErr{1}
	ErrValue      error  = valueErr{1}
	ErrDeclared          = declared()
	ErrEmpty           = &emptyErr{}
	ErrAlias           = ErrPointer
	ErrCode       error  = codeErr{1}
	ErrKind       error  = kindErr[int]{1}
	ErrBlank      error  = blankErr{}
)
`
	tests := map[string]struct {
		work, sentinel string
		dead           bool
	}{
		"pointer filled by errors.As": {`var found *pointerErr
	if errors.As(reload(), &found) {
		return found
	}
	return nil`, "ErrPointer", false},
		"equal value":                    {"return valueErr{1}", "ErrValue", false},
		"value set through its fields":   {"var made valueErr\n\tmade.code = 1\n\treturn made", "ErrValue", false},
		"sentinel of an unknown type":    {"return valueErr{1}", "ErrDeclared", false},
		"new pointer":                    {"return &pointerErr{1}", "ErrPointer", true},
		"new pointer to an empty struct": {"return &emptyErr{}", "ErrEmpty", false},
		"new pointer to an empty value":  {"return &blankErr{}", "ErrBlank", true},
		"alias of the sentinel":          {"return reload()", "ErrAlias", false},
		"new pointer to an equal value":  {"return &valueErr{1}", "ErrValue", true},
		"value of another type":          {"return valueErr{1}", "ErrPointer", true},
		"text and a value":               {"return valueErr{1}", "ErrText", true},
		"text and a filled pointer": {`var found *pointerErr
	if errors.As(reload(), &found) {
		return found
	}
	return nil`, "ErrText", true},
		"the type under its other name":        {"return valueErr{1}", "ErrCode", false},
		"the other name of the type":           {"return codeErr{1}", "ErrValue", false},
		"converted to the other name":          {"return codeErr(valueErr{1})", "ErrValue", false},
		"a type under its other name, another": {"return codeErr{1}", "ErrPointer", true},
		"instance of a generic type":           {"return kindErr[int]{1}", "ErrKind", false},
		"instance made by a generic function":  {"return kind(1)", "ErrKind", false},
		"generic type and another":             {"return kind(1)", "ErrValue", true},
		"another text":                         {`return errors.New("other")`, "ErrValue", true},
	}
	sources := map[string]map[string]string{}
	for name, test := range tests {
		sources[name] = map[string]string{"jobs/errors.go": sentinels, "jobs/jobs.go": head + "func work() error {\n\t" + test.work + "\n}\n\nfunc Check() bool { return errors.Is(work(), " + test.sentinel + ") }\n"}
	}
	found := rulestest.RunRuleOnCases(t, NewErrorsIsTargetUnreachableRule(), nil, sources)
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			if test.dead {
				assert.Len(t, found[name], 1)
			} else {
				assert.Empty(t, patterntest.FoundLines(found[name]))
			}
		})
	}
}

// A sentinel that wraps another matches both.
func TestErrorsIsTargetUnreachableWrappingSentinel(t *testing.T) {
	const kinds = `package kinds

import (
	"database/sql"
	"errors"
	"fmt"
)

var (
	ErrFull   = errors.New("full")
	ErrOther  = errors.New("other")
	ErrDeep   = fmt.Errorf("deep: %w", ErrFull)
	ErrDeeper = fmt.Errorf("deeper: %w", ErrDeep)
	ErrJoined = errors.Join(ErrOther, ErrFull)
	ErrHelped = mark("helped", ErrFull)
	ErrText   = fmt.Errorf("text: %v", ErrFull)
	ErrAbsent = fmt.Errorf("absent: %w", sql.ErrNoRows)
	ErrLinked = &Linked{Cause: ErrFull}
	ErrLate   error
)
`
	const helpers = `package kinds

import (
	"database/sql"
	"errors"
	"fmt"
)

type Linked struct{ Cause error }

func (l *Linked) Error() string { return "linked" }

func (l *Linked) Unwrap() error { return l.Cause }

type Coded struct{ Code int }

func (c Coded) Error() string { return "coded" }

type raw struct{ Code int }

func (raw) Error() string { return "raw" }

var ErrCoded error = Coded{1}

func mark(op string, err error) error { return fmt.Errorf("%s: %w", op, err) }

func init() { ErrLate = mark("late", ErrFull) }

func Converted() error { return Coded(raw{1}) }

func NoRows(err error) bool { return errors.Is(err, sql.ErrNoRows) }
`
	tests := map[string]struct {
		returned, sentinel string
		dead               bool
	}{
		"wraps":                   {"kinds.ErrDeep", "kinds.ErrFull", false},
		"wraps a wrapper":         {"kinds.ErrDeeper", "kinds.ErrFull", false},
		"joins":                   {"kinds.ErrJoined", "kinds.ErrFull", false},
		"wraps through a helper":  {"kinds.ErrHelped", "kinds.ErrFull", false},
		"wraps a driver's":        {"kinds.ErrAbsent", "sql.ErrNoRows", false},
		"a type that wraps":       {"kinds.ErrLinked", "kinds.ErrFull", false},
		"set later":               {"kinds.ErrLate", "kinds.ErrFull", false},
		"converted value":         {"kinds.Converted()", "kinds.ErrCoded", false},
		"wraps another":           {"kinds.ErrDeep", "kinds.ErrOther", true},
		"names another in text":   {"kinds.ErrText", "kinds.ErrFull", true},
		"wrapped does not match":  {"kinds.ErrFull", "kinds.ErrDeep", true},
		"plain is not the driver": {"kinds.ErrFull", "sql.ErrNoRows", true},
	}
	sources := map[string]map[string]string{}
	for name, test := range tests {
		sources[name] = map[string]string{
			"kinds/errors.go": kinds,
			"kinds/kinds.go":  helpers,
			"jobs/jobs.go": `package jobs

import (
	"database/sql"
	"errors"

	"example.com/rulestest/kinds"
)

var _ = sql.ErrNoRows

func work() error { return ` + test.returned + ` }

func Check() bool { return errors.Is(work(), ` + test.sentinel + `) }
`,
		}
	}
	found := rulestest.RunRuleOnCases(t, NewErrorsIsTargetUnreachableRule(), nil, sources)
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			if test.dead {
				assert.Len(t, found[name], 1)
			} else {
				assert.Empty(t, patterntest.FoundLines(found[name]))
			}
		})
	}
}

// The sentinel of a library that works through database/sql may wrap
// sql.ErrNoRows, as pgx.ErrNoRows does; one of any other library does not.
func TestErrorsIsTargetUnreachableLibrarySentinelWrappingNoRows(t *testing.T) {
	files := map[string]string{
		"go.mod": `module example.com/rulestest

go 1.24

require (
	example.com/driver v0.0.0
	example.com/feed v0.0.0
)

replace (
	example.com/driver => ./driver
	example.com/feed => ./feed
)
`,
		"driver/go.mod": "module example.com/driver\n\ngo 1.24\n",
		"driver/driver.go": `package driver

import (
	"database/sql"
	"fmt"
)

type Pool struct{ DB *sql.DB }

var ErrNoRows = fmt.Errorf("no rows in result set: %w", sql.ErrNoRows)

type CodeErr struct{ Code int }

func (CodeErr) Error() string { return "code" }

var ErrCode error = CodeErr{1}
`,
		"feed/go.mod": "module example.com/feed\n\ngo 1.24\n",
		"feed/feed.go": `package feed

import "errors"

var ErrClosed = errors.New("closed")
`,
		"jobs/jobs.go": `package jobs

import (
	"database/sql"
	"errors"
	"fmt"

	"example.com/driver"
	"example.com/feed"
)

var ErrFull = errors.New("full")

var ErrDeep = fmt.Errorf("deep: %w", ErrFull)

var ErrAbsent = fmt.Errorf("absent: %w", driver.ErrNoRows)

func direct() error { return driver.ErrNoRows }

func absent() error { return ErrAbsent }

func closed() error { return feed.ErrClosed }

func deep() error { return ErrDeep }

func Direct() bool { return errors.Is(direct(), sql.ErrNoRows) }

func Absent() bool { return errors.Is(absent(), sql.ErrNoRows) }

func DriverFull() bool { return errors.Is(direct(), ErrFull) }

func Closed() bool { return errors.Is(closed(), sql.ErrNoRows) }

func Equal() bool { return deep() == ErrFull }

func Switched() bool {
	switch deep() {
	case ErrFull:
		return true
	}
	return false
}

func code() error { return driver.CodeErr{1} }

func Code() bool { return errors.Is(code(), driver.ErrCode) }
`,
	}
	for name, project := range map[string]*core.GoProjectContext{
		"libraries":                 rulestest.ProjectRunning(t, files, "jobs/jobs.go"),
		"modules of one repository": rulestest.Project(t, files),
	} {
		t.Run(name, func(t *testing.T) {
			violations, err := NewErrorsIsTargetUnreachableRule().AnalyzeGoProject(project)
			require.NoError(t, err)
			assert.Equal(t, []string{"jobs/jobs.go:30", "jobs/jobs.go:32", "jobs/jobs.go:34", "jobs/jobs.go:38"}, patterntest.FoundLines(violations))
		})
	}
}

// What a library imports is known from its package, not from the types its
// declarations name: a compiled package lists only those.
func TestErrorsIsTargetUnreachableLibraryHidingItsImports(t *testing.T) {
	root, contexts := rulestest.Module(t, map[string]string{
		"go.mod": `module jobs

go 1.24

require (
	example.com/broker v0.0.0
	feed v0.0.0
	example.com/store v0.0.0
	github.com/jmoiron/sqlx v0.0.0
)

replace (
	example.com/broker => ./broker
	feed => ./feed
	example.com/store => ./store
	github.com/jmoiron/sqlx => ./sqlx
)
`,
		"sqlx/go.mod": "module github.com/jmoiron/sqlx\n\ngo 1.24\n",
		"sqlx/sqlx.go": `package sqlx

import "database/sql"

type DB struct{ *sql.DB }

func (db *DB) Get(dest any, query string, args ...any) error { return db.QueryRow(query, args...).Scan(dest) }

func (db *DB) Select(dest any, query string, args ...any) error { return db.Ping() }
`,
		"store/go.mod": "module example.com/store\n\ngo 1.24\n",
		"store/store.go": `package store

import (
	"database/sql"
	"fmt"
)

var ErrMissing = fmt.Errorf("missing: %w", sql.ErrNoRows)

func Load() error { return ErrMissing }
`,
		"feed/go.mod": `module feed

go 1.24

require example.com/store v0.0.0
`,
		"feed/feed.go": `package feed

import "example.com/store"

func Next() error { return store.Load() }
`,
		"broker/go.mod": "module example.com/broker\n\ngo 1.24\n",
		"broker/broker.go": `package broker

import "errors"

var ErrClosed = errors.New("closed")

func Send() error { return ErrClosed }
`,
		"jobs/jobs.go": `package jobs

import (
	"database/sql"
	"errors"

	"example.com/broker"
	"example.com/store"
	"feed"
	"github.com/jmoiron/sqlx"
)

func missing() error { return store.ErrMissing }

func closed() error { return broker.ErrClosed }

func Sentinel() bool { return errors.Is(missing(), sql.ErrNoRows) }

func Call() bool { return errors.Is(store.Load(), sql.ErrNoRows) }

func Through() bool { return errors.Is(feed.Next(), sql.ErrNoRows) }

func Closed() bool { return errors.Is(closed(), sql.ErrNoRows) }

func Send() bool { return errors.Is(broker.Send(), sql.ErrNoRows) }

func done() error { return sql.ErrTxDone }

func Done() bool { return errors.Is(done(), sql.ErrNoRows) }

func Get(db *sqlx.DB, n *int) bool { return errors.Is(db.Get(n, "SELECT 1"), sql.ErrNoRows) }

func Select(db *sqlx.DB, n *[]int) bool { return errors.Is(db.Select(n, "SELECT 1"), sql.ErrNoRows) }
`,
	})
	jobs := slices.DeleteFunc(contexts, func(ctx *core.FileContext) bool { return ctx.RelPath != "jobs/jobs.go" })
	for name, opts := range map[string]core.GoProjectOptions{
		"compiled": {},
		"sources":  {ListPackages: rulestest.ListPackages},
	} {
		t.Run(name, func(t *testing.T) {
			project, err := core.LoadGoProject(root, jobs, opts)
			require.NoError(t, err)
			violations, err := NewErrorsIsTargetUnreachableRule().AnalyzeGoProject(project)
			require.NoError(t, err)
			assert.Equal(t, []string{"jobs/jobs.go:23", "jobs/jobs.go:25", "jobs/jobs.go:29", "jobs/jobs.go:33"}, patterntest.FoundLines(violations))
		})
	}
}
