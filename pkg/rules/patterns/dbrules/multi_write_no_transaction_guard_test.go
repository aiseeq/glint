package dbrules

import (
	"fmt"
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Пробы закона стража транзакции (transaction_guards). Страж — проверка InTx на
// ctx-параметр функции; он охраняет только записи на тот же ctx-параметр, только
// замыкания, вызванные на месте, и только пока ctx-параметр нигде в функции не
// переприсвоен и не отдан по адресу. Помощник-страж — без defer и именованных
// результатов. Пара записей снимается, только если обе охранены одним ctx-параметром.

const guardProbeHeader = `package sample

import (
	"context"
	"errors"
	"fmt"
	"time"

	"example.com/rulestest/db"
)

var _ = fmt.Sprintf
var _ = errors.New
var _ = time.Second
var _ = db.InTx
var ErrNotInTx = errors.New("not in tx")
var ErrNested = errors.New("nested tx")

func InTx(context.Context) bool { return true }
func other() error { return nil }
func logf(string) {}

type Job struct {
	repo     *Repo
	onCommit func()
	hooks    []func()
	queue    chan func()
}
`

const guardProbeDB = `package db
import "context"
func InTx(context.Context) bool { return true }
func RunInTransaction(ctx context.Context, fn func(context.Context) error) error { return fn(ctx) }
`

type guardProbe struct {
	name string
	want int
	body string
}

// The probes share a load of the module, but for those that declare an
// interface: the rule looks for its implementations in the whole module, and
// those of another probe would answer for it.
func runGuardProbes(t *testing.T, probes []guardProbe) {
	t.Helper()
	names := map[string]bool{}
	shared, apart := map[string]map[string]string{}, map[string]map[string]string{}
	for _, p := range probes {
		sources := shared
		if strings.Contains(p.body, "interface") {
			sources = apart
		}
		names[p.name] = true
		sources[p.name] = map[string]string{"db/db.go": guardProbeDB, "sample.go": guardProbeHeader + storeDefinition + p.body}
	}
	require.Len(t, names, len(probes), "every probe has a name of its own")
	found := map[string][]*core.Violation{}
	if len(shared) > 0 {
		found = rulestest.RunRuleOnCases(t, NewMultiWriteNoTransactionRule(), nil, shared)
	}
	for name, files := range apart {
		found[name] = rulestest.RunRuleOnFiles(t, NewMultiWriteNoTransactionRule(), files)
	}
	for _, p := range probes {
		t.Run(p.name, func(t *testing.T) {
			got := found[p.name]
			var msg strings.Builder
			for _, v := range got {
				fmt.Fprintf(&msg, " [%d %s]", v.Line, v.Message)
			}
			assert.Len(t, got, p.want, msg.String())
		})
	}
}

// Страж, который не охраняет продолжение: условие шире стража, выхода нет, выход не из
// функции, помощник глотает ошибку или отдаёт не ошибку стража.
func TestMultiWriteNoTransactionRule_GuardWithoutExitKeepsFinding(t *testing.T) {
	runGuardProbes(t, []guardProbe{
		{"F01 or-guard positive", 1, `func (s *Service) Save(ctx context.Context, ok bool) {
	if InTx(ctx) || ok { _ = s.repo.UpdateThing(ctx); _ = s.repo.CreateThing(ctx) }
}`},
		{"F02 or-guard no exit", 1, `func (s *Service) Save(ctx context.Context, ok bool) {
	if !InTx(ctx) || ok { logf("x") }
	_ = s.repo.UpdateThing(ctx); _ = s.repo.CreateThing(ctx)
}`},
		{"F03 extra-or-guard reversed with exit", 1, `func (s *Service) Save(ctx context.Context, ok bool) error {
	if ok && !InTx(ctx) { return ErrNotInTx }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"F04 nested conditional exit", 1, `func (s *Service) Save(ctx context.Context, ok bool) error {
	if !InTx(ctx) { if ok { return ErrNotInTx } }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"F05 guard only in one switch case", 1, `func (s *Service) Save(ctx context.Context, k int) error {
	switch k { case 1: if !InTx(ctx) { return ErrNotInTx } }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"F06 guard in else-if", 1, `func (s *Service) Save(ctx context.Context, ok bool) error {
	if ok { logf("x") } else if !InTx(ctx) { return ErrNotInTx }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"F07 break out of loop", 1, `func (s *Service) Save(ctx context.Context) error {
	for { if !InTx(ctx) { break }; break }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"F08 helper returns nil err var", 1, `func (s *Service) requireTx(ctx context.Context) error { var err error; if !InTx(ctx) { return err }; return nil }
func (s *Service) Save(ctx context.Context) error {
	if err := s.requireTx(ctx); err != nil { return err }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"F09 helper logs only", 1, `func (s *Service) requireTx(ctx context.Context) error { if !InTx(ctx) { logf("x") }; return nil }
func (s *Service) Save(ctx context.Context) error {
	if err := s.requireTx(ctx); err != nil { return err }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"F10 helper error from other()", 1, `func (s *Service) requireTx(ctx context.Context) error { if !InTx(ctx) { return other() }; return nil }
func (s *Service) Save(ctx context.Context) error {
	if err := s.requireTx(ctx); err != nil { return err }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"F11 caller checks err without exit", 1, `func (s *Service) requireTx(ctx context.Context) error { if !InTx(ctx) { return ErrNotInTx }; return nil }
func (s *Service) Save(ctx context.Context) error {
	if err := s.requireTx(ctx); err != nil { logf("x") }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"F12 caller err check with extra and", 1, `func (s *Service) requireTx(ctx context.Context) error { if !InTx(ctx) { return ErrNotInTx }; return nil }
func (s *Service) Save(ctx context.Context, strict bool) error {
	if err := s.requireTx(ctx); err != nil && strict { return err }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"F13 middle helper swallows", 1, `func (s *Service) requireTx(ctx context.Context) error { if !InTx(ctx) { return ErrNotInTx }; return nil }
func (s *Service) guarded(ctx context.Context) error { _ = s.requireTx(ctx); return nil }
func (s *Service) Save(ctx context.Context) error {
	if err := s.guarded(ctx); err != nil { return err }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"F14 helper err reassigned before check", 1, `func (s *Service) requireTx(ctx context.Context) error { if !InTx(ctx) { return ErrNotInTx }; return nil }
func (s *Service) Save(ctx context.Context) error {
	err := s.requireTx(ctx)
	err = other()
	if err != nil { return err }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"F15 helper err checked on wrong var", 1, `func (s *Service) requireTx(ctx context.Context) error { if !InTx(ctx) { return ErrNotInTx }; return nil }
func (s *Service) Save(ctx context.Context) error {
	err := s.requireTx(ctx)
	err2 := other()
	if err2 != nil { return err2 }
	_ = err
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"F23 write before guard via helper", 1, `func (s *Service) first(ctx context.Context) error { return s.repo.UpdateThing(ctx) }
func (s *Service) Save(ctx context.Context) error {
	if err := s.first(ctx); err != nil { return err }
	if !InTx(ctx) { return ErrNotInTx }
	return s.repo.CreateThing(ctx)
}`},
		{"F26 guard result in bool var", 1, `func (s *Service) Save(ctx context.Context) error {
	ok := InTx(ctx)
	ok = true
	if !ok { return ErrNotInTx }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"F32 panic recover path", 1, `func (s *Service) Save(ctx context.Context) (err error) {
	defer func() { if r := recover(); r != nil { err = ErrNotInTx } }()
	if !InTx(ctx) { logf("x") }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"K372 guard only under a condition", 1, `func (s *Service) Save(ctx context.Context, ok bool) error {
	if ok { if !InTx(ctx) { return ErrNotInTx } }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"A21 helper errors only inside a transaction", 1, `func (s *Service) requireNoTx(ctx context.Context) error {
	if InTx(ctx) { return ErrNested }
	return nil
}
func (s *Service) Save(ctx context.Context) error {
	if err := s.requireNoTx(ctx); err != nil { return err }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"A22 caller acts on nil error only by logging", 1, `func (s *Service) requireTx(ctx context.Context) error { if !InTx(ctx) { return ErrNotInTx }; return nil }
func (s *Service) Save(ctx context.Context) error {
	if err := s.requireTx(ctx); err == nil { logf("ok") }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"A24 helper bypass on package flag", 1, `var skipTxCheck bool
func (s *Service) requireTx(ctx context.Context) error {
	if skipTxCheck { return nil }
	if !InTx(ctx) { return ErrNotInTx }
	return nil
}
func (s *Service) Save(ctx context.Context) error {
	if err := s.requireTx(ctx); err != nil { return err }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"A25 guard then-branch continues loop not function", 1, `func (s *Service) Save(ctx context.Context, xs []int) error {
	for range xs { if !InTx(ctx) { continue } }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"A26 guard after writes in loop", 1, `func (s *Service) Save(ctx context.Context, xs []int) error {
	for range xs {
		_ = s.repo.UpdateThing(ctx); _ = s.repo.CreateThing(ctx)
		if !InTx(ctx) { return ErrNotInTx }
	}
	return nil
}`},
		{"A27 guard is a method of another type", 1, `type checker struct{}
func (checker) InTx(context.Context) bool { return false }
func (s *Service) Save(ctx context.Context) error {
	var c checker
	if c.InTx(ctx) { return ErrNested }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
	})
}

// Закон 1: запись охраняется только стражем на тот же ctx-параметр; внутри вызванной
// функции её ctx-параметр — ctx-параметр вызывающего, только если аргумент на этом
// месте — сам его идентификатор.
func TestMultiWriteNoTransactionRule_GuardCoversOnlyItsContextParameter(t *testing.T) {
	runGuardProbes(t, []guardProbe{
		{"F16 write with Background inline", 1, `func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	_ = s.repo.UpdateThing(context.Background()); return s.repo.CreateThing(context.Background())
}`},
		{"F17 write with other ctx param", 1, `func (s *Service) Save(ctx, other context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	_ = s.repo.UpdateThing(other); return s.repo.CreateThing(other)
}`},
		{"F18 write with ctx defined before guard", 1, `func (s *Service) Save(ctx context.Context) error {
	bg := context.Background()
	if !InTx(ctx) { return ErrNotInTx }
	_ = s.repo.UpdateThing(bg); return s.repo.CreateThing(bg)
}`},
		{"F19 Background mixed with ctx", 1, `func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(context.Background())
}`},
		{"F24 caller helper with other ctx then write", 1, `func (s *Service) first(ctx context.Context) error { return s.repo.UpdateThing(ctx) }
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	if err := s.first(context.Background()); err != nil { return err }
	return s.repo.CreateThing(ctx)
}`},
		{"F25 guard on second ctx, writes on first", 1, `func (s *Service) Save(ctx, txCtx context.Context) error {
	if !InTx(txCtx) { return ErrNotInTx }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"F28 helper guards then caller other ctx write pair", 1, `func (s *Service) requireTx(ctx context.Context) error { if !InTx(ctx) { return ErrNotInTx }; return nil }
func (s *Service) Save(ctx context.Context) error {
	if err := s.requireTx(ctx); err != nil { return err }
	bg := context.Background()
	_ = s.repo.UpdateThing(bg); return s.repo.CreateThing(bg)
}`},
		{"F29 guarded caller helpers called with other ctx", 1, `func (s *Service) writeA(ctx context.Context) error { return s.repo.UpdateThing(ctx) }
func (s *Service) writeB(ctx context.Context) error { return s.repo.CreateThing(ctx) }
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	bg := context.Background()
	_ = s.writeA(bg)
	return s.writeB(bg)
}`},
		{"F33 guard on if-init shadow", 1, `func (s *Service) Save(ctx context.Context) error {
	if ctx := context.Background(); !InTx(ctx) { return ErrNotInTx }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"F34 guard on struct-field ctx write", 1, `type FieldJob struct{ ctx context.Context; repo *Repo }
func (j *FieldJob) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	_ = j.repo.UpdateThing(j.ctx); return j.repo.CreateThing(j.ctx)
}`},
		{"K702 guard on second ctx, writes on first", 1, `func (s *Service) Save(ctx, txCtx context.Context) error {
	if !InTx(txCtx) { return ErrNotInTx }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"K1025 guarded write then helper write with other ctx", 1, `func (s *Service) writeB(ctx context.Context) error { return s.repo.CreateThing(ctx) }
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	if err := s.repo.UpdateThing(ctx); err != nil { return err }
	return s.writeB(context.Background())
}`},
		{"K1049 helper write with other ctx then guarded write", 1, `func (s *Service) first(ctx context.Context) error { return s.repo.UpdateThing(ctx) }
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	if err := s.first(context.Background()); err != nil { return err }
	return s.repo.CreateThing(ctx)
}`},
		{"K1033 write before guarded helper write", 1, `func (s *Service) protected(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	return s.repo.CreateThing(ctx)
}
func (s *Service) Save(ctx context.Context) error {
	if err := s.repo.UpdateThing(ctx); err != nil { return err }
	return s.protected(ctx)
}`},
		{"K407 helper writes guarded and unguarded, called with other ctx", 1, `func (s *Service) w(ctx context.Context, ok bool) error {
	if ok { if !InTx(ctx) { return ErrNotInTx }; return s.repo.CreateThing(ctx) }
	return s.repo.CreateThing(ctx)
}
func (s *Service) Save(ctx context.Context, ok bool) error {
	if !InTx(ctx) { return ErrNotInTx }
	if err := s.repo.UpdateThing(ctx); err != nil { return err }
	return s.w(context.Background(), ok)
}`},
		// Помощник охраняет свою запись стражем на свой ctx-параметр, но вызван с другим
		// контекстом: две записи охранены разными контекстами — пара.
		{"K1028 guarded mid helper with other ctx", 1, `func (s *Service) leafA(ctx context.Context) error { return s.repo.UpdateThing(ctx) }
func (s *Service) mid(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	return s.leafA(ctx)
}
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	if err := s.repo.CreateThing(ctx); err != nil { return err }
	return s.mid(context.Background())
}`},
		{"K988 self-guarded helper with other ctx", 1, `func (s *Service) guardedW(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	return s.repo.UpdateThing(ctx)
}
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	if err := s.repo.CreateThing(ctx); err != nil { return err }
	return s.guardedW(context.Background())
}`},
		{"K1062 guard helper called with other ctx variable", 1, `func (s *Service) requireTx(ctx context.Context) error { if !InTx(ctx) { return ErrNotInTx }; return nil }
func (s *Service) Save(ctx context.Context) error {
	bg := context.Background()
	if err := s.requireTx(bg); err != nil { return err }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"K1062b helper chain writes on Background under guarded caller", 1, `func (s *Service) leaf(ctx context.Context) error { return s.repo.UpdateThing(ctx) }
func (s *Service) mid(ctx context.Context) error { return s.leaf(context.Background()) }
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	if err := s.mid(ctx); err != nil { return err }
	return s.repo.CreateThing(ctx)
}`},
		{"K362 branch writes on ctx or Background then guarded write", 1, `func (s *Service) Save(ctx context.Context, ok bool) error {
	if !InTx(ctx) { return ErrNotInTx }
	if ok { _ = s.repo.UpdateThing(ctx) } else { _ = s.repo.UpdateThing(context.Background()) }
	return s.repo.CreateThing(ctx)
}`},
		{"A08 guarded helper called with other ctx param", 1, `func (s *Service) guardedW(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	return s.repo.UpdateThing(ctx)
}
func (s *Service) Save(ctx, other context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	if err := s.repo.CreateThing(ctx); err != nil { return err }
	return s.guardedW(other)
}`},
		{"A09 two self-guarded helpers on two ctx params", 1, `func (s *Service) guardedW(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	return s.repo.UpdateThing(ctx)
}
func (s *Service) guardedX(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	return s.repo.CreateThing(ctx)
}
func (s *Service) Save(ctx, other context.Context) error {
	if err := s.guardedW(ctx); err != nil { return err }
	return s.guardedX(other)
}`},
		{"N01 no guard two writes via helpers", 1, `func (s *Service) writeA(ctx context.Context) error { return s.repo.UpdateThing(ctx) }
func (s *Service) Save(ctx context.Context) error {
	if err := s.writeA(ctx); err != nil { return err }
	return s.repo.CreateThing(ctx)
}`},
	})
}

// Закон 2: тело замыкания наследует страж, только если замыкание вызвано на месте
// (`func(){…}()`, `defer func(){…}()`); замыкание как значение, аргумент любой
// функции, поле, канал — начинает без стража; `go func(){…}()` не считается.
func TestMultiWriteNoTransactionRule_GuardReachesOnlyClosuresCalledInPlace(t *testing.T) {
	runGuardProbes(t, []guardProbe{
		{"F21 closure with own ctx param", 1, `func (s *Service) Save(ctx context.Context, run func(func(context.Context))) error {
	if !InTx(ctx) { return ErrNotInTx }
	run(func(jobCtx context.Context) { _ = s.repo.UpdateThing(jobCtx); _ = s.repo.CreateThing(jobCtx) })
	return nil
}`},
		{"F22 AfterFunc closure", 1, `func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	time.AfterFunc(time.Second, func() { _ = s.repo.UpdateThing(ctx); _ = s.repo.CreateThing(ctx) })
	return nil
}`},
		{"F27 guard in closure not run", 1, `func (s *Service) Save(ctx context.Context) error {
	check := func() error { if !InTx(ctx) { return ErrNotInTx }; return nil }
	_ = check
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"F31 goroutine closure is not counted", 0, `func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	go func() { _ = s.repo.UpdateThing(ctx); _ = s.repo.CreateThing(ctx) }()
	return nil
}`},
		{"A01 closure var then AfterFunc", 1, `func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	f := func() { _ = s.repo.UpdateThing(ctx); _ = s.repo.CreateThing(ctx) }
	time.AfterFunc(time.Second, f)
	return nil
}`},
		{"A02 closure var then go f()", 1, `func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	f := func() { _ = s.repo.UpdateThing(ctx); _ = s.repo.CreateThing(ctx) }
	go f()
	return nil
}`},
		{"A03 closure stored in field", 1, `func (j *Job) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	j.onCommit = func() { _ = j.repo.UpdateThing(ctx); _ = j.repo.CreateThing(ctx) }
	return nil
}`},
		{"A04 project helper hands closure to AfterFunc", 1, `func later(fn func()) { time.AfterFunc(time.Second, fn) }
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	later(func() { _ = s.repo.UpdateThing(ctx); _ = s.repo.CreateThing(ctx) })
	return nil
}`},
		{"A05 project helper sends closure to channel", 1, `func (j *Job) enqueue(fn func()) { j.queue <- fn }
func (j *Job) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	j.enqueue(func() { _ = j.repo.UpdateThing(ctx); _ = j.repo.CreateThing(ctx) })
	return nil
}`},
		{"A06 project helper appends closure to hooks", 1, `func (j *Job) hook(fn func()) { j.hooks = append(j.hooks, fn) }
func (j *Job) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	j.hook(func() { _ = j.repo.UpdateThing(ctx); _ = j.repo.CreateThing(ctx) })
	return nil
}`},
		{"A07 variadic project helper runs closures in goroutines", 1, `func runAll(fns ...func()) { for _, f := range fns { go f() } }
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	runAll(func() { _ = s.repo.UpdateThing(ctx); _ = s.repo.CreateThing(ctx) })
	return nil
}`},
		{"K562 closure with own ctx called in place after guard", 1, `func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	func(c context.Context) { _ = s.repo.UpdateThing(c); _ = s.repo.CreateThing(c) }(context.Background())
	return nil
}`},
		// Помощник, который сам вызывает переданное замыкание, — всё равно аргумент функции.
		{"K846 guard then closure run inline by project helper", 1, `func (s *Service) inline(fn func() error) error { return fn() }
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	return s.inline(func() error {
		if err := s.repo.UpdateThing(ctx); err != nil { return err }
		return s.repo.CreateThing(ctx)
	})
}`},
		{"own-ctx closure guard does not cover the caller's write", 1, `func (s *Service) Save(ctx context.Context, run func(func(context.Context) error) error) error {
	if !InTx(ctx) { return ErrNotInTx }
	if err := s.repo.UpdateThing(ctx); err != nil { return err }
	return run(func(c context.Context) error {
		if !InTx(c) { return ErrNotInTx }
		return s.repo.CreateThing(c)
	})
}`},
		{"P07 guarded then defer closure writes", 0, `func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	defer func() { _ = s.repo.DeleteThing(ctx) }()
	return s.repo.CreateThing(ctx)
}`},
		{"P25 guard then immediately called closure writes", 0, `func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	return func() error { _ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx) }()
}`},
		{"K559 guard then closure without params called in place", 0, `func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	return func() error { _ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx) }()
}`},
		{"K569 closure with own ctx then guard then writes", 0, `func (s *Service) Save(ctx context.Context) error {
	func(c context.Context) { _ = c }(ctx)
	if !InTx(ctx) { return ErrNotInTx }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		// Замыкание без своего ctx-параметра охраняется стражем охватывающей функции на её ctx.
		{"K561 guard inside called closure", 0, `func (s *Service) Save(ctx context.Context) error {
	return func() error {
		if !InTx(ctx) { return ErrNotInTx }
		_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
	}()
}`},
		{"own-ctx callback guards its own writes", 0, `func (s *Service) Save(ctx context.Context, run func(func(context.Context) error) error) error {
	return run(func(c context.Context) error {
		if !InTx(c) { return ErrNotInTx }
		if err := s.repo.UpdateThing(c); err != nil { return err }
		return s.repo.CreateThing(c)
	})
}`},
		{"guard survives a closure between guarded writes", 0, `func (s *Service) Save(ctx context.Context, run func(func(context.Context))) error {
	if !InTx(ctx) { return ErrNotInTx }
	if err := s.repo.UpdateThing(ctx); err != nil { return err }
	run(func(c context.Context) { logf("x") })
	return s.repo.CreateThing(ctx)
}`},
	})
}

// Закон 3: ctx-параметр слева от `=`/`:=`, в range, в приёме select или под `&` где-либо
// в функции, включая вложенные замыкания, — страж в этой функции не ставится.
func TestMultiWriteNoTransactionRule_ReboundContextHasNoGuard(t *testing.T) {
	runGuardProbes(t, []guardProbe{
		{"F20 ctx reassigned inside closure call", 1, `func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	func() { ctx = context.Background() }()
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"F30 guarded helper exit then ctx reassigned", 1, `func (s *Service) requireTx(ctx context.Context) error { if !InTx(ctx) { return ErrNotInTx }; return nil }
func (s *Service) Save(ctx context.Context) error {
	if err := s.requireTx(ctx); err != nil { return err }
	ctx = context.WithValue(ctx, "k", 1)
	ctx = context.Background()
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"A10 ctx overwritten through pointer", 1, `func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	p := &ctx
	*p = context.Background()
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"A11 ctx reassigned by range", 1, `func (s *Service) Save(ctx context.Context, others []context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	for _, ctx = range others { _ = s.repo.UpdateThing(ctx); _ = s.repo.CreateThing(ctx) }
	return nil
}`},
		{"A12 ctx reassigned in if init", 1, `func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	if ctx = context.Background(); ctx != nil { _ = s.repo.UpdateThing(ctx); _ = s.repo.CreateThing(ctx) }
	return nil
}`},
		{"A13 ctx reassigned by closure var called later", 1, `func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	reset := func() { ctx = context.Background() }
	reset()
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"A14 ctx reassigned in select recv", 1, `func (s *Service) Save(ctx context.Context, ch chan context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	select { case ctx = <-ch: }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"A15 ctx reassigned by project helper through pointer", 1, `func detach(p *context.Context) { *p = context.Background() }
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	detach(&ctx)
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"rebound ctx keeps helpers on it apart", 1, `func (s *Service) guardedW(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	return s.repo.UpdateThing(ctx)
}
func (s *Service) guardedX(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	return s.repo.CreateThing(ctx)
}
func (s *Service) Save(ctx context.Context, next context.Context) error {
	if err := s.guardedW(ctx); err != nil { return err }
	ctx = next
	return s.guardedX(ctx)
}`},
		{"rebound own ctx of a closure", 1, `func (s *Service) Save(ctx context.Context, run func(func(context.Context))) error {
	run(func(c context.Context) {
		if !InTx(c) { return }
		c = context.Background()
		_ = s.repo.UpdateThing(c); _ = s.repo.CreateThing(c)
	})
	return nil
}`},
	})
}

// Закон 4: помощник засчитывается стражем, только если у него нет defer и
// именованных результатов.
func TestMultiWriteNoTransactionRule_GuardHelperWithoutDeferOrNamedResults(t *testing.T) {
	runGuardProbes(t, []guardProbe{
		{"A20 helper error reset by deferred closure", 1, `func (s *Service) requireTx(ctx context.Context) (err error) {
	defer func() { err = nil }()
	if !InTx(ctx) { return ErrNotInTx }
	return nil
}
func (s *Service) Save(ctx context.Context) error {
	if err := s.requireTx(ctx); err != nil { return err }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"A23 helper returns named err never set", 1, `func (s *Service) requireTx(ctx context.Context) (err error) {
	if !InTx(ctx) { logf("outside"); return }
	return nil
}
func (s *Service) Save(ctx context.Context) error {
	if err := s.requireTx(ctx); err != nil { return err }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"helper with named result", 1, `func (s *Service) requireTx(ctx context.Context) (err error) {
	if !InTx(ctx) { return ErrNotInTx }
	return nil
}
func (s *Service) Save(ctx context.Context) error {
	if err := s.requireTx(ctx); err != nil { return err }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"helper with defer", 1, `func (s *Service) requireTx(ctx context.Context) error {
	defer logf("checked")
	if !InTx(ctx) { return ErrNotInTx }
	return nil
}
func (s *Service) Save(ctx context.Context) error {
	if err := s.requireTx(ctx); err != nil { return err }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
	})
}

// Записи в транзакции вызывающего: страж на ctx-параметр с выходом — прямо, через
// помощника пакета или помощника помощника — снимает пару.
func TestMultiWriteNoTransactionRule_GuardedWritesStayClean(t *testing.T) {
	runGuardProbes(t, []guardProbe{
		{"P01 direct guard sentinel", 0, `func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"P02 selector guard other pkg", 0, `func (s *Service) Save(ctx context.Context) error {
	if !db.InTx(ctx) { return ErrNotInTx }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"P03 helper with hold lookup", 0, `func (s *Service) requireHold(ctx context.Context, id string) error {
	if !db.InTx(ctx) { return ErrNotInTx }
	if err := s.repo.GetThing(ctx); err != nil { return err }
	if id == "" { return fmt.Errorf("funds:%s: %w", id, ErrNotInTx) }
	return nil
}
func (s *Service) Save(ctx context.Context, id string) error {
	if err := s.requireHold(ctx, id); err != nil { return err }
	if err := s.repo.UpdateThing(ctx); err != nil { return fmt.Errorf("x: %w", err) }
	if err := s.repo.CreateThing(ctx); err != nil { return fmt.Errorf("y: %w", err) }
	return nil
}`},
		{"P04 guard panics", 0, `func (s *Service) Save(ctx context.Context) {
	if !InTx(ctx) { panic("no tx") }
	_ = s.repo.UpdateThing(ctx); _ = s.repo.CreateThing(ctx)
}`},
		{"P05 helper wrapped error", 0, `func (s *Service) requireTx(ctx context.Context) error { if !InTx(ctx) { return fmt.Errorf("op: %w", ErrNotInTx) }; return nil }
func (s *Service) Save(ctx context.Context) error {
	if err := s.requireTx(ctx); err != nil { return fmt.Errorf("save: %w", err) }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"P06 two-level helper", 0, `func (s *Service) requireTx(ctx context.Context) error { if !InTx(ctx) { return ErrNotInTx }; return nil }
func (s *Service) requireAll(ctx context.Context) error { if err := s.requireTx(ctx); err != nil { return err }; return nil }
func (s *Service) Save(ctx context.Context) error {
	if err := s.requireAll(ctx); err != nil { return err }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"P08 guarded writes via helpers", 0, `func (s *Service) writeA(ctx context.Context) error { return s.repo.UpdateThing(ctx) }
func (s *Service) writeB(ctx context.Context) error { return s.repo.CreateThing(ctx) }
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	if err := s.writeA(ctx); err != nil { return err }
	return s.writeB(ctx)
}`},
		{"P09 guarded writes in loop", 0, `func (s *Service) Save(ctx context.Context, xs []int) error {
	if !InTx(ctx) { return ErrNotInTx }
	for range xs { if err := s.repo.UpdateThing(ctx); err != nil { return err } }
	return nil
}`},
		{"P10 err var assigned then checked", 0, `func (s *Service) requireTx(ctx context.Context) error { if !InTx(ctx) { return ErrNotInTx }; return nil }
func (s *Service) Save(ctx context.Context) error {
	err := s.requireTx(ctx)
	if err != nil { return err }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"P11 guarded function called with Background elsewhere", 0, `func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	_ = s.repo.UpdateThing(ctx); _ = s.repo.CreateThing(ctx)
	return nil
}
func (s *Service) Outer(ctx context.Context) error { return s.Save(context.Background()) }`},
		{"P20 positive guard with else exit", 0, `func (s *Service) Save(ctx context.Context) error {
	if InTx(ctx) { _ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx) } else { return ErrNotInTx }
}`},
		{"P21 positive guard then continuation", 0, `func (s *Service) Save(ctx context.Context) error {
	if InTx(ctx) { logf("ok") } else { return ErrNotInTx }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"P22 guard via db package in helper of helper", 0, `func (s *Service) requireTx(ctx context.Context) error { if !db.InTx(ctx) { return fmt.Errorf("hold: %w", ErrNotInTx) }; return nil }
func (s *Service) requireHold(ctx context.Context, id string) error {
	if err := s.requireTx(ctx); err != nil { return err }
	if id == "" { return errors.New("empty") }
	return nil
}
func (s *Service) Credit(ctx context.Context, id string) error {
	if err := s.requireHold(ctx, id); err != nil { return err }
	if err := s.repo.CreateThing(ctx); err != nil { return fmt.Errorf("create: %w", err) }
	return s.repo.UpdateThing(ctx)
}`},
		{"P23 differently named ctx param", 0, `func (s *Service) Save(c context.Context) error {
	if !InTx(c) { return ErrNotInTx }
	_ = s.repo.UpdateThing(c); return s.repo.CreateThing(c)
}`},
		{"P24 guard then writes via helper then direct", 0, `func (s *Service) writeA(ctx context.Context) error { return s.repo.UpdateThing(ctx) }
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	if err := s.writeA(ctx); err != nil { return err }
	return s.repo.CreateThing(ctx)
}`},
		{"P26 guarded caller with writes in a loop with abort", 0, `func (s *Service) Save(ctx context.Context, xs []int) error {
	if !InTx(ctx) { return ErrNotInTx }
	for range xs { if err := s.repo.UpdateThing(ctx); err != nil { return err } }
	return s.repo.CreateThing(ctx)
}`},
		{"P27 guard err var checked later", 0, `func (s *Service) requireTx(ctx context.Context) error { if !InTx(ctx) { return ErrNotInTx }; return nil }
func (s *Service) Save(ctx context.Context) error {
	err := s.requireTx(ctx)
	if err != nil { return fmt.Errorf("save: %w", err) }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"K663 else branch of negated guard", 0, `func (s *Service) Save(ctx context.Context) {
	if !InTx(ctx) { logf("x") } else { _ = s.repo.UpdateThing(ctx); _ = s.repo.CreateThing(ctx) }
}`},
		{"K990 guarded loop write aborting on error", 0, `func (s *Service) Save(ctx context.Context, xs []int) error {
	if !InTx(ctx) { return ErrNotInTx }
	for range xs { if err := s.repo.UpdateThing(ctx); err != nil { return err } }
	return nil
}`},
		{"K990b guarded loop write aborting then second write", 0, `func (s *Service) Save(ctx context.Context, xs []int) error {
	if !InTx(ctx) { return ErrNotInTx }
	for range xs { if err := s.repo.UpdateThing(ctx); err != nil { return err } }
	return s.repo.CreateThing(ctx)
}`},
		{"K1061 guard then unguarded helper write then direct write", 0, `func (s *Service) writeA(ctx context.Context) error { return s.repo.UpdateThing(ctx) }
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	if err := s.writeA(ctx); err != nil { return err }
	return s.repo.CreateThing(ctx)
}`},
		{"other context variable does not touch the guard", 0, `func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	var detached context.Context = context.Background()
	_ = detached
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
	})
}

// Метод интерфейса — не раннер транзакции, даже если реализация открывает её:
// по вызову через интерфейс не видно, какая реализация выполнится.
func TestMultiWriteNoTransactionRule_InterfaceMethodIsNotARunner(t *testing.T) {
	runGuardProbes(t, []guardProbe{
		{"A30 interface runner with non-transactional implementation", 1, `type Locker interface { Exclusive(context.Context, func(context.Context) error) error }
type txLocker struct{}
func (txLocker) Exclusive(ctx context.Context, fn func(context.Context) error) error { return db.RunInTransaction(ctx, fn) }
type memLocker struct{}
func (memLocker) Exclusive(ctx context.Context, fn func(context.Context) error) error { return fn(ctx) }
func (s *Service) Save(ctx context.Context, l Locker) error {
	return l.Exclusive(ctx, func(ctx context.Context) error {
		if err := s.repo.UpdateThing(ctx); err != nil { return err }
		return s.repo.CreateThing(ctx)
	})
}`},
		{"single transactional implementation", 1, `type Locker interface { Exclusive(context.Context, func(context.Context) error) error }
type txLocker struct{}
func (txLocker) Exclusive(ctx context.Context, fn func(context.Context) error) error { return db.RunInTransaction(ctx, fn) }
func (s *Service) Save(ctx context.Context, l Locker) error {
	return l.Exclusive(ctx, func(ctx context.Context) error {
		if err := s.repo.UpdateThing(ctx); err != nil { return err }
		return s.repo.CreateThing(ctx)
	})
}`},
		{"K1562 runner type does not implement the interface", 1, `type Locker interface { Exclusive(context.Context, func(context.Context) error) error; Other() }
type txLocker struct{}
func (txLocker) Exclusive(ctx context.Context, fn func(context.Context) error) error { return db.RunInTransaction(ctx, fn) }
type memLocker struct{}
func (memLocker) Exclusive(ctx context.Context, fn func(context.Context) error) error { return fn(ctx) }
func (memLocker) Other() {}
func (s *Service) Save(ctx context.Context, l Locker) error {
	return l.Exclusive(ctx, func(ctx context.Context) error {
		if err := s.repo.UpdateThing(ctx); err != nil { return err }
		return s.repo.CreateThing(ctx)
	})
}`},
	})
}

// Края состояния пути: страж, с которым путь вошёл в замыкание, возвращается к нему же;
// записи одного метода на разных контекстах или под стражем и без него — разные записи.
func TestMultiWriteNoTransactionRule_GuardStateKeepsPathsApart(t *testing.T) {
	runGuardProbes(t, []guardProbe{
		{"guarded write then value-closure write", 1, `func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	if err := s.repo.UpdateThing(ctx); err != nil { return err }
	time.AfterFunc(time.Second, func() { _ = s.repo.CreateThing(ctx) })
	return nil
}`},
		{"closure keeps the guard of each path", 0, `func (s *Service) Save(ctx context.Context, ok bool) error {
	if ok {
		if !InTx(ctx) { return ErrNotInTx }
		if err := s.repo.UpdateThing(ctx); err != nil { return err }
	}
	func() { logf("x") }()
	return s.repo.CreateThing(ctx)
}`},
		{"loop write on another context without guard", 1, `func (s *Service) Save(ctx context.Context, xs []int) error {
	for range xs { if err := s.repo.UpdateThing(context.Background()); err != nil { return err } }
	return nil
}`},
		{"helper writes one method on ctx or Background", 1, `func (s *Service) touch(ctx context.Context, ok bool) error {
	if ok { return s.repo.UpdateThing(ctx) }
	return s.repo.UpdateThing(context.Background())
}
func (s *Service) Save(ctx context.Context, ok bool) error {
	if !InTx(ctx) { return ErrNotInTx }
	if err := s.repo.CreateThing(ctx); err != nil { return err }
	return s.touch(ctx, ok)
}`},
		{"helper writes one method guarded or not, called from a value closure", 1, `func (s *Service) w(ctx context.Context, ok bool) error {
	if ok { if !InTx(ctx) { return ErrNotInTx }; return s.repo.UpdateThing(ctx) }
	return s.repo.UpdateThing(ctx)
}
func (s *Service) Save(ctx context.Context, ok bool) error {
	if !InTx(ctx) { return ErrNotInTx }
	if err := s.repo.CreateThing(ctx); err != nil { return err }
	time.AfterFunc(time.Second, func() { _ = s.w(ctx, ok) })
	return nil
}`},
		{"same method on the caller's and the callback's context", 1, `func (s *Service) Save(ctx context.Context, ok bool, run func(func(context.Context) error) error) error {
	if !InTx(ctx) { return ErrNotInTx }
	if ok { _ = s.repo.UpdateThing(ctx) }
	_ = run(func(c context.Context) error {
		if !InTx(c) { return ErrNotInTx }
		return s.repo.UpdateThing(c)
	})
	return s.repo.CreateThing(ctx)
}`},
		{"same method before and after the guard", 1, `func (s *Service) Save(ctx context.Context, ok bool) error {
	if ok { logf("x") } else { _ = s.repo.UpdateThing(ctx) }
	if !InTx(ctx) { return ErrNotInTx }
	if ok { _ = s.repo.UpdateThing(ctx) }
	return s.repo.CreateThing(ctx)
}`},
	})
}

// Замыкание, которое вызванная функция отдаёт не на место вызова (AfterFunc, хуки,
// канал, поле), выполнится позже: страж вызывающего его записи не охраняет.
func TestMultiWriteNoTransactionRule_HelperValueClosureGetsNoCallerGuard(t *testing.T) {
	runGuardProbes(t, []guardProbe{
		{"T1 helper hands its own closure to AfterFunc", 1, `func (s *Service) later(ctx context.Context) {
	time.AfterFunc(time.Second, func() { _ = s.repo.UpdateThing(ctx) })
}
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	s.later(ctx)
	return s.repo.CreateThing(ctx)
}`},
		{"T2 helper appends its own closure to hooks", 1, `func (j *Job) hook(ctx context.Context) {
	j.hooks = append(j.hooks, func() { _ = j.repo.UpdateThing(ctx) })
}
func (j *Job) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	j.hook(ctx)
	return j.repo.CreateThing(ctx)
}`},
		{"T3 helper sends its own closure to a channel", 1, `func (j *Job) enqueue(ctx context.Context) {
	j.queue <- func() { _ = j.repo.UpdateThing(ctx) }
}
func (j *Job) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	j.enqueue(ctx)
	return j.repo.CreateThing(ctx)
}`},
		{"T4 helper stores its closure in a field", 1, `func (j *Job) arm(ctx context.Context) {
	j.onCommit = func() { _ = j.repo.UpdateThing(ctx) }
}
func (j *Job) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	j.arm(ctx)
	return j.repo.CreateThing(ctx)
}`},
		{"T5 helper hands closure to context.AfterFunc", 1, `func (s *Service) onDone(ctx context.Context) {
	context.AfterFunc(ctx, func() { _ = s.repo.UpdateThing(ctx) })
}
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	s.onDone(ctx)
	return s.repo.CreateThing(ctx)
}`},
		{"T6 same in caller body for comparison", 1, `func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	time.AfterFunc(time.Second, func() { _ = s.repo.UpdateThing(ctx) })
	return s.repo.CreateThing(ctx)
}`},
		{"T7 helper writes in place, caller guarded", 0, `func (s *Service) now(ctx context.Context) {
	func() { _ = s.repo.UpdateThing(ctx) }()
}
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	s.now(ctx)
	return s.repo.CreateThing(ctx)
}`},
		{"two levels: the inner helper's value closure stays unguarded", 1, `func (s *Service) later(ctx context.Context) {
	time.AfterFunc(time.Second, func() { _ = s.repo.UpdateThing(ctx) })
}
func (s *Service) relay(ctx context.Context) { s.later(ctx) }
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	s.relay(ctx)
	return s.repo.CreateThing(ctx)
}`},
		{"two levels through a helper with its own statements", 1, `func (s *Service) later(ctx context.Context) {
	time.AfterFunc(time.Second, func() { _ = s.repo.UpdateThing(ctx) })
}
func (s *Service) relay(ctx context.Context) {
	logf("relay")
	s.later(ctx)
}
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	s.relay(ctx)
	return s.repo.CreateThing(ctx)
}`},
		{"in-place closure inside the helper's value closure stays unguarded", 1, `func (s *Service) later(ctx context.Context) {
	time.AfterFunc(time.Second, func() { func() { _ = s.repo.UpdateThing(ctx) }() })
}
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	s.later(ctx)
	return s.repo.CreateThing(ctx)
}`},
		{"helper write after its value closure keeps the caller's guard", 0, `func (s *Service) later(ctx context.Context) error {
	time.AfterFunc(time.Second, func() { logf("tick") })
	return s.repo.UpdateThing(ctx)
}
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	if err := s.later(ctx); err != nil { return err }
	return s.repo.CreateThing(ctx)
}`},
		{"helper writes one method in place and in a value closure after the caller's write", 1, `func (s *Service) both(ctx context.Context) {
	_ = s.repo.UpdateThing(ctx)
	time.AfterFunc(time.Second, func() { _ = s.repo.UpdateThing(ctx) })
}
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	if err := s.repo.CreateThing(ctx); err != nil { return err }
	s.both(ctx)
	return nil
}`},
		{"helper writes one method in place or in a value closure", 1, `func (s *Service) either(ctx context.Context) {
	if other() != nil {
		_ = s.repo.UpdateThing(ctx)
	} else {
		time.AfterFunc(time.Second, func() { _ = s.repo.UpdateThing(ctx) })
	}
	_ = other()
}
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	s.either(ctx)
	return s.repo.CreateThing(ctx)
}`},
		{"guard inside the caller's value closure covers a helper's write there", 0, `func (s *Service) touch(ctx context.Context) error { return s.repo.UpdateThing(ctx) }
func (s *Service) Save(ctx context.Context) {
	time.AfterFunc(time.Second, func() {
		if !InTx(ctx) { return }
		_ = s.touch(ctx)
		_ = s.repo.CreateThing(ctx)
	})
}`},
		{"helper called from a caller's value closure stays unguarded", 1, `func (s *Service) touch(ctx context.Context) error { return s.repo.UpdateThing(ctx) }
func (s *Service) relay(ctx context.Context) {
	time.AfterFunc(time.Second, func() { _ = s.touch(ctx) })
}
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	s.relay(ctx)
	return s.repo.CreateThing(ctx)
}`},
		{"guard inside the helper's value closure covers its own writes", 0, `func (s *Service) later(ctx context.Context) {
	time.AfterFunc(time.Second, func() {
		if !InTx(ctx) { return }
		_ = s.repo.UpdateThing(ctx)
		_ = s.repo.CreateThing(ctx)
	})
}
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	s.later(ctx)
	return nil
}`},
	})
}

// Выражение метода (*T).m(recv, args…) передаёт получатель первым аргументом:
// ctx-параметр метода стоит в вызове на одно место правее.
func TestMultiWriteNoTransactionRule_MethodExpressionPassesReceiverFirst(t *testing.T) {
	runGuardProbes(t, []guardProbe{
		{"L1k method expression shifts args, guard helper", 1, `func (s *Service) w(x any, c context.Context) error { _ = x; if !InTx(c) { return ErrNotInTx }; return nil }
func (s *Service) Save(ctx context.Context) error {
	if err := (*Service).w(s, ctx, context.Background()); err != nil { return err }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"L1l method expression shifts args, helper write", 1, `func (s *Service) w(x any, c context.Context) error { _ = x; return s.repo.UpdateThing(c) }
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	if err := (*Service).w(s, ctx, context.Background()); err != nil { return err }
	return s.repo.CreateThing(ctx)
}`},
		{"multi-value argument leaves the context parameter without its own argument", 1, `func pair(ctx context.Context) (int, context.Context) { return 0, ctx }
func (s *Service) h(n int, c context.Context) error { _ = n; return s.repo.UpdateThing(c) }
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	if err := s.h(pair(ctx)); err != nil { return err }
	return s.repo.CreateThing(ctx)
}`},
		{"method expression with ctx in its place, guard helper", 0, `func (s *Service) w(x any, c context.Context) error { _ = x; if !InTx(c) { return ErrNotInTx }; return nil }
func (s *Service) Save(ctx context.Context) error {
	if err := (*Service).w(s, nil, ctx); err != nil { return err }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"method expression with ctx in its place, helper write", 0, `func (s *Service) w(x any, c context.Context) error { _ = x; return s.repo.UpdateThing(c) }
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	if err := (*Service).w(s, nil, ctx); err != nil { return err }
	return s.repo.CreateThing(ctx)
}`},
	})
}

// Края закона стража: замыкание на месте с аргументом, свой ctx замыкания помощника,
// defer не на верхнем уровне и пустой именованный результат у помощника-стража,
// страж выхода помощника, цикл записей на другом контексте.
func TestMultiWriteNoTransactionRule_GuardLawEdges(t *testing.T) {
	runGuardProbes(t, []guardProbe{
		{"in-place closure with an argument after the guard", 0, `func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	func(n int) { _ = n; _ = s.repo.UpdateThing(ctx) }(1)
	return s.repo.CreateThing(ctx)
}`},
		{"helper write on its in-place closure's own ctx guarded there", 1, `func (s *Service) h(ctx context.Context) {
	_ = ctx
	func(c context.Context) { if !InTx(c) { return }; _ = s.repo.UpdateThing(c) }(context.Background())
}
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	s.h(ctx)
	return s.repo.CreateThing(ctx)
}`},
		{"guard helper with defer inside an if block", 1, `func cleanup() {}
func (s *Service) requireTx(ctx context.Context, x bool) error { if x { defer cleanup() }; if !InTx(ctx) { return ErrNotInTx }; return nil }
func (s *Service) Save(ctx context.Context) error {
	if err := s.requireTx(ctx, true); err != nil { return err }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"guard helper with a blank named result", 1, `func (s *Service) requireTx(ctx context.Context) (_ error) { if !InTx(ctx) { return ErrNotInTx }; return nil }
func (s *Service) Save(ctx context.Context) error {
	if err := s.requireTx(ctx); err != nil { return err }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`},
		{"unguarded helper on the in-place closure's own ctx under the outer guard", 1, `func (s *Service) noop(ctx context.Context) { _ = ctx }
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return ErrNotInTx }
	return func(c context.Context) error {
		s.noop(c)
		_ = s.repo.UpdateThing(c); return s.repo.CreateThing(c)
	}(context.Background())
}`},
		{"loop write on another ctx after the guard", 1, `func (s *Service) Save(ctx, other context.Context, xs []int) error {
	if !InTx(ctx) { return ErrNotInTx }
	for range xs { if err := s.repo.UpdateThing(other); err != nil { return err } }
	return nil
}`},
	})
}
