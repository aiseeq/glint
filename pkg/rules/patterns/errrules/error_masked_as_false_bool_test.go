package errrules

import (
	"go/ast"
	"go/types"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestErrorMaskedAsFalseBoolTypedLoggers(t *testing.T) {
	const code = `package p
import ("fmt"; "io"; "log"; "log/slog"; "os"; "strings")
type entry struct{}
func (entry) WithError(error) entry { return entry{} }
func (entry) WithField(string, any) entry { return entry{} }
func (entry) Error(string) {}
func (entry) Debug(string) {}
func factory() entry { return entry{} }
type report struct{}
func (report) WithError(error) report { return report{} }
func (report) Error() string { return "error" }
type checker struct{ l *log.Logger }
func chain(err error) bool { if err != nil { factory().WithError(err).Error("failed"); return false }; return true }
func fields(err error) bool { if err != nil { factory().WithField("key", 1).Debug("failed"); return false }; return true }
func short(err error, debug *log.Logger) bool { if err != nil { debug.Printf("failed"); return false }; return true }
func (c checker) field(err error) bool { if err != nil { c.l.Printf("failed"); return false }; return true }
func structured(err error, s *slog.Logger) bool { if err != nil { s.Info("failed"); return false }; return true }
func silent(err error) bool { if err != nil { return false }; return true }
func text(err error, logger report) bool { if err != nil { _ = logger.WithError(err).Error(); return false }; return true }
func named(err error, logger report) bool { if err != nil { _ = logger.Error(); return false }; return true }
type renderer struct{}
func (renderer) Warn(error) string { return "error" }
func wrapped(err error, r renderer) bool { if err != nil { r.Warn(err); return false }; return true }
func stderr(err error) bool { if err != nil { fmt.Fprintf(os.Stderr, "failed: %v\n", err); return false }; return true }
func handed(err error, stderr io.Writer) bool { if err != nil { fmt.Fprintln(stderr, err); return false }; return true }
func buffer(err error, stderr *strings.Builder) bool { if err != nil { fmt.Fprintln(stderr, err); return false }; return true }
func file(err error, stderr *os.File) bool { if err != nil { fmt.Fprintln(stderr, err); return false }; return true }
`
	ctx := core.NewFileContext("/src/p.go", "/src", []byte(code), core.DefaultConfig())
	fset, file, err := core.NewParser().ParseGoFile("/src/p.go", []byte(code))
	require.NoError(t, err)
	ctx.SetGoAST(fset, file)
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Uses: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{}}
	conf := types.Config{Importer: patterntest.StdImporter}
	_, err = conf.Check("p", fset, []*ast.File{file}, info)
	require.NoError(t, err)
	ctx.GoTypesInfo = info
	violations := NewErrorMaskedAsFalseBoolRule().AnalyzeFile(ctx)
	var lines []int
	for _, v := range violations {
		lines = append(lines, v.Line)
	}
	assert.Equal(t, []int{18, 19, 20, 23, 26}, lines)
}

func TestErrorMaskedAsFalseBoolRule(t *testing.T) {
	rule := NewErrorMaskedAsFalseBoolRule()

	tests := []struct {
		name          string
		path          string
		code          string
		expectedCount int
	}{
		{
			name: "ValidateUserPermission masks error as false",
			path: "/src/backend/auth.go",
			code: `package auth
type C struct{}
func (c *C) GetRolePermissions(role string) ([]string, error) { return nil, nil }
func (c *C) ValidateUserPermission(userRole, perm string) bool {
	permissions, err := c.GetRolePermissions(userRole)
	if err != nil {
		return false
	}
	_ = permissions
	return true
}`,
			expectedCount: 1,
		},
		{
			name: "error logged by the receiver's own log method NOT flagged",
			path: "/src/backend/plan.go",
			code: `package plan
type Ctx struct{}
func (c *Ctx) log(format string, args ...any) {}
func (c *Ctx) Load(id string) (int, error) { return 0, nil }
func (c *Ctx) PlaceBuilding(id string) bool {
	n, err := c.Load(id)
	if err != nil {
		c.log("place %s: %v", id, err)
		return false
	}
	return n > 0
}`,
			expectedCount: 0,
		},
		{
			name: "error logged by the receiver's Log<Word> method NOT flagged",
			path: "/src/backend/plan.go",
			code: `package plan
type Ctx struct{ Log func(string) }
func (c *Ctx) LogLine(msg string, kv ...any) {}
func (c *Ctx) Load(id string) (int, error) { return 0, nil }
func (c *Ctx) PlaceBuilding(id string) bool {
	n, err := c.Load(id)
	if err != nil {
		c.LogLine("place", "id", id, "error", err)
		return false
	}
	return n > 0
}`,
			expectedCount: 0,
		},
		{
			name: "error handed to the receiver's own warn wrapper NOT flagged",
			path: "/src/backend/plan.go",
			code: `package plan
type App struct{}
func (a *App) warn(where, what string, kv ...any) {}
func (a *App) Load(id string) (int, error) { return 0, nil }
func (a *App) Stall(id string) bool {
	n, err := a.Load(id)
	if err != nil {
		a.warn("stall", "not sent", "id", id, "err", err)
		return false
	}
	return n > 0
}`,
			expectedCount: 0,
		},
		{
			name: "error text handed to a wrapper NOT flagged",
			path: "/src/backend/plan.go",
			code: `package plan
type App struct{}
func (a *App) warn(what string, kv ...any) {}
func (a *App) Load(id string) (int, error) { return 0, nil }
func (a *App) Stall(id string) bool {
	n, err := a.Load(id)
	if err != nil {
		a.warn("not sent", "err", err.Error())
		return false
	}
	return n > 0
}`,
			expectedCount: 0,
		},
		{
			name: "error handed to a logger in a field with a short name NOT flagged",
			path: "/src/backend/plan.go",
			code: `package plan
type sink interface{ Warn(string, ...any) }
type App struct{ l sink }
func (a *App) Load(id string) (int, error) { return 0, nil }
func (a *App) Stall(id string) bool {
	n, err := a.Load(id)
	if err != nil {
		a.l.Warn("not sent", "err", err)
		return false
	}
	return n > 0
}`,
			expectedCount: 0,
		},
		{
			name: "error handed to a package-level logging function NOT flagged",
			path: "/src/backend/plan.go",
			code: `package plan
func warnf(format string, args ...any) {}
func load(id string) (int, error) { return 0, nil }
func Stall(id string) bool {
	n, err := load(id)
	if err != nil {
		warnf("not sent: %v", err)
		return false
	}
	return n > 0
}`,
			expectedCount: 0,
		},
		{
			name: "wrapper told of the failure without the error — still flagged",
			path: "/src/backend/plan.go",
			code: `package plan
type App struct{}
func (a *App) warn(what string, kv ...any) {}
func (a *App) Load(id string) (int, error) { return 0, nil }
func (a *App) Stall(id string) bool {
	n, err := a.Load(id)
	if err != nil {
		a.warn("not sent", "id", id)
		return false
	}
	return n > 0
}`,
			expectedCount: 1,
		},
		{
			name: "a built error thrown away is no log — still flagged",
			path: "/src/backend/plan.go",
			code: `package plan
func errorf(format string, args ...any) error { return nil }
func load(id string) (int, error) { return 0, nil }
func Stall(id string) bool {
	n, err := load(id)
	if err != nil {
		wrapped := errorf("not sent: %v", err)
		_ = wrapped
		return false
	}
	return n > 0
}`,
			expectedCount: 1,
		},
		{
			name: "the error's own Error method is no log — still flagged",
			path: "/src/backend/plan.go",
			code: `package plan
func load(id string) (int, error) { return 0, nil }
func Stall(id string) bool {
	n, err := load(id)
	if err != nil {
		err.Error()
		return false
	}
	return n > 0
}`,
			expectedCount: 1,
		},
		{
			name: "fmt.Printf of the error is no log — still flagged",
			path: "/src/backend/plan.go",
			code: `package plan
import "fmt"
func load(id string) (int, error) { return 0, nil }
func Stall(id string) bool {
	n, err := load(id)
	if err != nil {
		fmt.Printf("not sent: %v", err)
		return false
	}
	return n > 0
}`,
			expectedCount: 1,
		},
		{
			name: "the error wrapped in place and handed to a wrapper NOT flagged",
			path: "/src/backend/plan.go",
			code: `package plan
import "fmt"
type App struct{}
func (a *App) warn(what string, kv ...any) {}
func (a *App) Load(id string) (int, error) { return 0, nil }
func (a *App) Stall(id string) bool {
	n, err := a.Load(id)
	if err != nil {
		err = fmt.Errorf("load %s: %w", id, err)
		a.warn("not sent", "err", err)
		return false
	}
	return n > 0
}`,
			expectedCount: 0,
		},
		{
			name: "err replaced by another call's error that was given the old one — still flagged",
			path: "/src/backend/plan.go",
			code: `package plan
type App struct{}
func (a *App) warn(what string, kv ...any) {}
func render(err error) (string, error) { return "", nil }
func (a *App) Load(id string) (int, error) { return 0, nil }
func (a *App) Stall(id string) bool {
	n, err := a.Load(id)
	if err != nil {
		msg, err := render(err)
		_ = msg
		a.warn("render", "err", err)
		return false
	}
	return n > 0
}`,
			expectedCount: 1,
		},
		{
			name: "a value computed from the error is no log of it — still flagged",
			path: "/src/backend/plan.go",
			code: `package plan
type App struct{}
func (a *App) warn(what string, kv ...any) {}
func isRetryable(err error) bool { return false }
func (a *App) Load(id string) (int, error) { return 0, nil }
func (a *App) Stall(id string) bool {
	n, err := a.Load(id)
	if err != nil {
		retry := isRetryable(err)
		a.warn("not sent", "retry", retry)
		return false
	}
	return n > 0
}`,
			expectedCount: 1,
		},
		{
			name: "err overwritten under a nested if before the wrapper — still flagged",
			path: "/src/backend/plan.go",
			code: `package plan
type App struct{ verbose bool }
func (a *App) warn(what string, kv ...any) {}
func (a *App) cleanup() error { return nil }
func (a *App) Load(id string) (int, error) { return 0, nil }
func (a *App) Stall(id string) bool {
	n, err := a.Load(id)
	if err != nil {
		if a.verbose {
			err = a.cleanup()
		}
		a.warn("not sent", "err", err)
		return false
	}
	return n > 0
}`,
			expectedCount: 1,
		},
		{
			name: "err declared anew with var before the wrapper — still flagged",
			path: "/src/backend/plan.go",
			code: `package plan
type App struct{}
func (a *App) warn(what string, kv ...any) {}
func (a *App) cleanup() error { return nil }
func (a *App) Load(id string) (int, error) { return 0, nil }
func (a *App) Stall(id string) bool {
	n, err := a.Load(id)
	if err != nil {
		var err = a.cleanup()
		a.warn("not sent", "err", err)
		return false
	}
	return n > 0
}`,
			expectedCount: 1,
		},
		{
			name: "literal key named err handed to a wrapper — still flagged",
			path: "/src/backend/plan.go",
			code: `package plan
type attrs struct{ err string }
type App struct{}
func (a *App) warn(what string, kv ...any) {}
func (a *App) Load(id string) (int, error) { return 0, nil }
func (a *App) Stall(id string) bool {
	n, err := a.Load(id)
	if err != nil {
		a.warn("not sent", attrs{err: "none"})
		return false
	}
	return n > 0
}`,
			expectedCount: 1,
		},
		{
			name: "a closure's return false before the wrapper is not the branch's NOT flagged",
			path: "/src/backend/plan.go",
			code: `package plan
type App struct{}
func (a *App) warn(what string, kv ...any) {}
func (a *App) each(f func() bool) {}
func (a *App) Load(id string) (int, error) { return 0, nil }
func (a *App) Stall(id string) bool {
	n, err := a.Load(id)
	if err != nil {
		a.each(func() bool { return false })
		a.warn("not sent", "err", err)
		return false
	}
	return n > 0
}`,
			expectedCount: 0,
		},
		{
			name: "only a closure says false, the branch answers true NOT flagged",
			path: "/src/backend/plan.go",
			code: `package plan
type App struct{}
func (a *App) each(f func() bool) {}
func (a *App) Load(id string) (int, error) { return 0, nil }
func (a *App) Stall(id string) bool {
	n, err := a.Load(id)
	if err != nil {
		a.each(func() bool { return false })
		return true
	}
	return n > 0
}`,
			expectedCount: 0,
		},
		{
			name: "wrapper logs the error of a cleanup, the original is lost — still flagged",
			path: "/src/backend/plan.go",
			code: `package plan
type App struct{}
func (a *App) warn(what string, kv ...any) {}
func (a *App) cleanup() error { return nil }
func (a *App) Load(id string) (int, error) { return 0, nil }
func (a *App) Stall(id string) bool {
	n, err := a.Load(id)
	if err != nil {
		if err := a.cleanup(); err != nil {
			a.warn("cleanup", "err", err)
		}
		return false
	}
	return n > 0
}`,
			expectedCount: 1,
		},
		{
			name: "err overwritten before the wrapper — still flagged",
			path: "/src/backend/plan.go",
			code: `package plan
type App struct{}
func (a *App) warn(what string, kv ...any) {}
func (a *App) cleanup() error { return nil }
func (a *App) Load(id string) (int, error) { return 0, nil }
func (a *App) Stall(id string) bool {
	n, err := a.Load(id)
	if err != nil {
		err = a.cleanup()
		a.warn("cleanup", "err", err)
		return false
	}
	return n > 0
}`,
			expectedCount: 1,
		},
		{
			name: "closure parameter named err — still flagged",
			path: "/src/backend/plan.go",
			code: `package plan
type App struct{}
func (a *App) warn(what string, kv ...any) {}
func (a *App) each(f func(error)) {}
func (a *App) Load(id string) (int, error) { return 0, nil }
func (a *App) Stall(id string) bool {
	n, err := a.Load(id)
	if err != nil {
		a.each(func(err error) { a.warn("item", "err", err) })
		return false
	}
	return n > 0
}`,
			expectedCount: 1,
		},
		{
			name: "field named err handed to a wrapper — still flagged",
			path: "/src/backend/plan.go",
			code: `package plan
type result struct{ err error }
type App struct{ res result }
func (a *App) warn(what string, kv ...any) {}
func (a *App) Load(id string) (int, error) { return 0, nil }
func (a *App) Stall(id string) bool {
	n, err := a.Load(id)
	if err != nil {
		a.warn("last", "err", a.res.err)
		return false
	}
	return n > 0
}`,
			expectedCount: 1,
		},
		{
			name: "wrapper called on one path only — still flagged",
			path: "/src/backend/plan.go",
			code: `package plan
type App struct{ verbose bool }
func (a *App) warn(what string, kv ...any) {}
func (a *App) Load(id string) (int, error) { return 0, nil }
func (a *App) Stall(id string) bool {
	n, err := a.Load(id)
	if err != nil {
		if a.verbose {
			a.warn("not sent", "err", err)
		}
		return false
	}
	return n > 0
}`,
			expectedCount: 1,
		},
		{
			name: "wrapper called after the return it should precede — still flagged",
			path: "/src/backend/plan.go",
			code: `package plan
type App struct{ verbose bool }
func (a *App) warn(what string, kv ...any) {}
func (a *App) Load(id string) (int, error) { return 0, nil }
func (a *App) Stall(id string) bool {
	n, err := a.Load(id)
	if err != nil {
		if !a.verbose {
			return false
		}
		a.warn("not sent", "err", err)
		return true
	}
	return n > 0
}`,
			expectedCount: 1,
		},
		{
			name: "print, capture and trace on any receiver say nothing of a log — still flagged",
			path: "/src/backend/plan.go",
			code: `package plan
type out struct{}
func (o out) Println(args ...any) {}
type App struct{ out out; last error }
func (a *App) capture(err error) { a.last = err }
func (a *App) trace(err error) {}
func (a *App) Load(id string) (int, error) { return 0, nil }
func (a *App) One(id string) bool {
	n, err := a.Load(id)
	if err != nil {
		a.out.Println(err)
		return false
	}
	return n > 0
}
func (a *App) Two(id string) bool {
	n, err := a.Load(id)
	if err != nil {
		a.capture(err)
		return false
	}
	return n > 0
}
func (a *App) Three(id string) bool {
	n, err := a.Load(id)
	if err != nil {
		a.trace(err)
		return false
	}
	return n > 0
}
func (a *App) Four(id string) bool {
	n, err := a.Load(id)
	if err != nil {
		println(err)
		return false
	}
	return n > 0
}`,
			expectedCount: 4,
		},
		{
			name: "a call whose name says nothing of logging — still flagged",
			path: "/src/backend/plan.go",
			code: `package plan
type App struct{}
func (a *App) keep(err error) {}
func (a *App) Load(id string) (int, error) { return 0, nil }
func (a *App) Stall(id string) bool {
	n, err := a.Load(id)
	if err != nil {
		a.keep(err)
		return false
	}
	return n > 0
}`,
			expectedCount: 1,
		},
		{
			name: "Login is not a logging verb — masked error still flagged",
			path: "/src/backend/session.go",
			code: `package session
type S struct{}
func (s *S) Login(user string) {}
func (s *S) Load(id string) (int, error) { return 0, nil }
func (s *S) Ready(id string) bool {
	n, err := s.Load(id)
	if err != nil {
		s.Login(id)
		return false
	}
	return n > 0
}`,
			expectedCount: 1,
		},
		{
			name: "error written to stderr by a CLI NOT flagged",
			path: "/src/cmd/tool/cache.go",
			code: `package main
import (
	"fmt"
	"os"
)
func load(dir string) (string, error) { return "", nil }
func cached(dir string) bool {
	key, err := load(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: cache off for %s: %v\n", dir, err)
		return false
	}
	return key != ""
}`,
			expectedCount: 0,
		},
		{
			name: "error written to stdout or a buffer — flagged",
			path: "/src/cmd/tool/cache.go",
			code: `package main
import (
	"fmt"
	"os"
)
func load(dir string) (string, error) { return "", nil }
func cached(dir string) bool {
	key, err := load(dir)
	if err != nil {
		fmt.Fprintf(os.Stdout, "cache off: %v\n", err)
		return false
	}
	return key != ""
}`,
			expectedCount: 1,
		},
		{
			name: "error written to a stderr field NOT flagged",
			path: "/src/cmd/tool/history.go",
			code: `package main
import (
	"fmt"
	"io"
	"strings"
)
type runner struct{ Stderr, Stdout io.Writer }
func load(name string) (string, error) { return "", nil }
func (r *runner) light(name string) bool {
	h, err := load(name)
	if err != nil {
		fmt.Fprintf(r.Stderr, "no history for %s: %v\n", name, err)
		return false
	}
	return h != ""
}`,
			expectedCount: 0,
		},
		{
			name: "error written to a stderr parameter NOT flagged",
			path: "/src/cmd/tool/history.go",
			code: `package main
import (
	"fmt"
	"io"
	"strings"
)
type runner struct{ Stderr, Stdout io.Writer }
func load(name string) (string, error) { return "", nil }
func (r *runner) light(name string, stderr io.Writer) bool {
	h, err := load(name)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "no history:", err)
		return false
	}
	return h != ""
}`,
			expectedCount: 0,
		},
		{
			name: "error written to the stderr of a command NOT flagged",
			path: "/src/cmd/tool/history.go",
			code: `package main
import (
	"fmt"
	"io"
	"strings"
)
type runner struct{ Stderr, Stdout io.Writer }
func load(name string) (string, error) { return "", nil }
func (r *runner) light(name string, cmd interface{ ErrOrStderr() io.Writer }) bool {
	h, err := load(name)
	if err != nil {
		fmt.Fprintln(cmd.ErrOrStderr(), "no history:", err)
		return false
	}
	return h != ""
}`,
			expectedCount: 0,
		},
		{
			name: "stderr field without the error — flagged",
			path: "/src/cmd/tool/history.go",
			code: `package main
import (
	"fmt"
	"io"
	"strings"
)
type runner struct{ Stderr, Stdout io.Writer }
func load(name string) (string, error) { return "", nil }
func (r *runner) light(name string) bool {
	h, err := load(name)
	if err != nil {
		fmt.Fprintln(r.Stderr, "no history for", name)
		return false
	}
	return h != ""
}`,
			expectedCount: 1,
		},
		{
			name: "whether there is an error written to stderr — flagged",
			path: "/src/cmd/tool/history.go",
			code: `package main
import (
	"errors"
	"fmt"
	"io"
)
var errGone = errors.New("gone")
func load(name string) (string, error) { return "", nil }
func light(name string, a app, stderr io.Writer) bool {
	h, err := load(name)
	if err != nil {
		fmt.Fprintln(stderr, "load failed:", err != nil)
		return false
	}
	return h != ""
}
type app struct{}
func (app) warn(text string, args ...any) {}`,
			expectedCount: 1,
		},
		{
			name: "whether the error is of a kind written to stderr — flagged",
			path: "/src/cmd/tool/history.go",
			code: `package main
import (
	"errors"
	"fmt"
	"io"
)
var errGone = errors.New("gone")
func load(name string) (string, error) { return "", nil }
func light(name string, a app, stderr io.Writer) bool {
	h, err := load(name)
	if err != nil {
		fmt.Fprintf(stderr, "load failed, gone: %v\\n", errors.Is(err, errGone))
		return false
	}
	return h != ""
}
type app struct{}
func (app) warn(text string, args ...any) {}`,
			expectedCount: 1,
		},
		{
			name: "whether the error is of a kind of package os written to stderr — flagged",
			path: "/src/cmd/tool/history.go",
			code: `package main
import (
	"errors"
	"fmt"
	"io"
	"os"
)
var errGone = errors.New("gone")
func load(name string) (string, error) { return "", nil }
func light(name string, a app, stderr io.Writer) bool {
	h, err := load(name)
	if err != nil {
		fmt.Fprintf(stderr, "load failed, gone: %v\\n", os.IsNotExist(err))
		return false
	}
	return h != ""
}
type app struct{}
func (app) warn(text string, args ...any) {}`,
			expectedCount: 1,
		}, {
			name: "the error in a type of the project written to stderr — silent",
			path: "/src/cmd/tool/history.go",
			code: `package main
import (
	"errors"
	"fmt"
	"io"
	"example.com/app/apperr"
)
var errGone = errors.New("gone")
func load(name string) (string, error) { return "", nil }
func light(name string, a app, stderr io.Writer) bool {
	h, err := load(name)
	if err != nil {
		fmt.Fprintf(stderr, "load failed, gone: %v\\n", apperr.As(err))
		return false
	}
	return h != ""
}
type app struct{}
func (app) warn(text string, args ...any) {}`,
			expectedCount: 0,
		},
		{
			name: "whether there is an error handed to a log wrapper — flagged",
			path: "/src/cmd/tool/history.go",
			code: `package main
import (
	"errors"
	"fmt"
	"io"
)
var errGone = errors.New("gone")
func load(name string) (string, error) { return "", nil }
func light(name string, a app, stderr io.Writer) bool {
	h, err := load(name)
	if err != nil {
		a.warn("load failed", "failed", err != nil)
		return false
	}
	return h != ""
}
type app struct{}
func (app) warn(text string, args ...any) {}`,
			expectedCount: 1,
		},
		{
			name: "error written to stderr next to its kind",
			path: "/src/cmd/tool/history.go",
			code: `package main
import (
	"errors"
	"fmt"
	"io"
)
var errGone = errors.New("gone")
func load(name string) (string, error) { return "", nil }
func light(name string, a app, stderr io.Writer) bool {
	h, err := load(name)
	if err != nil {
		fmt.Fprintln(stderr, err, errors.Is(err, errGone))
		return false
	}
	return h != ""
}
type app struct{}
func (app) warn(text string, args ...any) {}`,
			expectedCount: 0,
		},
		{
			name: "error wrapped for stderr",
			path: "/src/cmd/tool/history.go",
			code: `package main
import (
	"errors"
	"fmt"
	"io"
)
var errGone = errors.New("gone")
func load(name string) (string, error) { return "", nil }
func light(name string, a app, stderr io.Writer) bool {
	h, err := load(name)
	if err != nil {
		fmt.Fprintln(stderr, fmt.Errorf("load %s: %w", name, err))
		return false
	}
	return h != ""
}
type app struct{}
func (app) warn(text string, args ...any) {}`,
			expectedCount: 0,
		},
		{
			name: "error written to stderr under a condition — flagged",
			path: "/src/cmd/tool/history.go",
			code: `package main
import (
	"fmt"
	"io"
	"strings"
)
type runner struct{ Stderr, Stdout io.Writer }
func load(name string) (string, error) { return "", nil }
func (r *runner) light(name string) bool {
	h, err := load(name)
	if err != nil {
		if name != "" {
			fmt.Fprintln(r.Stderr, err)
		}
		return false
	}
	return h != ""
}`,
			expectedCount: 1,
		},
		{
			name: "error written to stderr by a function nobody calls — flagged",
			path: "/src/cmd/tool/history.go",
			code: `package main
import (
	"fmt"
	"io"
	"strings"
)
type runner struct{ Stderr, Stdout io.Writer }
func load(name string) (string, error) { return "", nil }
func (r *runner) light(name string) bool {
	h, err := load(name)
	if err != nil {
		_ = func() { fmt.Fprintln(r.Stderr, err) }
		return false
	}
	return h != ""
}`,
			expectedCount: 1,
		},
		{
			name: "stderr gets the error after it is overwritten — flagged",
			path: "/src/cmd/tool/history.go",
			code: `package main
import (
	"fmt"
	"io"
	"strings"
)
type runner struct{ Stderr, Stdout io.Writer }
func load(name string) (string, error) { return "", nil }
func (r *runner) light(name string) bool {
	h, err := load(name)
	if err != nil {
		err = nil
		fmt.Fprintln(r.Stderr, err)
		return false
	}
	return h != ""
}`,
			expectedCount: 1,
		},
		{
			name: "error written to a stdout field — flagged",
			path: "/src/cmd/tool/history.go",
			code: `package main
import (
	"fmt"
	"io"
	"strings"
)
type runner struct{ Stderr, Stdout io.Writer }
func load(name string) (string, error) { return "", nil }
func (r *runner) light(name string) bool {
	h, err := load(name)
	if err != nil {
		fmt.Fprintln(r.Stdout, "no history:", err)
		return false
	}
	return h != ""
}`,
			expectedCount: 1,
		},
		{
			name: "error written to a builder — flagged",
			path: "/src/cmd/tool/history.go",
			code: `package main
import (
	"fmt"
	"io"
	"strings"
)
type runner struct{ Stderr, Stdout io.Writer }
func load(name string) (string, error) { return "", nil }
func (r *runner) light(name string) bool {
	h, err := load(name)
	if err != nil {
		var text strings.Builder
		fmt.Fprintln(&text, "no history:", err)
		return false
	}
	return h != ""
}`,
			expectedCount: 1,
		},
		{
			name: "math.Log is not logging — flagged",
			path: "/src/backend/plan.go",
			code: `package plan
import "math"
type Ctx struct{}
func (c *Ctx) Load(id string) (float64, error) { return 0, nil }
func (c *Ctx) Worth(id string) bool {
	v, err := c.Load(id)
	if err != nil {
		_ = math.Log(v)
		return false
	}
	return v > 0
}`,
			expectedCount: 1,
		},
		{
			name: "HasRole pure predicate NOT flagged",
			path: "/src/backend/auth.go",
			code: `package auth
type C struct{}
func (c *C) Lookup(r string) (bool, error) { return false, nil }
func (c *C) HasRole(r string) bool {
	ok, err := c.Lookup(r)
	if err != nil {
		return false
	}
	return ok
}`,
			expectedCount: 0,
		},
		{
			name: "IsEnabled pure predicate NOT flagged",
			path: "/src/backend/auth.go",
			code: `package auth
type C struct{}
func (c *C) Load() (bool, error) { return false, nil }
func (c *C) IsEnabled() bool {
	ok, err := c.Load()
	if err != nil {
		return false
	}
	return ok
}`,
			expectedCount: 0,
		},
		{
			name: "CanWrite pure predicate NOT flagged",
			path: "/src/backend/auth.go",
			code: `package auth
type C struct{}
func (c *C) Load() (bool, error) { return false, nil }
func (c *C) CanWrite() bool {
	ok, err := c.Load()
	if err != nil {
		return false
	}
	return ok
}`,
			expectedCount: 0,
		},
		{
			name: "Validate with logging before return false NOT flagged",
			path: "/src/backend/auth.go",
			code: `package auth
import "log"
type C struct{}
func (c *C) Load() (bool, error) { return false, nil }
func (c *C) ValidateAccess() bool {
	ok, err := c.Load()
	if err != nil {
		log.Printf("load failed: %v", err)
		return false
	}
	return ok
}`,
			expectedCount: 0,
		},
		{
			name: "non-bool return NOT flagged",
			path: "/src/backend/auth.go",
			code: `package auth
type C struct{}
func (c *C) Load() (int, error) { return 0, nil }
func (c *C) GetValue() int {
	v, err := c.Load()
	if err != nil {
		return 0
	}
	return v
}`,
			expectedCount: 0,
		},
		{
			name: "Issue prefix NOT treated as predicate (Is+lowercase NOT matched)",
			path: "/src/backend/auth.go",
			code: `package auth
type C struct{}
func (c *C) Load() (bool, error) { return false, nil }
func (c *C) IssueCredential() bool {
	ok, err := c.Load()
	if err != nil {
		return false
	}
	return ok
}`,
			expectedCount: 1, // "Issue" is NOT predicate, should be flagged
		},
		{
			name: "test file skipped",
			path: "/src/backend/auth_test.go",
			code: `package auth
type C struct{}
func (c *C) Load() (bool, error) { return false, nil }
func (c *C) ValidateFoo() bool {
	_, err := c.Load()
	if err != nil { return false }
	return true
}`,
			expectedCount: 0,
		},
		{
			name: "nolint honored",
			path: "/src/backend/auth.go",
			code: `package auth
type C struct{}
func (c *C) Load() (bool, error) { return false, nil }
func (c *C) ValidateFoo() bool {
	_, err := c.Load()
	if err != nil {
		return false //nolint:error-masked-as-false-bool // intentional
	}
	return true
}`,
			expectedCount: 0,
		},
		{
			name: "returning the error alongside false is propagation, not masking",
			path: "/src/backend/store.go",
			code: `package store
type C struct{}
func (c *C) lookup(k string) (bool, error) { return false, nil }
func (c *C) Record(k string) (bool, error) {
	ok, err := c.lookup(k)
	if err != nil {
		return false, err
	}
	return ok, nil
}`,
			expectedCount: 0,
		},
		{
			name: "returning a wrapped error alongside false is propagation",
			path: "/src/backend/store.go",
			code: `package store
import "fmt"
type C struct{}
func (c *C) lookup(k string) (bool, error) { return false, nil }
func (c *C) Record(k string) (bool, error) {
	ok, err := c.lookup(k)
	if err != nil {
		return false, fmt.Errorf("record %s: %w", k, err)
	}
	return ok, nil
}`,
			expectedCount: 0,
		},
		{
			name: "returning false with an explicit nil error is still masking",
			path: "/src/backend/store.go",
			code: `package store
type C struct{}
func (c *C) lookup(k string) (bool, error) { return false, nil }
func (c *C) Record(k string) (bool, error) {
	ok, err := c.lookup(k)
	if err != nil {
		return false, nil
	}
	return ok, nil
}`,
			expectedCount: 1,
		},
		{
			// Ветка отказа отдаёт ошибку клиенту через общего помощника: и вызывающий
			// узнал о сбое ответом, и в журнале он есть. Имя помощника ничего не значит.
			name: "error branch answers the client through the response writer",
			path: "/src/backend/web.go",
			code: `package web
import "net/http"
type A struct{}
func (a *A) fail(w http.ResponseWriter, r *http.Request, msg string, err error) {}
func (a *A) load(ctx interface{}) ([]string, error) { return nil, nil }
func (a *A) allItemsOr500(w http.ResponseWriter, r *http.Request) ([]string, bool) {
	items, err := a.load(r.Context())
	if err != nil {
		a.fail(w, r, "failed to load items", err)
		return nil, false
	}
	return items, true
}`,
			expectedCount: 0,
		},
		{
			// Тот же writer в параметрах, но ветка им не пользуется: ошибка потеряна.
			name: "response writer in scope but the branch answers nobody",
			path: "/src/backend/web.go",
			code: `package web
import "net/http"
type A struct{}
func (a *A) load(ctx interface{}) ([]string, error) { return nil, nil }
func (a *A) allItemsOr500(w http.ResponseWriter, r *http.Request) ([]string, bool) {
	items, err := a.load(r.Context())
	if err != nil {
		return nil, false
	}
	return items, true
}`,
			expectedCount: 1,
		},
		{
			// Лукап (value, found, error): ErrNoRows, опознанный через errors.Is,
			// и есть «не найдено»; прочие ошибки уходят вызывающему.
			name: "classified not-found answers false, the rest is returned",
			path: "/src/backend/store.go",
			code: `package store
import (
	"database/sql"
	"errors"
	"fmt"
)
type Repo struct{ db *sql.DB }
func (r *Repo) FindOwner(id string) (string, bool, error) {
	var owner string
	err := r.db.QueryRow("SELECT owner FROM wallets WHERE id = $1", id).Scan(&owner)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("find owner: %w", err)
	}
	return owner, true, nil
}
func (r *Repo) FindOwnerSwitch(id string) (string, bool, error) {
	var owner string
	err := r.db.QueryRow("SELECT owner FROM wallets WHERE id = $1", id).Scan(&owner)
	if err != nil {
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return "", false, nil
		default:
			return "", false, fmt.Errorf("find owner: %w", err)
		}
	}
	return owner, true, nil
}`,
			expectedCount: 0,
		},
		{
			name: "classified not-found beside an unclassified false still reported",
			path: "/src/backend/store.go",
			code: `package store
import (
	"database/sql"
	"errors"
)
type Repo struct{ db *sql.DB }
func (r *Repo) FindOwner(id string) (string, bool, error) {
	var owner string
	err := r.db.QueryRow("SELECT owner FROM wallets WHERE id = $1", id).Scan(&owner)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", false, nil
		}
		return "", false, nil
	}
	return owner, true, nil
}`,
			expectedCount: 1,
		},
		{
			// Итератор в духе sql.Rows: Next кладёт ошибку в поле получателя,
			// а Err() её отдаёт — вызывающий узнаёт о сбое после цикла.
			name: "iterator stores the error for its Err method NOT flagged",
			path: "/src/backend/sheet.go",
			code: `package sheet
import (
	"database/sql"
	"fmt"
)
type reader struct {
	rows  *sql.Rows
	cells []string
	err   error
}
func (r *reader) Next() bool {
	if !r.rows.Next() {
		return false
	}
	cells, err := r.rows.Columns()
	if err != nil {
		r.err = fmt.Errorf("read: %w", err)
		return false
	}
	r.cells = cells
	return true
}
func (r *reader) Err() error { return r.err }`,
			expectedCount: 0,
		},
		{
			// Err() читает поля под условием и склеивает накопленные тексты ошибок:
			// и обёртка в поле-ошибку, и текст в поле-срез доходят до вызывающего.
			name: "iterator Err reads the fields under ifs and joins collected texts NOT flagged",
			path: "/src/backend/sheet.go",
			code: `package sheet
import (
	"errors"
	"fmt"
	"strings"
)
type source interface {
	Next() bool
	Columns() ([]string, error)
}
type reader struct {
	rows source
	err  error
	errs []string
}
func parse(c []string) (string, error) {
	if len(c) == 0 {
		return "", errors.New("empty")
	}
	return c[0], nil
}
func (r *reader) Next() bool {
	for r.rows.Next() {
		cells, err := r.rows.Columns()
		if err != nil {
			r.err = fmt.Errorf("read row: %w", err)
			return false
		}
		if _, err := parse(cells); err != nil {
			r.errs = append(r.errs, err.Error())
			return false
		}
		return true
	}
	return false
}
func (r *reader) Err() error {
	if r.err != nil {
		return r.err
	}
	if len(r.errs) > 0 {
		return fmt.Errorf("%s", strings.Join(r.errs, "; "))
	}
	return nil
}`,
			expectedCount: 0,
		},
		{
			// Ошибка в поле, но Err() отдаёт другое поле (или его нет): сбой потерян.
			name: "error stored in a field no Err method returns still flagged",
			path: "/src/backend/sheet.go",
			code: `package sheet
import "database/sql"
type reader struct {
	rows    *sql.Rows
	cells   []string
	lastErr error
	err     error
}
func (r *reader) Next() bool {
	cells, err := r.rows.Columns()
	if err != nil {
		r.lastErr = err
		return false
	}
	r.cells = cells
	return true
}
func (r *reader) Err() error { return r.err }
type other struct{ err error }
func (o *other) Next(rows *sql.Rows) bool {
	_, err := rows.Columns()
	if err != nil {
		o.err = err
		return false
	}
	return true
}`,
			expectedCount: 2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := core.NewFileContext(tt.path, "/src", []byte(tt.code), core.DefaultConfig())
			parser := core.NewParser()
			fset, astFile, err := parser.ParseGoFile(tt.path, []byte(tt.code))
			if err == nil {
				ctx.SetGoAST(fset, astFile)
			}
			violations := rule.AnalyzeFile(ctx)
			assert.Len(t, violations, tt.expectedCount, "Code: %s", tt.code)
		})
	}
}
