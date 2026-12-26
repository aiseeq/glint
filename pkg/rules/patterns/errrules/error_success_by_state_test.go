package errrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// Any failure of the insert is taken for "already there" once a row with
// the address is found: a lost connection or a constraint on another column
// passes as success.
func TestErrorSuccessByState(t *testing.T) {
	ctx := rulestest.GoFile(t, "wallets/save.go", `package wallets

import (
	"context"
	"errors"
	"fmt"
)

var ErrDuplicate = errors.New("duplicate")

type Wallet struct {
	UserID  string
	Address string
}

type Repo interface {
	Create(ctx context.Context, w *Wallet) error
	ByAddress(ctx context.Context, address string) (*Wallet, error)
}

type Logger interface {
	Info(msg string)
	Warn(msg string, args ...any)
}

func Save(ctx context.Context, repo Repo, log Logger, w *Wallet) error {
	err := repo.Create(ctx, w)
	if err != nil {
		existing, lookupErr := repo.ByAddress(ctx, w.Address)
		if lookupErr != nil {
			return fmt.Errorf("create: %w, lookup: %v", err, lookupErr)
		}
		if existing.UserID == w.UserID {
			log.Info("wallet already exists")
			return nil
		}
		return fmt.Errorf("create wallet: %w", err)
	}
	return nil
}

func SaveClassified(ctx context.Context, repo Repo, w *Wallet) error {
	if err := repo.Create(ctx, w); err != nil {
		if errors.Is(err, ErrDuplicate) {
			return nil
		}
		return err
	}
	return nil
}

func SaveCancelled(ctx context.Context, repo Repo, w *Wallet) error {
	if err := repo.Create(ctx, w); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	return nil
}

func Cached(ctx context.Context, repo Repo, log Logger, cached *Wallet, address string) (*Wallet, error) {
	fresh, err := repo.ByAddress(ctx, address)
	if err != nil {
		if cached != nil {
			log.Warn("serving cached wallet", "error", err)
			return cached, nil
		}
		return nil, err
	}
	return fresh, nil
}

type Transitions interface {
	Apply(ctx context.Context, id, from, to string) error
	Status(ctx context.Context, id string) (string, error)
}

// The re-read finds the very status the failed write was setting: a
// concurrent writer got there first, the outcome is the one asked for.
func Finish(ctx context.Context, repo Transitions, log Logger, id string) error {
	if err := repo.Apply(ctx, id, "cancelling", "cancelled"); err != nil {
		status, reloadErr := repo.Status(ctx, id)
		if reloadErr == nil && status == "cancelled" {
			log.Info("already cancelled")
			return nil
		}
		return err
	}
	return nil
}

type failureKind int

const (
	failureOther failureKind = iota
	failureNotModified
)

func classify(err error) (failureKind, bool) { return failureOther, false }

// The condition reads a classification of the error itself.
func Edit(ctx context.Context, repo Repo, w *Wallet) error {
	if err := repo.Create(ctx, w); err != nil {
		failure, _ := classify(err)
		if failure == failureNotModified {
			return nil
		}
		return err
	}
	return nil
}
`)
	assert.Equal(t, []int{35}, rulestest.ViolationLines(NewErrorSuccessByStateRule().AnalyzeFile(ctx)))
}

// An exit code computed from the error, or an exit constant that is not zero,
// tells the caller about the failure: nil beside it means the message is
// already printed. A zero code or a plain count does not.
func TestErrorSuccessByStateExitCodes(t *testing.T) {
	got := errorSuccessTypedLines(t, `package projecta

import (
	"fmt"
	"io"
)

const (
	exitOK      = 0
	exitMissing = 2
)

func fromCache(id string) (string, error) { return "", nil }
func isKnownID(id string) bool            { return false }
func codeOf(err error) int                { return 2 }

func Show(id string, stderr io.Writer) (int, error) {
	if _, err := fromCache(id); err != nil {
		if !isKnownID(id) {
			return 2, err
		}
		if len(id) > 4 {
			code := codeOf(err)
			return code, nil
		}
		if len(id) > 3 {
			fmt.Fprintln(stderr, err)
			return codeOf(err), nil
		}
		code := codeOf(err)
		if len(id) > 2 {
			return code, nil
		}
		if len(id) > 1 {
			return exitMissing, nil
		}
		if len(id) > 0 {
			return exitOK, nil
		}
		return 1, err
	}
	return 0, nil
}

func ShowNamed(id string) (exitCode int, err error) {
	if _, err := fromCache(id); err != nil {
		if len(id) > 3 {
			return 3, nil
		}
		if len(id) > 2 {
			return 0, nil
		}
		return 1, err
	}
	return 0, nil
}

func Count(id string) (int, error) {
	if _, err := fromCache(id); err != nil {
		if isKnownID(id) {
			return 1, nil
		}
		if len(id) > 3 {
			return 0, nil
		}
		return 0, err
	}
	return 5, nil
}
`)
	assert.Equal(t, []int{38, 51, 61, 64}, got)
}

func TestErrorSuccessByStateBranchExitCode(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []int
	}{
		{"nested reassigned error", `func Show(id string) (int, error) {
	_, err := fromCache(id)
	if err != nil {
		_, fileErr := fromFile(id)
		if fileErr != nil {
			if !known(id) { return 2, fileErr }
			if errors.Is(fileErr, errMissing) { return exitMissing, nil }
			fileErr = wrap(fileErr)
			print(fileErr.Error())
			return codeOf(fileErr), nil
		}
	}
	return 0, nil
}`, nil},
		{"error text", `func Show(id string) (string, error) {
	_, err := fromCache(id)
	if err != nil {
		if known(id) {
			return "failed: " + err.Error(), nil
		}
		return "", err
	}
	return "", nil
}`, []int{19}},
		{"zero code", `func Show(id string) (int, error) {
	_, err := fromCache(id)
	if err != nil {
		if known(id) {
			return 0, nil
		}
		return 1, err
	}
	return 0, nil
}`, []int{19}},
		{"error in struct", `func Show(id string) (struct{ Message string }, error) {
	_, err := fromCache(id)
	if err != nil {
		if known(id) {
			return struct{ Message string }{err.Error()}, nil
		}
		return struct{ Message string }{}, err
	}
	return struct{ Message string }{}, nil
}`, []int{19}},
		{"error text call", `func Show(id string) (string, error) {
	_, err := fromCache(id)
	if err != nil {
		if known(id) {
			return describe(err), nil
		}
		return "", err
	}
	return "", nil
}`, []int{19}},
		{"unrelated error", `func Show(id string) (int, error) {
	_, err := fromCache(id)
	if err != nil {
		_, fileErr := fromFile(id)
		if fileErr != nil {
			return codeOf(err), nil
		}
	}
	return 0, nil
}`, []int{20}},
		{"ticket example", `func Show(id string) (int, error) {
	_, err := fromCache(id)
	if err != nil {
		if !known(id) {
			print(err.Error())
			return codeOf(err), nil
		}
		return 2, err
	}
	return 0, nil
}`, nil},
		{"code of the wrapped error", `func Show(id string) (int, error) {
	_, err := fromCache(id)
	if err != nil {
		if !known(id) {
			wrapped := wrap(err)
			code := codeOf(wrapped)
			print(code)
			return code, nil
		}
		return 2, err
	}
	return 0, nil
}`, nil},
		{"text of a type declared elsewhere", `func Show(id string) (state, error) {
	_, err := fromCache(id)
	if err != nil {
		if known(id) {
			return "exists", nil
		}
		return "", err
	}
	return "", nil
}`, []int{19}},
		{"exit code variable may be zero", `func Show(id string) (int, error) {
	_, err := fromCache(id)
	if err != nil {
		var exitCode int
		if len(id) > 1 { return exitCode, nil }
		if known(id) {
			return last().exitCode, nil
		}
		return 2, err
	}
	return 0, nil
}`, []int{19, 21}},
		{"two error checks at once", `func Show(id string) (int, error) {
	_, err := fromCache(id)
	if err != nil {
		_, fileErr := fromFile(id)
		_, dbErr := fromFile(id)
		if fileErr != nil && dbErr != nil {
			return codeOf(fileErr), nil
		}
		return 2, err
	}
	return 0, nil
}`, nil},
		{"error check with another condition", `func Show(id string) (int, error) {
	_, err := fromCache(id)
	if err != nil {
		_, fileErr := fromFile(id)
		if known(id) && fileErr != nil {
			return codeOf(fileErr), nil
		}
		return 2, err
	}
	return 0, nil
}`, nil},
		{"code in the second result", `func Show(id string) (string, int, error) {
	_, err := fromCache(id)
	if err != nil {
		if len(id) > 2 { return "", codeOf(err), nil }
		if len(id) > 1 { return "", exitMissing, nil }
		if known(id) {
			return err.Error(), 0, nil
		}
		return "", 2, err
	}
	return "", 0, nil
}`, []int{21}},
	}
	caseFiles := make(map[string]map[string]string, len(tests))
	for _, tt := range tests {
		source := `package projecta
import "errors"
var errMissing = errors.New("missing")
const exitMissing = 2
func fromCache(string) (string, error) { return "", nil }
func fromFile(string) (string, error) { return "", nil }
func known(string) bool { return false }
func wrap(err error) error { return err }
func codeOf(error) int { return 1 }
func describe(error) string { return "failed" }
type state string
type run struct { exitCode int }
func last() run { return run{} }

` + tt.body
		caseFiles[tt.name] = map[string]string{"show.go": source}
	}
	found := rulestest.RunRuleOnCases(t, NewErrorSuccessByStateRule(), nil, caseFiles)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, rulestest.ViolationLines(found[tt.name]))
		})
	}
}

// errorSuccessTypedLines runs the rule on one file of a typed project.
func errorSuccessTypedLines(t *testing.T, source string) []int {
	t.Helper()
	return rulestest.ViolationLines(rulestest.RunRuleOnFiles(t, NewErrorSuccessByStateRule(), map[string]string{"projecta/show.go": source}))
}

// The exit constants and the type of the result are declared in another file
// and in another package: their value and kind decide, not their names.
func TestErrorSuccessByStateExitCodeDeclaredElsewhere(t *testing.T) {
	typed := rulestest.RunRuleOnFiles(t, NewErrorSuccessByStateRule(), map[string]string{
		"go.mod":         "module example.com/app\n\ngo 1.24\n",
		"codes/codes.go": "package codes\n\nconst ExitUsage = 2\n",
		"projecta/decl.go": `package projecta

type status int

type answer struct{ text string }

const (
	exitAllowed = iota
	exitUsage
)

func fromCache(string) (string, error) { return "", nil }
func statusOf(error) status            { return 1 }
func describe(error) answer            { return answer{} }
`,
		"projecta/show.go": `package projecta

import "example.com/app/codes"

func Show(id string) (int, error) {
	if _, err := fromCache(id); err != nil {
		if len(id) > 3 {
			return exitUsage, nil
		}
		if len(id) > 2 {
			return codes.ExitUsage, nil
		}
		if len(id) > 1 {
			return exitAllowed, nil
		}
		return 1, err
	}
	return 0, nil
}

func ShowStatus(id string) (status, error) {
	if _, err := fromCache(id); err != nil {
		if len(id) > 1 {
			return statusOf(err), nil
		}
		return 1, err
	}
	return 0, nil
}
`,
		"projecta/answer.go": `package projecta

func Describe(id string) (answer, error) {
	if _, err := fromCache(id); err != nil {
		if len(id) > 1 {
			return describe(err), nil
		}
		return answer{}, err
	}
	return answer{}, nil
}
`,
	})
	assert.Equal(t, []string{"projecta/answer.go:6", "projecta/show.go:14"}, patterntest.FoundLines(typed))
}

// In a package without types the value beside the nil error is unknown: only a
// bare nil is judged.
func TestErrorSuccessByStateWithoutTypes(t *testing.T) {
	ctx := rulestest.GoFile(t, "projecta/show.go", `package projecta

func Show(id string) (int, error) {
	if _, err := fromCache(id); err != nil {
		if known(id) {
			return exitUsage, nil
		}
		return 1, err
	}
	return 0, nil
}

func Save(id string) error {
	if err := store(id); err != nil {
		if known(id) {
			return nil
		}
		return err
	}
	return nil
}
`)
	assert.Equal(t, []int{16}, rulestest.ViolationLines(NewErrorSuccessByStateRule().AnalyzeFile(ctx)))
}
