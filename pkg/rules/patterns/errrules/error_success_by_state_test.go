package errrules

import (
	"testing"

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
	ctx := rulestest.GoFile(t, "cmd/show/show.go", `package main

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
	assert.Equal(t, []int{24, 32, 38, 51, 61, 64}, rulestest.ViolationLines(NewErrorSuccessByStateRule().AnalyzeFile(ctx)))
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
}`, []int{16}},
		{"zero code", `func Show(id string) (int, error) {
	_, err := fromCache(id)
	if err != nil {
		if known(id) {
			return 0, nil
		}
		return 1, err
	}
	return 0, nil
}`, []int{16}},
		{"error in struct", `func Show(id string) (struct{ Message string }, error) {
	_, err := fromCache(id)
	if err != nil {
		if known(id) {
			return struct{ Message string }{err.Error()}, nil
		}
		return struct{ Message string }{}, err
	}
	return struct{ Message string }{}, nil
}`, []int{16}},
		{"error text call", `func Show(id string) (string, error) {
	_, err := fromCache(id)
	if err != nil {
		if known(id) {
			return describe(err), nil
		}
		return "", err
	}
	return "", nil
}`, []int{16}},
		{"unrelated error", `func Show(id string) (int, error) {
	_, err := fromCache(id)
	if err != nil {
		_, fileErr := fromFile(id)
		if fileErr != nil {
			return codeOf(err), nil
		}
	}
	return 0, nil
}`, []int{17}},
		{"ticket example", `func Show(id string) (int, error) {
	_, err := fromCache(id)
	if err != nil {
		if !known(id) { return 2, err }
		print(err.Error())
		return codeOf(err), nil
	}
	return 0, nil
}`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := rulestest.GoFile(t, "projecta/show.go", `package projecta
import "errors"
var errMissing = errors.New("missing")
const exitMissing = 2
func fromCache(string) (string, error) { return "", nil }
func fromFile(string) (string, error) { return "", nil }
func known(string) bool { return false }
func wrap(err error) error { return err }
func codeOf(error) int { return 1 }
func describe(error) string { return "failed" }

`+tt.body)
			assert.Equal(t, tt.want, rulestest.ViolationLines(NewErrorSuccessByStateRule().AnalyzeFile(ctx)))
		})
	}
}
