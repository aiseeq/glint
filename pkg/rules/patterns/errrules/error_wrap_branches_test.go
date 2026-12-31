package errrules

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

const errorWrapBranchesPrelude = `package app

import (
	"fmt"
	"os"
)

func own(path string) error {
	if path == "" {
		return fmt.Errorf("empty path")
	}
	return nil
}

func load(path string) ([]byte, error) { return []byte(path), own(path) }

func use(data []byte) { fmt.Fprintln(os.Stderr, len(data)) }

`

// The check after a fork reads the error of whichever branch ran: a foreign
// call in one of them is returned without context, whatever the other calls.
func TestErrorWrapSourceInEitherBranch(t *testing.T) {
	for name, body := range map[string]string{
		"first of two": `var err error
	if a {
		err = os.Remove(path)
	} else {
		err = own(path)
	}`,
		"second of two": `var err error
	if a {
		err = own(path)
	} else {
		err = os.Remove(path)
	}`,
		"else if": `var err error
	if a {
		err = own(path)
	} else if b {
		err = os.Remove(path)
	} else {
		err = own(path)
	}`,
		"switch": `var err error
	switch {
	case a:
		err = os.Remove(path)
	default:
		err = own(path)
	}`,
		"switch left by a break": `var err error
	switch {
	case a:
		err = os.Remove(path)
		break
	default:
		err = own(path)
	}`,
		"type switch": `var err error
	switch any(path).(type) {
	case string:
		err = os.Remove(path)
	default:
		err = own(path)
	}`,
		"checked before the fork": `data, err := load(path)
	if err != nil {
		return err
	}
	if a {
		err = os.WriteFile(path, data, 0o600)
	} else {
		err = own(path)
	}`,
		"other branch sets nothing": `err := own(path)
	if err != nil {
		return err
	}
	if a {
		err = os.Remove(path)
	} else {
		_ = os.Remove(path)
	}`,
	} {
		assert.Len(t, errorWrapFindings(t, errorWrapBranches(body)), 1, name)
	}
}

func TestErrorWrapBranchesWithoutForeignError(t *testing.T) {
	for name, body := range map[string]string{
		"both own": `err := own(path)
	if a {
		err = own(path + "a")
	} else {
		err = own(path + "b")
	}`,
		"branch returns": `var err error
	if a {
		err = os.Remove(path)
		return fmt.Errorf("remove: %w", err)
	} else {
		err = own(path)
	}`,
		"branch panics": `var err error
	if a {
		err = os.Remove(path)
		panic(err)
	} else {
		err = own(path)
	}`,
		"own variable of the branch": `var err error
	if a {
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read: %w", err)
		}
		use(data)
	} else {
		err = own(path)
	}`,
		"checked in the branch": `var err error
	var data []byte
	if a {
		data, err = os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read: %w", err)
		}
	} else {
		data, err = load(path)
	}
	`,
		"checked in the branch by the if itself": `var err error
	if a {
		if err = os.Remove(path); err != nil {
			return fmt.Errorf("remove: %w", err)
		}
	} else {
		err = own(path)
	}`,
		"wrapped in the branch": `var err error
	if a {
		err = os.Remove(path)
		if err != nil {
			err = fmt.Errorf("remove: %w", err)
		}
	} else {
		err = own(path)
	}`,
		"checked in the branch with an else": `var err error
	if a {
		err = os.Remove(path)
		if err != nil {
			return fmt.Errorf("remove: %w", err)
		} else {
			fmt.Println(path)
		}
	} else {
		err = own(path)
	}`,
		"both ways on leave": `var err error
	if a {
		err = os.Remove(path)
		if b {
			return nil
		} else {
			panic(path)
		}
	} else {
		err = own(path)
	}`,
		"overwritten in the branch": `var err error
	if a {
		err = os.Remove(path)
		fmt.Println(err)
		err = own(path)
	} else {
		err = own(path)
	}`,
		"replaced by a call": `var err error
	retry := func() { err = own(path) }
	if a {
		err = os.Remove(path)
		retry()
	} else {
		err = own(path)
	}`,
		"overwritten after the fork": `var err error
	if a {
		err = os.Remove(path)
	} else {
		err = own(path)
	}
	fmt.Println(err)
	err = own(path)`,
	} {
		body = strings.ReplaceAll(body, "var data []byte", "var data []byte\n\tdefer func() { use(data) }()")
		assert.Empty(t, errorWrapFindings(t, errorWrapBranches(body)), name)
	}
	assert.Empty(t, errorWrapFindings(t, map[string]string{"app/app.go": errorWrapBranchesPrelude + `func run(paths []string, a, b bool) error {
	for _, path := range paths {
		var err error
		if a {
			err = os.Remove(path)
			fmt.Println(err)
			continue
		} else if b {
			err = os.Remove(path)
			fmt.Println(err)
			break
		} else {
			err = own(path)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
`}), "branches leave the loop body")
}

// The check itself tells the branches apart, or a deferred call adds the
// context to the error of either.
func TestErrorWrapBranchesHandledPastTheFork(t *testing.T) {
	const fork = `
	if a {
		err = os.Remove(path)
	} else {
		err = own(path)
	}
	if err != nil {
`
	for name, body := range map[string]string{
		"check by the same condition": `func run(path string, a bool) error {
	var err error` + fork + `		if a {
			return fmt.Errorf("remove: %w", err)
		}
		return err
	}
	return nil
}`,
		"next turn of a loop": `func run(path string, a bool) error {
	for {
		var err error` + fork + `			if a {
				continue
			}
			return err
		}
	}
}`,
		"wrapped in the check": `func run(path string, a bool) error {
	var err error` + fork + `		err = fmt.Errorf("run: %w", err)
		return err
	}
	return nil
}`,
		"deferred closure": `func run(path string, a bool) (err error) {
	defer func() {
		if err != nil {
			err = fmt.Errorf("run: %w", err)
		}
	}()` + fork + `		return err
	}
	return nil
}`,
		"deferred closure on the result": `func run(path string, a bool) (retErr error) {
	defer func() {
		if retErr != nil {
			retErr = fmt.Errorf("run: %w", retErr)
		}
	}()
	var err error` + fork + `		return err
	}
	return nil
}`,
		"deferred call by pointer": `func annotate(err *error) { *err = fmt.Errorf("run: %w", *err) }

func run(path string, a bool) (err error) {
	defer annotate(&err)` + fork + `		return err
	}
	return nil
}`,
	} {
		assert.Empty(t, errorWrapFindings(t, map[string]string{"app/app.go": errorWrapBranchesPrelude + body + "\n"}), name)
	}
}

// The branches add to what the last assignment above the check tells and take
// nothing from it.
func TestErrorWrapBranchesKeepEarlierSource(t *testing.T) {
	for name, body := range map[string]string{
		"left early by a break": `var err error
	switch {
	case a:
		err = own(path)
	default:
		err = os.Remove(path)
		if err != nil {
			break
		}
		return nil
	}`,
		"cleared for one error": `err := os.Remove(path)
	if a {
		if os.IsNotExist(err) {
			err = nil
		}
	} else {
		fmt.Println(path)
	}`,
		"set in a loop": `var err error
	if a {
		err = own(path)
	} else {
		for range 3 {
			err = os.Remove(path)
		}
	}`,
	} {
		assert.Len(t, errorWrapFindings(t, errorWrapBranches(body)), 1, name)
	}
}

func errorWrapBranches(body string) map[string]string {
	return map[string]string{"app/app.go": errorWrapBranchesPrelude + `func run(path string, a, b bool) error {
	` + body + `
	if err != nil {
		return err
	}
	return nil
}
`}
}
