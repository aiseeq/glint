package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/output"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// baselineProject is a module with the accepted findings of two files.
func baselineProject(t *testing.T) string {
	t.Helper()
	t.Setenv("GLINT_CACHE_DIR", t.TempDir())
	root := t.TempDir()
	writeModuleFile(t, root, "go.mod", "module example.com/sample\n\ngo 1.24\n")
	writeModuleFile(t, root, ".glint.yaml", "settings:\n  fail_on: medium\n")
	writeModuleFile(t, root, "a.go", "package sample; import \"net/http\"\n\nfunc One() { http.Get(\"a\") }\n\nvar (\n\tFirst, _  = http.Get(\"b\")\n\tSecond, _ = http.Get(\"b\")\n)\n")
	return root
}

// baselineCheck returns the places check reports, its exit code and stderr.
func baselineCheck(t *testing.T, root string, args ...string) (places []string, exit int, stderr string) {
	t.Helper()
	cmd := mainSubprocess(t, append([]string{"check", "-r", "http-default-client", "-o", "json"}, args...))
	cmd.Dir = root
	var errText bytes.Buffer
	cmd.Stderr = &errText
	data, err := cmd.Output()
	var failed *exec.ExitError
	if err != nil && !errors.As(err, &failed) {
		require.NoError(t, err)
	}
	if len(data) > 0 {
		var report output.JSONReport
		require.NoError(t, json.NewDecoder(bytes.NewReader(data)).Decode(&report), "%s", data)
		for _, issue := range report.Issues {
			places = append(places, fmt.Sprintf("%s:%d", issue.File, issue.Line))
		}
		assert.Equal(t, len(places), report.Summary.Total)
	}
	return places, cmd.ProcessState.ExitCode(), errText.String()
}

func TestBaselineReportsOnlyNewFindings(t *testing.T) {
	root := baselineProject(t)
	list := filepath.Join(t.TempDir(), "baseline.txt")
	places, exit, _ := baselineCheck(t, root, "--write-baseline", list)
	require.Equal(t, []string{"a.go:3", "a.go:6", "a.go:7"}, places, "writing the list hides nothing")
	require.Equal(t, 1, exit)
	source := readFile(t, filepath.Join(root, "a.go"))

	for _, tc := range []struct {
		name, file, text string
		want             []string
		exit             int
		summary          string
	}{
		{"unchanged", "a.go", source, nil, 0, "0 new, 3 accepted, 0 of the list not met"},
		{"lines moved", "a.go", strings.Replace(source, "\n\n", "\n\n// Moved.\n\n", 1), nil, 0, "0 new, 3 accepted, 0 of the list not met"},
		{"one gone, another in its place", "a.go", strings.Replace(source, "func One(", "func Other(x int, ", 1), []string{"a.go:3"}, 1, "1 new, 2 accepted, 1 of the list not met"},
		{"a second one like the accepted", "a.go", source + "\nfunc init() {\n\tfunc() {\n\t\tvar (\n\t\t\tFirst, _  = http.Get(\"b\")\n\t\t)\n\t\t_ = First\n\t}()\n}\n", []string{"a.go:13"}, 1, "1 new, 3 accepted, 0 of the list not met"},
		{"the same code in another file", "b/b.go", "package b; import \"net/http\"\n\nfunc One() { http.Get(\"a\") }\n", []string{"b/b.go:3"}, 1, "1 new, 3 accepted, 0 of the list not met"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeModuleFile(t, root, tc.file, tc.text)
			places, exit, stderr := baselineCheck(t, root, "--baseline", list)
			assert.Equal(t, tc.want, places)
			assert.Equal(t, tc.exit, exit, stderr)
			assert.Contains(t, stderr, tc.summary)
			// Overlapping roots report a finding twice; it takes one place of the list.
			places, exit, stderr = baselineCheck(t, root, "--baseline", list, ".", "./...")
			assert.Equal(t, tc.want, places, "overlapping roots")
			assert.Equal(t, tc.exit, exit, stderr)
			writeModuleFile(t, root, "a.go", source)
		})
	}
}

// The list does not depend on the checkout: one written in a clone serves
// another, and a rewrite without changes gives the same bytes.
func TestBaselineServesAnotherCheckout(t *testing.T) {
	first, second := baselineProject(t), baselineProject(t)
	one, two := filepath.Join(t.TempDir(), "one.txt"), filepath.Join(t.TempDir(), "two.txt")
	baselineCheck(t, first, "--write-baseline", one)
	places, exit, stderr := baselineCheck(t, second, "--baseline", one, "--write-baseline", two)
	assert.Empty(t, places)
	assert.Equal(t, 0, exit, stderr)
	assert.Equal(t, readFile(t, one), readFile(t, two))
}

func TestBaselineFileErrors(t *testing.T) {
	root := baselineProject(t)
	for name, text := range map[string]string{
		"not a baseline": "{}\n",
		"a short line":   baselineHeader + "\na.go\thttp-default-client\n",
		"a wrong count":  baselineHeader + "\na.go\thttp-default-client\tabc\t0\tmessage\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "baseline.txt")
			require.NoError(t, os.WriteFile(path, []byte(text), 0o600))
			places, exit, stderr := baselineCheck(t, root, "--baseline", path)
			assert.Empty(t, places)
			assert.NotEqual(t, 0, exit)
			assert.Contains(t, stderr, "read baseline "+path)
		})
	}
	_, exit, stderr := baselineCheck(t, root, "--baseline", filepath.Join(root, "missing.txt"))
	assert.NotEqual(t, 0, exit)
	assert.Contains(t, stderr, "missing.txt")
}
