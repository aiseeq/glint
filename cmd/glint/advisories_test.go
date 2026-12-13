package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/output"
	"github.com/aiseeq/glint/pkg/rules"
)

func TestSizeAdvisories(t *testing.T) {
	root := t.TempDir()
	t.Setenv("GLINT_CACHE_DIR", t.TempDir())
	writeModuleFile(t, root, "go.mod", "module example.com/sample\n\ngo 1.24\n")
	writeModuleFile(t, root, ".glint.yaml", "settings:\n  fail_on: low\n")
	writeModuleFile(t, root, "CLAUDE.md", strings.Repeat("a", 30000))
	// long-function measures the distance between the two braces.
	writeModuleFile(t, root, "main.go", "package main\n\nfunc main() {\n"+strings.Repeat("\n", 254)+"\tprintln(1)\n}\n")

	check := func(t *testing.T, exit int, args ...string) string {
		t.Helper()
		cmd := mainSubprocess(t, append([]string{"check"}, args...))
		cmd.Dir = root
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		data, err := cmd.Output()
		require.NotNil(t, cmd.ProcessState, "glint check: %v", err)
		assert.Equal(t, exit, cmd.ProcessState.ExitCode(), "glint check %s: %v\n%s%s", strings.Join(args, " "), err, stderr.String(), data)
		return string(data)
	}

	t.Run("JSON", func(t *testing.T) {
		data := check(t, 0, ".", "-s", "low", "-o", "json")
		var report output.JSONReport
		require.NoError(t, json.NewDecoder(strings.NewReader(data)).Decode(&report))
		assert.Equal(t, output.JSONSummary{}, report.Summary)
		assert.Equal(t, []output.JSONIssue{}, report.Issues)
		assert.Empty(t, report.ByRule)
		assert.Empty(t, report.ByCategory)
		assert.Equal(t, map[string]int{"low": 0, "medium": 0, "high": 0, "critical": 0}, report.BySeverity)
		require.Len(t, report.Advisories, 2)
		assert.Equal(t, "instruction-size", report.Advisories[0].Rule)
		assert.Equal(t, "CLAUDE.md", report.Advisories[0].File)
		assert.Equal(t, "long-function", report.Advisories[1].Rule)
		assert.Equal(t, "main.go", report.Advisories[1].File)
		assert.Equal(t, float64(256), report.Advisories[1].Context["lines"])
	})
	t.Run("console", func(t *testing.T) {
		check(t, 0)
		data := check(t, 0, ".")
		_, block, ok := strings.Cut(data, "ADVISORIES (do not affect exit status)")
		require.True(t, ok, "%s", data)
		assert.Contains(t, block, "(instruction-size)")
		assert.Contains(t, block, "(long-function)")
	})
	t.Run("explicit rule", func(t *testing.T) {
		assert.Contains(t, check(t, 0, "-r", "instruction-size", "CLAUDE.md"), "(instruction-size)")
	})
	t.Run("summary", func(t *testing.T) {
		data := check(t, 0, ".", "-o", "summary")
		assert.Contains(t, data, "Advisories: 2\n")
		assert.Contains(t, data, "Critical: 0 | High: 0 | Medium: 0 | Low: 0")
		assert.NotContains(t, data, "TOP ISSUES")
	})
	t.Run("severity filter", func(t *testing.T) {
		data := check(t, 0, ".", "-s", "high")
		assert.NotContains(t, data, "ADVISORIES")
		assert.NotContains(t, data, "instruction-size")
		assert.NotContains(t, data, "long-function")
	})
	t.Run("ordinary issue", func(t *testing.T) {
		writeModuleFile(t, root, "sample.go", "package main\n\nfunc Example(value interface{}) {}\n")
		data := check(t, 1, ".", "-r", "interface-any,instruction-size", "-o", "json")
		var report output.JSONReport
		require.NoError(t, json.NewDecoder(strings.NewReader(data)).Decode(&report))
		assert.Equal(t, 1, report.Summary.Total)
		require.Len(t, report.Issues, 1)
		assert.Equal(t, "interface-any", report.Issues[0].Rule)
		require.Len(t, report.Advisories, 1)
		assert.Equal(t, "instruction-size", report.Advisories[0].Rule)

		data = check(t, 1, ".", "-r", "interface-any,instruction-size")
		issues, advisories, ok := strings.Cut(data, "ADVISORIES (do not affect exit status)")
		require.True(t, ok, "%s", data)
		assert.Contains(t, issues, "(interface-any)")
		assert.NotContains(t, issues, "(instruction-size)")
		assert.Contains(t, advisories, "(instruction-size)")
	})
}

func TestAdvisoryRules(t *testing.T) {
	// A severity override can raise any of these findings to critical.
	var shown core.ViolationList
	for _, name := range []string{"instruction-size", "long-function", "shell-script-size", "solid-isp",
		"solid-srp", "cyclomatic-complexity", "deep-nesting"} {
		shown = append(shown, &core.Violation{Rule: name, Severity: core.SeverityCritical})
	}
	findings := checkFindings{issues: newFindingSet(), advisories: newFindingSet()}
	issues := findings.addShown("/project", shown)
	assert.Equal(t, shown[4:], issues)
	assert.Equal(t, shown[:4], findings.advisories.list)
	for _, v := range findings.advisories.list {
		rule, ok := rules.Get(v.Rule)
		require.True(t, ok)
		assert.Contains(t, rules.GetRuleInfo(rule).Description, "advisory only")
	}
}
