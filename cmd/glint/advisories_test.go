package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/output"
	"github.com/aiseeq/glint/pkg/rules"
)

func advisoryCheck(t *testing.T, root string, exit int, args ...string) string {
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

func TestSizeAdvisories(t *testing.T) {
	root := t.TempDir()
	t.Setenv("GLINT_CACHE_DIR", t.TempDir())
	writeModuleFile(t, root, "go.mod", "module example.com/sample\n\ngo 1.24\n")
	writeModuleFile(t, root, ".glint.yaml", "settings:\n  fail_on: low\n")
	writeModuleFile(t, root, "CLAUDE.md", strings.Repeat("a", 30000))
	// long-function measures the distance between the two braces.
	writeModuleFile(t, root, "main.go", "package main\n\nfunc main() {\n"+strings.Repeat("\n", 254)+"\tprintln(1)\n}\n")

	t.Run("JSON", func(t *testing.T) {
		data := advisoryCheck(t, root, 0, ".", "-s", "low", "-o", "json")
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
		advisoryCheck(t, root, 0)
		data := advisoryCheck(t, root, 0, ".")
		_, block, ok := strings.Cut(data, "ADVISORIES (do not affect exit status)")
		require.True(t, ok, "%s", data)
		assert.Contains(t, block, "(instruction-size)")
		assert.Contains(t, block, "(long-function)")
	})
	t.Run("explicit rule", func(t *testing.T) {
		assert.Contains(t, advisoryCheck(t, root, 0, "-r", "instruction-size", "CLAUDE.md"), "(instruction-size)")
	})
	t.Run("summary", func(t *testing.T) {
		data := advisoryCheck(t, root, 0, ".", "-o", "summary")
		assert.Contains(t, data, "Advisories: 2\n")
		assert.Contains(t, data, "Critical: 0 | High: 0 | Medium: 0 | Low: 0")
		assert.NotContains(t, data, "TOP ISSUES")
	})
	t.Run("severity filter", func(t *testing.T) {
		data := advisoryCheck(t, root, 0, ".", "-s", "high")
		assert.NotContains(t, data, "ADVISORIES")
		assert.NotContains(t, data, "instruction-size")
		assert.NotContains(t, data, "long-function")
	})
	t.Run("ordinary issue", func(t *testing.T) {
		writeModuleFile(t, root, "sample.go", "package main\n\nimport \"net/http\"\n\nfunc Example() (*http.Response, error) { return http.Get(\"https://example.com\") }\n")
		data := advisoryCheck(t, root, 1, ".", "-r", "http-default-client,instruction-size", "-o", "json")
		var report output.JSONReport
		require.NoError(t, json.NewDecoder(strings.NewReader(data)).Decode(&report))
		assert.Equal(t, 1, report.Summary.Total)
		require.Len(t, report.Issues, 1)
		assert.Equal(t, "http-default-client", report.Issues[0].Rule)
		require.Len(t, report.Advisories, 1)
		assert.Equal(t, "instruction-size", report.Advisories[0].Rule)

		data = advisoryCheck(t, root, 1, ".", "-r", "http-default-client,instruction-size")
		issues, advisories, ok := strings.Cut(data, "ADVISORIES (do not affect exit status)")
		require.True(t, ok, "%s", data)
		assert.Contains(t, issues, "(http-default-client)")
		assert.NotContains(t, issues, "(instruction-size)")
		assert.Contains(t, advisories, "(instruction-size)")
	})
}

func TestAdvisoryRules(t *testing.T) {
	// A severity override can raise any of these findings to critical.
	var shown core.ViolationList
	for _, name := range []string{"instruction-size", "long-function", "shell-script-size", "solid-isp", "cyclomatic-complexity",
		"solid-srp", "deep-nesting"} {
		shown = append(shown, &core.Violation{Rule: name, Severity: core.SeverityCritical})
	}
	findings := checkFindings{issues: newFindingSet(), advisories: newFindingSet()}
	issues, err := findings.addShown("/project", shown)
	require.NoError(t, err)
	assert.Equal(t, shown[5:], issues)
	assert.Equal(t, shown[:5], findings.advisories.list)
	for _, v := range findings.advisories.list {
		rule, ok := rules.Get(v.Rule)
		require.True(t, ok)
		assert.Contains(t, rules.GetRuleInfo(rule).Description, "advisory only")
	}
}

// Crossing a size threshold must not raise the severity of a marker or
// exception, even when the suppressed finding comes from the result cache.
// One project crosses the threshold of every rule at once: each rule has a
// file and a marker or an exception of its own, so one run judges them all.
func TestAdvisorySuppressions(t *testing.T) {
	cases := []struct {
		rule, category, file string
		below                int
		source               func(int) string
	}{
		{"instruction-size", "documentation", "CLAUDE.md", 24575, func(n int) string {
			return strings.Repeat("x", n)
		}},
		{"long-function", "", "main.go", 100, func(n int) string {
			return "package main\n\n//nolint:long-function\nfunc main() {\n" + strings.Repeat("\n", n-2) + "\tprintln(1)\n}\n"
		}},
		{"cyclomatic-complexity", "architecture", "choose.go", 20, func(n int) string {
			return "package main\n\nfunc choose(x int) {\n" + strings.Repeat("\tif x > 0 {\n\t\tprintln(x)\n\t}\n", n-1) + "}\n"
		}},
		{"solid-isp", "architecture", "api.go", 25, func(n int) string {
			var methods strings.Builder
			for i := range n {
				fmt.Fprintf(&methods, "\tAct%d()\n", i)
			}
			return "package main\n\ntype Actions interface {\n" + methods.String() + "}\n"
		}},
		{"shell-script-size", "architecture", "large.sh", 20480, func(n int) string {
			return "#!/bin/sh\n#" + strings.Repeat("a", n-12) + "\n"
		}},
	}
	t.Setenv("GLINT_CACHE_DIR", t.TempDir())
	project := func(git bool) string {
		root := t.TempDir()
		writeModuleFile(t, root, "go.mod", "module example.com/sample\n\ngo 1.24\n")
		writeModuleFile(t, root, "main.go", "package main\n\nfunc main() { println(1) }\n")
		if git {
			gitTrack(t, root, "main.go")
		}
		return root
	}
	check := func(t *testing.T, root, severity string, flags ...string) output.JSONReport {
		t.Helper()
		data := advisoryCheck(t, root, 0, append([]string{".", "-s", severity, "-o", "json"}, flags...)...)
		var report output.JSONReport
		require.NoError(t, json.NewDecoder(strings.NewReader(data)).Decode(&report))
		assert.Zero(t, report.Summary.Total)
		return report
	}

	all, documented := project(true), project(false)
	exception := func(rule string) string {
		return "      " + rule + ":\n        exceptions:\n          - files: \"**\"\n            reason: legacy code\n"
	}
	config := "settings:\n  fail_on: medium\ncategories:\n"
	writeModuleFile(t, documented, ".glint.yaml", config+"  documentation:\n    rules:\n"+exception("instruction-size"))
	names := []string{core.SuppressionReasonRule, broadExclusionRule}
	category := ""
	owner := map[string]string{} // the place of a marker or an exception, by the rule it silences
	for _, tc := range cases {
		names = append(names, tc.rule)
		if tc.category == "" {
			owner[core.SuppressionReasonRule+" main.go:3"] = tc.rule
			continue
		}
		if tc.category != category {
			category = tc.category
			config += "  " + category + ":\n    rules:\n"
		}
		owner[fmt.Sprintf("%s .glint.yaml:%d", broadExclusionRule, strings.Count(config, "\n")+3)] = tc.rule
		config += exception(tc.rule)
	}
	writeModuleFile(t, all, ".glint.yaml", config)
	sized := strings.Join(names, ",")
	withStale := sized + ",stale-suppression,dead-config-exception"

	for over, side := range []string{"below the threshold", "over the threshold"} {
		t.Run(side, func(t *testing.T) {
			for _, tc := range cases {
				writeModuleFile(t, all, tc.file, tc.source(tc.below+over))
			}
			assert.Empty(t, check(t, all, "medium", "--no-cache", "-r", sized).Advisories)
			low := check(t, all, "low", "-r", withStale).Advisories
			assert.Len(t, low, len(owner), "one advisory for each marker and exception")
			silenced := map[string]string{}
			for _, v := range low {
				place := fmt.Sprintf("%s %s:%d", v.Rule, v.File, v.Line)
				silenced[place] = owner[place]
				assert.Equal(t, "low", strings.ToLower(v.Severity), "%s of %s", place, owner[place])
			}
			assert.Equal(t, owner, silenced)
			assert.Empty(t, check(t, all, "medium", "-r", withStale).Advisories)

			// Every rule on, as a plain check runs: an instruction file is
			// the one that no other rule reports on at this severity.
			writeModuleFile(t, documented, "CLAUDE.md", cases[0].source(cases[0].below+over))
			assert.Empty(t, check(t, documented, "medium", "--no-cache").Advisories)
		})
	}
}

// A YAML alias gives both rules the same exception location. Using it for
// the advisory must not make the ordinary rule's stale exception disappear.
func TestAdvisorySharedException(t *testing.T) {
	root := t.TempDir()
	writeModuleFile(t, root, "go.mod", oversightModule)
	writeModuleFile(t, root, ".glint.yaml", `categories:
  architecture:
    rules:
      long-function:
        exceptions: &legacy
          - file: main.go
            reason: legacy code
  typesafety:
    rules:
      interface-any:
        exceptions: *legacy
`)
	for _, n := range []int{100, 101} {
		writeModuleFile(t, root, "main.go", "package main\n\nfunc main() {\n"+strings.Repeat("\n", n-2)+"\tprintln(1)\n}\n")
		_, stale := analyzeWithRules(t, root, nil, "long-function", "interface-any", "stale-suppression")
		var messages []string
		for _, v := range stale {
			messages = append(messages, v.Message)
		}
		t.Logf("%d lines: %v", n, messages)
		if assert.Len(t, messages, 1) {
			assert.Contains(t, messages[0], "interface-any")
		}
	}
}

// The rules of form, style and process report at any severity and never fail a
// check, at the strictest fail_on too; a defect beside them still does.
func TestMessageRulesNeverFail(t *testing.T) {
	root := t.TempDir()
	t.Setenv("GLINT_CACHE_DIR", t.TempDir())
	writeModuleFile(t, root, "go.mod", "module example.com/sample\n\ngo 1.24\n")
	writeModuleFile(t, root, ".glint.yaml", `settings:
  fail_on: low
categories:
  security:
    rules:
      sql-injection:
        exceptions:
          - file: gone.go
            reason: the file is deleted
`)
	writeModuleFile(t, root, "main.go", "package main\n\n// ignore errors\nfunc main() {\n\tvar value interface{} = 1\n\tprintln(value) //nolint:python-file\n}\n")
	writeModuleFile(t, root, "tool.py", "print(1)\n")
	writeModuleFile(t, root, "migrations/0001_init.up.sql", "CREATE TABLE orders (id bigint PRIMARY KEY);\n")

	names := "python-file,interface-any,tech-debt,stale-suppression,suppression-without-reason,dead-config-exception,migration-duplicate-version"
	for _, flags := range [][]string{{"--no-cache"}, nil, nil} {
		data := advisoryCheck(t, root, 0, append([]string{".", "-s", "low", "-o", "json", "-r", names}, flags...)...)
		var report output.JSONReport
		require.NoError(t, json.NewDecoder(strings.NewReader(data)).Decode(&report))
		assert.Empty(t, report.Issues)
		assert.Zero(t, report.Summary.Total)
		found := map[string]string{}
		for _, v := range report.Advisories {
			found[v.Rule] = v.Severity
		}
		for name := range strings.SplitSeq(names, ",") {
			assert.Contains(t, found, name)
		}
		assert.Equal(t, "high", strings.ToLower(found["python-file"]))
		assert.Equal(t, "high", strings.ToLower(found["migration-duplicate-version"]), "a migration without its pair")
	}

	writeModuleFile(t, root, "migrations/0001_other.up.sql", "CREATE TABLE payments (id bigint PRIMARY KEY);\n")
	data := advisoryCheck(t, root, 1, ".", "-s", "low", "-o", "json", "-r", names)
	var report output.JSONReport
	require.NoError(t, json.NewDecoder(strings.NewReader(data)).Decode(&report))
	require.Len(t, report.Issues, 1)
	assert.Contains(t, report.Issues[0].Message, "Duplicate migration version")
}

// A renamed rule must not slip out of the lists of message-only rules and
// start failing the gates of every consumer.
func TestAdvisoryListsNameRegisteredRules(t *testing.T) {
	t.Parallel()
	file, err := parser.ParseFile(token.NewFileSet(), "../../pkg/rules/advisory.go", nil, 0)
	require.NoError(t, err)
	names := 0
	ast.Inspect(file, func(node ast.Node) bool {
		if _, isImport := node.(*ast.ImportSpec); isImport {
			return false
		}
		lit, ok := node.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		name, err := strconv.Unquote(lit.Value)
		require.NoError(t, err)
		rule, registered := rules.Get(name)
		if assert.True(t, registered, "%s is no rule", name) {
			assert.True(t, rules.IsAdvisory(rule), name)
		}
		names++
		return true
	})
	assert.Positive(t, names)
}
