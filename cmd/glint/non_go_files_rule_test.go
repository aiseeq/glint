package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// emptyAnalyzeFile holds the types of project rules that report on files
// other than Go from AnalyzeGoProject: their AnalyzeFile is empty, and there
// is nothing for ReadsNonGoFiles to turn on.
var emptyAnalyzeFile = []string{"*gorules.templateProjectRule"}

// A project rule that reports on scripts from AnalyzeFile and does not say so
// with ReadsNonGoFiles is never given a script: its own tests call AnalyzeFile
// and pass, the check stays silent.
func TestProjectRulesOnOtherFilesAreMarked(t *testing.T) {
	files := []string{"a.sh", "Makefile", ".graft.yaml", "a.yml", "Dockerfile", "a.ts", "a.tsx", "a.js", "a.css", "a.html", "a.tmpl", "a.sql", "a.py", "a.md", "a.service", "go.mod"}
	for _, rule := range rules.All() {
		_, project := rule.(rules.GoProjectRule)
		_, marked := rule.(rules.NonGoFilesRule)
		if !project || marked || slices.Contains(emptyAnalyzeFile, fmt.Sprintf("%T", rule)) {
			continue
		}
		for _, name := range files {
			ctx := core.NewFileContext(filepath.Join("/project", name), "/project", []byte("true\n"), core.DefaultConfig())
			finding, declares := rule.(rules.FindingFileRule)
			assert.False(t, !declares || finding.ReportsOn(ctx), "%s (%T) reports on %s and has no ReadsNonGoFiles", rule.Name(), rule, name)
		}
	}
}

func TestPgrepRuleReadsScriptsInCheck(t *testing.T) {
	script := "#!/bin/bash\nsh -c 'pkill -f \"agent.exe\"; true'\n"
	goCall := "package check\n\nimport \"os/exec\"\n\nfunc stop() error { return exec.Command(\"sh\", \"-c\", \"pkill -f agent.exe; true\").Run() }\n"
	for name, tc := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"scripts only":  {map[string]string{"a.sh": script}, []string{"a.sh:2"}},
		"make recipe":   {map[string]string{"Makefile": "stop:\n\tssh node 'pkill -f \"agent.exe\"; true'\n"}, []string{"Makefile:2"}},
		"go and script": {map[string]string{"go.mod": "module example.com/check\n\ngo 1.24\n", "a.sh": script, "a.go": goCall}, []string{"a.go:5", "a.sh:2"}},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			for file, content := range tc.files {
				require.NoError(t, os.WriteFile(filepath.Join(root, file), []byte(content), 0o644))
			}
			findings, _ := analyzeWithRules(t, root, nil, "shell-pgrep-matches-own-wrapper")
			got := foundAt(findings)
			slices.Sort(got)
			assert.Equal(t, tc.want, got)
		})
	}
}
