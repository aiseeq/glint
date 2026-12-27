package duplication

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aiseeq/glint/pkg/core"
)

// A frontend outside the Go modules is compared with the libraries of them
// all. Where two modules require two versions of one library, a function the
// versions agree on is as certain as with one, and one they do not agree on
// is named in a warning.
func TestDuplicateFuncOfLibraryTypeScriptOfTwoVersions(t *testing.T) {
	const (
		clock  = "export function get(): Date { return new Date() }\n"
		copied = "export function day(x: Date): string {\n  return x.toISOString().slice(0, 10)\n}\n"
		inline = "import { get } from 'payprov'\nconst day = get().toISOString().slice(0, 10)\n"
		other  = "export function payoutDay(value: Date): string {\n  return value.toISOString().slice(0, 7)\n}\n"
	)
	tests := []struct {
		name         string
		server, tool string
		want         int
		skipped      string
	}{
		{"the same functions", oneReturnDay + clock, oneReturnDay + clock + "export const added = 1\n", 2, ""},
		{"a type left out in one version", oneReturnDay + clock, "export function payoutDay(value: Date) {\n  return value.toISOString().slice(0, 10)\n}\n" + clock, 2, ""},
		{"another body in one version", oneReturnDay + clock, other + clock, 0, "payoutDay"},
		{"no such function in one version", oneReturnDay + clock, clock, 0, "payoutDay"},
		{"another result in one version", oneReturnDay + clock, oneReturnDay + "export function get(): any { return {} }\n", 1, "get"},
		{"nothing to compare with", other + clock, "export const added = 1\n", 0, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for module, index := range map[string]string{"server": tt.server, "tool": tt.tool} {
				writeLibraryTestModule(t, filepath.Join(root, "lib-"+module), "example.com/owner/lib", map[string]string{
					"lib.go": "package lib\n", "package.json": `{"name":"payprov"}`, "index.ts": index,
				})
				dir := filepath.Join(root, "project", module)
				require.NoError(t, os.MkdirAll(dir, 0o755))
				goMod := "module example.com/owner/" + module + "\n\ngo 1.26\n\nrequire example.com/owner/lib v0.0.0\n\nreplace example.com/owner/lib => ../../lib-" + module + "\n"
				require.NoError(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte(goMod), 0o600))
			}
			project := filepath.Join(root, "project")
			files := []*core.FileContext{
				core.NewFileContext(filepath.Join(project, "server", "app.go"), project, []byte("package server\n"), core.DefaultConfig()),
				core.NewFileContext(filepath.Join(project, "tool", "app.go"), project, []byte("package tool\n"), core.DefaultConfig()),
				core.NewFileContext(filepath.Join(project, "web", "copied.ts"), project, []byte(copied), core.DefaultConfig()),
				core.NewFileContext(filepath.Join(project, "web", "inline.ts"), project, []byte(inline), core.DefaultConfig()),
			}
			var warnings bytes.Buffer
			rule := newInProcessLibraryRule()
			rule.warningWriter = &warnings
			rule.UseProjectFiles(files)
			found := append(rule.AnalyzeFile(files[2]), rule.AnalyzeFile(files[3])...)
			assert.Len(t, found, tt.want)
			warning := ""
			if tt.skipped != "" {
				warning = "warning: duplicate-func-of-library could not compare TypeScript with payprov: " + tt.skipped + ": not the same in example.com/owner/lib v0.0.0 and example.com/owner/lib v0.0.0\n"
			}
			assert.Equal(t, warning, warnings.String())
		})
	}
}
