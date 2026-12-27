package duplication

import (
	"bytes"
	"cmp"
	"os"
	"path/filepath"
	"strings"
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
	const (
		lib     = "example.com/owner/lib"
		ratio   = "export function shareText(value: number, most: number): string {\n  return (value * 100 / most).toFixed(1).padStart(6, ' ')\n}\n"
		ratio2  = "export function shareText(value: number, most: number): string {\n  return (value * 100 / most).toFixed(2).padStart(6, ' ')\n}\n"
		ratio3  = "export function shareText(value: number, most: number): string {\n  if (most === 0) return ''\n  return (value * 100 / most).toFixed(1).padStart(6, ' ')\n}\n"
		percent = "export function percent(part: number, all: number): string {\n  return (part * 100 / all).toFixed(1).padStart(6, ' ')\n}\n"
		added   = "export const added = 1\n"
	)
	const versions = "example.com/owner/lib v1.0.0 and example.com/owner/lib v1.1.0"
	tests := map[string]struct {
		server, tool string // the index.ts of the library the module requires
		toolLib      string // the library of tool, lib by default, at v1.1.0
		copied       string // the file of the frontend, copied by default
		want         int
		warning      string
	}{
		"the same functions":                   {server: oneReturnDay + clock, tool: oneReturnDay + clock + added, want: 2},
		"a type left out in one version":       {server: oneReturnDay + clock, tool: "export function payoutDay(value: Date) {\n  return value.toISOString().slice(0, 10)\n}\n" + clock, want: 2},
		"another body in one version":          {server: oneReturnDay + clock, tool: other + clock, warning: "payoutDay: not the same in " + versions},
		"no such function in one version":      {server: oneReturnDay + clock, tool: clock, warning: "payoutDay: not the same in " + versions},
		"another result in one version":        {server: oneReturnDay + clock, tool: oneReturnDay + "export function get(): any { return {} }\n", want: 1, warning: "get: not the same in " + versions},
		"nothing to compare with":              {server: added, tool: added + "export const more = 1\n"},
		"a date only in one, no day in either": {server: clock, tool: added},
		"two libraries of one name": {
			server: oneReturnDay + clock, tool: other + clock, toolLib: "example.com/owner/other@v1.0.0",
			warning: "payoutDay: not the same in example.com/owner/lib v1.0.0 and example.com/owner/other v1.0.0",
		},
		"two libraries of one name that agree": {server: oneReturnDay + clock, tool: oneReturnDay + clock, toolLib: "example.com/owner/other@v1.0.0", want: 2},
		"short function of both versions":      {server: ratio, tool: ratio + added, copied: percent, want: 1},
		"short function another in one":        {server: ratio, tool: ratio2, copied: percent, warning: "shareText: not the same in " + versions},
		"short function longer in one":         {server: ratio, tool: ratio3, copied: percent, warning: "shareText: not the same in " + versions},
		"short function only in one":           {server: added, tool: ratio, copied: percent, want: 1},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("GOMODCACHE", filepath.Join(root, "cache"))
			t.Setenv("GLINT_CACHE_DIR", filepath.Join(root, "answers"))
			toolLib := cmp.Or(tt.toolLib, lib+"@v1.1.0")
			index := map[string]string{"server": tt.server, "tool": tt.tool}
			for module, library := range map[string]string{"server": lib + "@v1.0.0", "tool": toolLib} {
				path, version, _ := strings.Cut(library, "@")
				writeLibraryTestModule(t, filepath.Join(root, "cache", library), path, map[string]string{
					"lib.go": "package lib\n", "package.json": `{"name":"payprov"}`, "index.ts": index[module],
				})
				dir := filepath.Join(root, "project", module)
				require.NoError(t, os.MkdirAll(dir, 0o755))
				goMod := "module example.com/owner/" + module + "\n\ngo 1.26\n\nrequire " + path + " " + version + "\n"
				require.NoError(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte(goMod), 0o600))
			}
			project := filepath.Join(root, "project")
			files := []*core.FileContext{
				core.NewFileContext(filepath.Join(project, "server", "app.go"), project, []byte("package server\n"), core.DefaultConfig()),
				core.NewFileContext(filepath.Join(project, "tool", "app.go"), project, []byte("package tool\n"), core.DefaultConfig()),
				core.NewFileContext(filepath.Join(project, "web", "copied.ts"), project, []byte(cmp.Or(tt.copied, copied)), core.DefaultConfig()),
				core.NewFileContext(filepath.Join(project, "web", "inline.ts"), project, []byte(inline), core.DefaultConfig()),
			}
			var warnings bytes.Buffer
			rule := newInProcessLibraryRule()
			rule.warningWriter = &warnings
			rule.UseProjectFiles(files)
			found := append(rule.AnalyzeFile(files[2]), rule.AnalyzeFile(files[3])...)
			assert.Len(t, found, tt.want)
			warning := ""
			if tt.warning != "" {
				warning = "warning: duplicate-func-of-library could not compare TypeScript with payprov: " + tt.warning + "\n"
			}
			assert.Equal(t, warning, warnings.String())
		})
	}
}

// Two versions that write a long function differently are both compared with:
// a copy of either is a near copy of the library's.
func TestUniqueNearCandidatesOfTwoVersions(t *testing.T) {
	version := func(text string) *nearCandidate {
		return &nearCandidate{fn: libraryMatch{module: "example.com/owner/lib", importPath: "example.com/owner/lib/ts", name: "rows"}, body: nearBody{Tokens: strings.Fields(text)}}
	}
	first, second := version("a b"), version("a c")
	assert.Equal(t, []*nearCandidate{first, second}, uniqueNearCandidates([]*nearCandidate{first, second, version("a b")}))
}
