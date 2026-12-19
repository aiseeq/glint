package duplication

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/stretchr/testify/assert"
)

func TestReviewInlineDateFalsePositives(t *testing.T) {
	cases := map[string]string{
		"shadowed multiline arrow": `function projectA(d: Date) {
 return ((d: any) =>
   d.toISOString().split('T')[0])({toISOString: () => 'payprovTbad'})
}`,
		"mutable typed date": `function projectA(d: Date) {
 d = {toISOString: () => 'payprovTbad'} as any
 return d.toISOString().split('T')[0]
}`,
		"shadowed destructuring": `function projectA(d: Date, obj: any) {
 { const {d} = obj; return d.toISOString().split('T')[0] }
}`,
	}
	t.Run("wrong export", TestReviewInlineDateWrongExport)
	for name, src := range cases {
		t.Run(name, func(t *testing.T) { assert.Empty(t, oneReturnFindings(t, oneReturnDay, src)) })
	}
}

func TestReviewInlineDateScale(t *testing.T) {
	source := "function projectA(d: Date) {\n" + strings.Repeat("d.toISOString().slice(0, 10);\n", 5000) + "}\n"
	root := t.TempDir()
	ctx := core.NewFileContext(root+"/projectA.ts", root, []byte(source), core.DefaultConfig())
	library := parseTSSource(strings.Split(oneReturnDay, "\n"))
	key := library.oneReturnKey(library.funcs[0])
	lib := newTSLibrary(nil, []tsOneReturn{{key: key, fn: libraryMatch{name: "payoutDay", packageName: "payprov"}}})
	lib.inlineOne = lib.one
	rule := newInProcessLibraryRule()
	rule.tsFiles = map[string]*tsLibrary{ctx.Path: lib}
	start := time.Now()
	findings := rule.AnalyzeFile(ctx)
	elapsed := time.Since(start)
	t.Logf("5000 expressions: %s", elapsed)
	assert.Len(t, findings, 5000)
	assert.Less(t, elapsed, 2*time.Second)
}

func TestReviewInlineDateSplitRequested(t *testing.T) {
	source := `function projectA(d: Date) { return d.toISOString().split('T')[0] }`
	assert.Len(t, oneReturnFindings(t, oneReturnDay, source), 1)
}

func TestReviewInlineDateWrongExport(t *testing.T) {
	files := map[string]string{
		"package.json":      `{"name":"payprov"}`,
		"index.ts":          `export function get(): any { return { toISOString: () => ({split: () => ['projectA'], slice: () => 'payprov'})} }`,
		"internal/clock.ts": `export function get(): Date { return new Date() }`,
		"internal/day.ts":   oneReturnDay,
	}
	src := `import { get } from 'payprov'
function projectA() { return get().toISOString().split('T')[0] }`
	assert.Empty(t, tsLibraryFilesFindings(t, files, "day.ts", ".", src))
}

func TestReviewInlineDateDestructuringWrites(t *testing.T) {
	for _, source := range []string{
		`function projectA(d: Date, value: any) { ({d} = value); return d.toISOString().slice(0, 10) }`,
		`function projectA(d: Date, values: any[]) { for (d of values) {} return d.toISOString().slice(0, 10) }`,
		`function projectA(d: Date) { eval('d = null'); return d.toISOString().slice(0, 10) }`,
		`function projectA() { eval('var Date = Object'); return new Date().toISOString().slice(0, 10) }`,
	} {
		assert.Empty(t, oneReturnFindings(t, oneReturnDay, source))
	}
}

func TestReviewInlineDateRootExports(t *testing.T) {
	source := "import { clock } from 'payprov'\nconst day = clock().toISOString().slice(0, 10)\n"
	files := map[string]string{
		"package.json": `{"name":"payprov","exports":{".":"./src/index.ts"}}`,
		"src/index.ts": `export { get as clock } from './clock'; export { payoutDay as publicDay } from './day'`,
		"src/clock.ts": `export function get(): Date { return new Date() }`,
		"src/day.ts":   oneReturnDay,
	}
	findings := tsLibraryFilesFindings(t, files, "day.ts", ".", source)
	if assert.Len(t, findings, 1) {
		assert.Contains(t, findings[0].Message, "publicDay")
	}
	whole := tsLibraryFilesFindings(t, files, "day.ts", ".", oneReturnDayCopy)
	if assert.Len(t, whole, 1) {
		assert.Contains(t, whole[0].Message, "publicDay")
	}
	files["src/index.ts"] = `export { get as clock } from './clock'`
	assert.Empty(t, tsLibraryFilesFindings(t, files, "day.ts", ".", source))
	assert.Empty(t, tsLibraryFilesFindings(t, files, "day.ts", ".", oneReturnDayCopy))
	files["src/index.ts"] = `export { get as clock } from './wrong'; export { payoutDay } from './day'`
	files["src/wrong.ts"] = `export function get(): any { return {} }`
	assert.Empty(t, tsLibraryFilesFindings(t, files, "day.ts", ".", source))
	files["src/index.ts"] = `export { get as clock } from './clock'; export { payoutDay } from './day'`
	files["src/clock.ts"] = `export function get(): Date { return new Date() }; get = (() => ({})) as any`
	assert.Empty(t, tsLibraryFilesFindings(t, files, "day.ts", ".", source))
	files["src/clock.ts"] = `export async function get(): Date { return new Date() }`
	assert.Empty(t, tsLibraryFilesFindings(t, files, "day.ts", ".", source))
	files["package.json"] = `{"name":"payprov","source":"./src/index.ts","main":"./src/wrong.ts"}`
	files["src/clock.ts"] = `export function get(): Date { return new Date() }`
	assert.Empty(t, tsLibraryFilesFindings(t, files, "day.ts", ".", source))
	files["package.json"] = `{"name":"payprov","source":"./src/wrong.ts","main":"./src/index.ts"}`
	assert.Empty(t, tsLibraryFilesFindings(t, files, "day.ts", ".", source))
}

func TestReviewInlineDateAmbiguousPackage(t *testing.T) {
	root := t.TempDir()
	writeLibraryTestModule(t, filepath.Join(root, "a"), "example.com/owner/a", map[string]string{
		"lib.go": "package lib\n", "package.json": `{"name":"payprov"}`,
		"index.ts": oneReturnDay + `export function get(): Date { return new Date() }`,
	})
	writeLibraryTestModule(t, filepath.Join(root, "b"), "example.com/owner/b", map[string]string{
		"lib.go": "package lib\n", "package.json": `{"name":"payprov"}`,
		"index.ts": `export function get(): any { return {} }`,
	})
	project := filepath.Join(root, "project")
	assert.NoError(t, os.MkdirAll(project, 0o755))
	goMod := "module example.com/owner/project\n\ngo 1.26\n\nrequire (\n example.com/owner/a v0.0.0\n example.com/owner/b v0.0.0\n)\nreplace example.com/owner/a => ../a\nreplace example.com/owner/b => ../b\n"
	assert.NoError(t, os.WriteFile(filepath.Join(project, "go.mod"), []byte(goMod), 0o600))
	goCtx := core.NewFileContext(filepath.Join(project, "app.go"), project, []byte("package projectA\n"), core.DefaultConfig())
	source := "import { get } from 'payprov'\nconst day = get().toISOString().slice(0, 10)\n"
	assert.Len(t, tsLibraryFilesFindings(t, map[string]string{
		"lib.go": "package lib\n", "package.json": `{"name":"payprov"}`,
		"index.ts": oneReturnDay + `export function get(): Date { return new Date() }`,
	}, "single.ts", ".", source), 1)
	tsCtx := core.NewFileContext(filepath.Join(project, "app.ts"), project, []byte(source), core.DefaultConfig())
	rule := newInProcessLibraryRule()
	rule.UseProjectFiles([]*core.FileContext{goCtx, tsCtx})
	assert.Empty(t, rule.AnalyzeFile(tsCtx))
}

func TestLibraryTSRootExportsInputErrors(t *testing.T) {
	missing := t.TempDir()
	root, err := libraryTSRootExports(missing, nil)
	assert.NoError(t, err)
	assert.Empty(t, root)

	unreadable := t.TempDir()
	assert.NoError(t, os.Mkdir(filepath.Join(unreadable, "package.json"), 0o700))
	_, err = libraryTSRootExports(unreadable, nil)
	assert.Error(t, err)

	invalid := t.TempDir()
	assert.NoError(t, os.WriteFile(filepath.Join(invalid, "package.json"), []byte(`{"exports":1e999}`), 0o600))
	_, err = libraryTSRootExports(invalid, nil)
	assert.Error(t, err)
}
