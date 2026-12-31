package qarules

import (
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

// ReadsNonGoFiles lets the check flow give the rule TypeScript and JavaScript.
func (r *EnvSetAfterInitReadRule) ReadsNonGoFiles() {}

// ReadsOtherFiles reports that the read stands in a module the test imports.
func (r *EnvSetAfterInitReadRule) ReadsOtherFiles() bool { return true }

// ReportsOn reports the files the rule names: Go, TypeScript and JavaScript.
func (r *EnvSetAfterInitReadRule) ReportsOn(ctx *core.FileContext) bool {
	return ctx.IsGoFile() || ctx.IsTypeScriptFile() || ctx.IsJavaScriptFile()
}

var (
	jsTestEnvSet = regexp.MustCompile(`\bprocess\s*\.\s*env\s*(?:\.\s*([A-Za-z_]\w*)|\[\s*['"]([A-Za-z_]\w*)['"]\s*\])\s*=[^=>]|\bstubEnv\s*\(\s*['"]([A-Za-z_]\w*)['"]`)
	// jsLoadsAgain is a test that loads modules at a moment of its own, or gives
	// the environment to another process.
	jsLoadsAgain = regexp.MustCompile(`\b(?:resetModules|isolateModules\w*|hoisted|child_process|execa|spawn\w*|fork)\b|\b(?:import|require)\s*\(`)
	jsMockedPath = regexp.MustCompile(`\b(?:vi|jest)\s*\.\s*(?:mock|doMock)\s*\(\s*['"]([^'"]+)['"]`)
	jsTypeImport = regexp.MustCompile(`^\s*type\b\s*[\w${*]`)
	jsClassBody  = regexp.MustCompile(`(?:^|\s)class\b`)
	jsAccessor   = regexp.MustCompile(`=>|\bfunction\b`)
)

// AnalyzeFile reports a TypeScript or JavaScript test that sets a variable a
// module read when the test imported it:
//
//	import { upload } from './upload' // const bucket = process.env.UPLOAD_BUCKET
//	it('uploads', () => { process.env.UPLOAD_BUCKET = 'test'; upload() })
func (r *EnvSetAfterInitReadRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if ctx.IsGoFile() || !patternkit.TestSourceFile(ctx) || !jsTestEnvSet.Match(ctx.Content) {
		return nil
	}
	f := patternkit.NewJSFlat(ctx)
	if jsLoadsAgain.MatchString(f.Text) {
		return nil
	}
	modules := importedModules(ctx, f)
	var violations []*core.Violation
	seen := make(map[string]bool)
	for _, m := range jsTestEnvSet.FindAllStringSubmatchIndex(f.Text, -1) {
		key := ""
		for group := 2; group < len(m); group += 2 {
			if m[group] >= 0 {
				key = f.Text[m[group]:m[group+1]]
			}
		}
		if strings.TrimSpace(f.Code[m[0]:m[0]+4]) == "" || seen[key] || f.EnclosingBrace(m[0]) < 0 {
			continue // the text of a string, or the top of the file, before an import of CommonJS
		}
		seen[key] = true
		place, ok := readAtImport(modules, key)
		if !ok {
			continue
		}
		violations = patternkit.JsReport(violations, r.BaseRule, ctx, f.Line(m[0]),
			"The test sets "+key+", which "+place+" read when it was imported — the code under test keeps the old value",
			"Read the variable when it is needed, or pass the value to the code under test")
	}
	return violations
}

// jsModule is a module the test loads.
type jsModule struct {
	path string
	flat patternkit.JsFlat
}

// importedModules returns the modules of the project a test imports, directly or
// through one another, without those it mocks.
func importedModules(ctx *core.FileContext, f patternkit.JsFlat) []jsModule {
	mocked := make(map[string]bool)
	for _, m := range jsMockedPath.FindAllStringSubmatch(f.Text, -1) {
		if module, ok := patternkit.ImportedModule(ctx, filepath.ToSlash(ctx.RelPath), m[1]); ok {
			mocked[module.Path] = true
		}
	}
	var modules []jsModule
	queue := []jsModule{{path: filepath.ToSlash(ctx.RelPath), flat: f}}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for _, imported := range current.flat.ProjectImports() {
			if jsTypeImport.MatchString(imported.Clause) && !strings.HasPrefix(strings.TrimSpace(imported.Clause), "type,") {
				continue
			}
			module, ok := patternkit.ImportedModule(ctx, current.path, imported.Module)
			if !ok || mocked[module.Path] {
				continue
			}
			mocked[module.Path] = true // taken once
			next := jsModule{path: filepath.ToSlash(module.RelPath), flat: patternkit.NewJSFlat(module)}
			modules = append(modules, next)
			queue = append(queue, next)
		}
	}
	return modules
}

// readAtImport returns the place where a module reads the variable as it is
// loaded; false when any of them may read it later.
func readAtImport(modules []jsModule, key string) (string, bool) {
	name := regexp.MustCompile(`(?:^|[^\w$])` + regexp.QuoteMeta(key) + `(?:[^\w$]|$)`)
	read := regexp.MustCompile(`\bprocess\s*\.\s*env\s*(?:\??\.\s*` + regexp.QuoteMeta(key) + `\b|\[\s*['"]` + regexp.QuoteMeta(key) + `['"]\s*\])`)
	place := ""
	for _, module := range modules {
		f := module.flat
		reads := read.FindAllStringIndex(f.Text, -1)
		if len(name.FindAllStringIndex(f.Text, -1)) > len(reads) {
			return "", false // named some other way: envOr('KEY')
		}
		for _, m := range reads {
			if !runsAtImport(f, m[0]) {
				return "", false
			}
			if place == "" {
				place = module.path + ":" + strconv.Itoa(f.Line(m[0]))
			}
		}
	}
	return place, place != ""
}

// runsAtImport reports code of a module that runs as it is loaded: in no
// function and no class.
func runsAtImport(f patternkit.JsFlat, pos int) bool {
	start := pos
	for brace := f.EnclosingBrace(pos); brace >= 0; brace = f.EnclosingBrace(brace) {
		head, at := f.Header(brace)
		if _, function := f.FunctionAtBrace(brace); function || jsClassBody.MatchString(head) {
			return false
		}
		start = at
	}
	line := strings.LastIndexByte(f.Code[:start], '\n') + 1
	statement := max(line, strings.LastIndexByte(f.Code[:start], ';')+1)
	return !jsAccessor.MatchString(f.Code[statement:pos])
}
