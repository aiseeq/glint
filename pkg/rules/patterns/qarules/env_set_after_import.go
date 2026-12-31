package qarules

import (
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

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
	// jsStartsProcess is a helper of the tests that gives the environment to
	// another process.
	jsStartsProcess = regexp.MustCompile(`\b(?:child_process|execa)\b`)
	// jsVitest is a test that runs as an ES module: its imports load before any
	// of its lines. CommonJS keeps the order written.
	jsVitest = regexp.MustCompile(`['"]vitest['"]|\bvi\s*\.`)
	// jsEnvParsed is a schema that takes the whole environment, and jsNameAtEnd
	// the constant that holds it.
	jsEnvParsed = regexp.MustCompile(`\.\s*(?:parse|safeParse)\s*\(\s*process\s*\.\s*env\s*\)`)
	jsNameAtEnd = regexp.MustCompile(`[A-Za-z_$][\w$]*$`)
	// jsEnvOwner stands before a property of a kept environment.
	jsEnvOwner = regexp.MustCompile(`(?i)\benv(?:ironment)?\s*\??\.\s*$`)
	// jsHelperName is a helper by its name, and jsHelperUser a test by its own.
	jsHelperName = regexp.MustCompile(`(?i)helper|util|harness|support|setup|fixture|runner|spawn|launch|\bcli\b`)
	jsHelperUser = regexp.MustCompile(`\.(?:test|spec)\.|(?:^|/)(?:tests?|__tests__|e2e)/`)
	jsWord       = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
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
	modules := sync.OnceValue(func() []jsModule { return importedModules(ctx, f) }) // read only for a variable that is set
	var violations []*core.Violation
	seen := make(map[string]bool)
	for _, m := range jsTestEnvSet.FindAllStringSubmatchIndex(f.Text, -1) {
		key := ""
		for group := 2; group < len(m); group += 2 {
			if m[group] >= 0 {
				key = f.Text[m[group]:m[group+1]]
			}
		}
		if strings.TrimSpace(f.Code[m[0]:m[0]+4]) == "" || seen[key] || f.EnclosingBrace(m[0]) < 0 && !jsVitest.MatchString(f.Text) {
			continue // the text of a string, or the top of the file, before an import of CommonJS
		}
		seen[key] = true
		place, ok := readAtImport(modules(), key)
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
	path     string
	flat     patternkit.JsFlat
	launches bool // a helper of the tests that starts a process
	schemas  []envSchema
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
			if jsTypeImport.MatchString(imported.Clause) {
				continue
			}
			module, ok := patternkit.ImportedModule(ctx, current.path, imported.Module)
			if !ok || mocked[module.Path] {
				continue
			}
			next := jsModule{path: filepath.ToSlash(module.RelPath), flat: patternkit.NewJSFlat(module), launches: jsStartsProcess.Match(module.Content) && testHelper(current, module)}
			if onlyTypes(imported.Clause, next.flat) {
				continue
			}
			mocked[module.Path] = true // taken once
			next.schemas = envSchemas(next.flat)
			modules = append(modules, next)
			queue = append(queue, next)
		}
	}
	return modules
}

// readAtImport returns the place where a module reads the variable as it is
// loaded; false when any of them may read it later.
func readAtImport(modules []jsModule, key string) (string, bool) {
	name := regexp.MustCompile(`(?:^|[^\w$])(` + regexp.QuoteMeta(key) + `)\b`)
	read := regexp.MustCompile(`\bprocess\s*\.\s*env\s*(?:\??\.\s*` + regexp.QuoteMeta(key) + `\b|\[\s*['"]` + regexp.QuoteMeta(key) + `['"]\s*\])|\{[^{}]*\b` + regexp.QuoteMeta(key) + `\b[^{}]*\}\s*=\s*process\s*\.\s*env\s*(?:[;\n]|$)`)
	kept := slices.ContainsFunc(modules, func(module jsModule) bool { return module.schemaRead(key) >= 0 })
	place := ""
	for _, module := range modules {
		if module.launches {
			return "", false
		}
		f := module.flat
		reads := read.FindAllStringIndex(f.Text, -1)
		for _, m := range name.FindAllStringSubmatchIndex(f.Text, -1) {
			if spans(reads, m[2]) || kept && ofEnvObject(f, m[2]) {
				continue
			}
			if namedToRead(f, m[2], m[3]) {
				return "", false
			}
		}
		for _, m := range reads {
			if !f.RunsAtLoad(m[0]) {
				return "", false
			}
			if place == "" {
				place = module.path + ":" + strconv.Itoa(f.Line(m[0]))
			}
		}
		if at := module.schemaRead(key); place == "" && at >= 0 {
			place = module.path + ":" + strconv.Itoa(f.Line(at))
		}
	}
	return place, place != ""
}

// envSchema is a schema that takes the whole environment as its module is loaded:
// the place where it does, and the statement that describes the variables.
type envSchema struct {
	pos       int
	described string
}

// envSchemas returns those of a module. The schema stands in the same statement
// or in a constant: shape of shape.parse(process.env).
func envSchemas(f patternkit.JsFlat) []envSchema {
	var schemas []envSchema
	for _, m := range jsEnvParsed.FindAllStringIndex(f.Code, -1) {
		if !f.RunsAtLoad(m[0]) {
			continue
		}
		described := m[0]
		if holder := jsNameAtEnd.FindString(f.Code[f.TopLevelStatement(m[0]).Start:m[0]]); holder != "" {
			constant := regexp.MustCompile(`\bconst\s+` + regexp.QuoteMeta(holder) + `\b`).FindStringIndex(f.Code)
			if constant == nil {
				continue // a schema of another module
			}
			described = constant[0]
		}
		statement := f.TopLevelStatement(described)
		schemas = append(schemas, envSchema{pos: m[0], described: f.Code[statement.Start:statement.End]})
	}
	return schemas
}

// schemaRead returns the place where a schema with the variable takes it; -1
// when none does.
func (m jsModule) schemaRead(key string) int {
	for _, schema := range m.schemas {
		if strings.Contains(schema.described, key) && regexp.MustCompile(`[{,\s]`+regexp.QuoteMeta(key)+`\s*:`).MatchString(schema.described) {
			return schema.pos
		}
	}
	return -1
}

func spans(reads [][]int, pos int) bool {
	return slices.ContainsFunc(reads, func(read []int) bool { return read[0] <= pos && pos < read[1] })
}

// ownerRoom is room for the name of a kept environment and its dot.
const ownerRoom = 40

// namedToRead reports a name of the variable that some other code may read it
// by: a string of nothing else, envOr('KEY'), or a property of an environment
// kept in a variable, env.KEY. A constant named like the variable is none, and
// neither is a message, 'KEY is required'.
func namedToRead(f patternkit.JsFlat, start, end int) bool {
	if strings.TrimSpace(f.Code[start:end]) == "" {
		return start > 0 && end < len(f.Text) && strings.ContainsRune("'\"`", rune(f.Text[end])) && f.Text[start-1] == f.Text[end]
	}
	return ofEnvObject(f, start)
}

// ofEnvObject reports a property of an environment kept in a variable.
func ofEnvObject(f patternkit.JsFlat, start int) bool {
	return jsEnvOwner.MatchString(f.Code[max(0, start-ownerRoom):start])
}

// testHelper reports a module that only tests use: it stands with them, or the
// test names it and it is no part of the code under test by its name.
func testHelper(importer jsModule, module *core.FileContext) bool {
	return patternkit.TestSourceFile(module) || jsHelperName.MatchString(filepath.Base(module.Path)) && jsHelperUser.MatchString(importer.path)
}

// onlyTypes reports an import of nothing but types, which the compiler drops:
// each name says so or is an interface or a type of the module.
func onlyTypes(clause string, module patternkit.JsFlat) bool {
	_, names, ok := strings.Cut(clause, "{")
	if !ok || strings.TrimSpace(clause[:len(clause)-len(names)-1]) != "" {
		return false
	}
	for spec := range strings.SplitSeq(strings.TrimSuffix(strings.TrimSpace(names), "}"), ",") {
		words := jsWord.FindAllString(spec, -1)
		if len(words) == 0 || len(words) > 1 && words[0] == "type" {
			continue
		}
		name := regexp.QuoteMeta(words[0])
		if !regexp.MustCompile(`\b(?:interface|type)\s+`+name+`\b`).MatchString(module.Code) || regexp.MustCompile(`\b(?:const|let|var|function|class|enum)\s+`+name+`\b`).MatchString(module.Code) {
			return false
		}
	}
	return true
}
