package deadcode

import (
	"go/ast"
	"go/types"
	"path/filepath"
	"strconv"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/helpers"
)

// testMentions answers "does a Go file outside the typed load in this
// package's directory mention this name". Test packages are not part of the
// typed load (packages.Load runs with Tests:false), so a white-box test
// reading an internal field or symbol is invisible to typed analysis; this
// scan keeps such members from being reported as dead.
// Parsed files contribute identifiers from their syntax trees, so strings and
// comments cannot keep dead code alive. Files without an AST use a coarse word
// scan: an extra mention only hides a finding, while a missed mention reports
// live code as dead.
type testMentions struct {
	// identifiers mentioned in the scanned files, keyed by directory and
	// package name. Counts let test-function declarations exclude themselves.
	names    map[mentionPackage]map[string]int
	fallback map[mentionPackage]map[string]bool
	// names written where a field goes: x.Name outside a package selector,
	// and Name: in a composite literal
	fieldNames map[mentionPackage]map[string]bool
	// field names written by test files, indexed by imported package path.
	importedFieldNames map[string][]map[string]bool
	// package-level variables of the scanned files, and the typed scopes of
	// module packages by directory and by import path: a selector on such a
	// name reads a value, not a package.
	packageVars   map[mentionPackage]map[string]bool
	typedScopes   map[mentionPackage]*types.Scope
	packageScopes map[string]*types.Scope
	seen          map[string]bool
}

type mentionPackage struct {
	dir         string
	packageName string
}

type mentionsKey struct{}

// projectMentions is the name scan of every Go file outside the typed load —
// tests, build-excluded files, and package files the configuration excluded
// from analysis — built once per project and shared by the dead-code rules.
func projectMentions(ctx *core.GoProjectContext) (*testMentions, error) {
	return core.Shared(ctx, mentionsKey{}, func() (*testMentions, error) {
		mentions := newUntypedMentions(ctx)
		for _, pkg := range ctx.Packages {
			if pkg == nil || pkg.Package == nil {
				continue
			}
			if err := mentions.addUnloadedPackageFiles(pkg); err != nil {
				return nil, err
			}
		}
		return mentions, nil
	})
}

// newUntypedMentions scans every Go file the typed load leaves out: test
// files, and files the build excludes on this platform (foo_windows.go, a
// build tag). Such a file can still use a package's symbols; the scan reads
// the text, so a file that does not even parse (a template behind
// //go:build ignore) costs nothing but a few spurious words.
func newUntypedMentions(ctx *core.GoProjectContext) *testMentions {
	typed := make(map[*core.FileContext]bool)
	for _, pkg := range ctx.Packages {
		if pkg == nil {
			continue
		}
		for _, fileCtx := range pkg.Files {
			typed[fileCtx] = true
		}
	}
	mentions := &testMentions{
		names:              make(map[mentionPackage]map[string]int),
		fallback:           make(map[mentionPackage]map[string]bool),
		fieldNames:         make(map[mentionPackage]map[string]bool),
		importedFieldNames: make(map[string][]map[string]bool),
		packageVars:        make(map[mentionPackage]map[string]bool),
		typedScopes:        make(map[mentionPackage]*types.Scope),
		packageScopes:      make(map[string]*types.Scope),
		seen:               make(map[string]bool),
	}
	packagesByDir := make(map[string]map[string]bool)
	for _, pkg := range ctx.Packages {
		if pkg == nil || pkg.Package == nil || len(pkg.Package.GoFiles) == 0 {
			continue
		}
		scope := pkg.Package.Types.Scope()
		mentions.packageScopes[pkg.Package.PkgPath] = scope
		dir := filepath.Dir(pkg.Package.GoFiles[0])
		mentions.typedScopes[mentionPackage{dir: dir, packageName: pkg.Package.Name}] = scope
		if packagesByDir[dir] == nil {
			packagesByDir[dir] = make(map[string]bool)
		}
		packagesByDir[dir][pkg.Package.Name] = true
	}
	var scanned []*core.FileContext
	for _, fileCtx := range ctx.Files {
		if fileCtx == nil || !fileCtx.IsGoFile() || (typed[fileCtx] && !fileCtx.IsTestFile()) {
			continue
		}
		scanned = append(scanned, fileCtx)
		if fileCtx.GoAST != nil {
			mentions.declarePackageVars(fileCtx)
		}
	}
	for _, fileCtx := range scanned {
		if fileCtx.GoAST == nil && fileCtx.GoPackage == "" {
			if packageNames := packagesByDir[filepath.Dir(fileCtx.Path)]; len(packageNames) > 0 {
				for packageName := range packageNames {
					mentions.add(fileCtx, packageName)
				}
				continue
			}
		}
		mentions.add(fileCtx, fileCtx.GoPackage)
	}
	return mentions
}

// declarePackageVars records the package-level variables a scanned file
// declares: another file of its package may select a field through them.
func (m *testMentions) declarePackageVars(fileCtx *core.FileContext) {
	key := packageKey(fileCtx)
	vars := m.packageVars[key]
	if vars == nil {
		vars = make(map[string]bool)
		m.packageVars[key] = vars
	}
	for _, decl := range fileCtx.GoAST.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range gen.Specs {
			value, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for _, name := range value.Names {
				vars[name.Name] = true
			}
		}
	}
}

// add records identifiers from the AST, or words when parsing failed.
func (m *testMentions) add(fileCtx *core.FileContext, packageName string) {
	if fileCtx.GoAST != nil {
		packageName = fileCtx.GoAST.Name.Name
	}
	key := mentionPackage{dir: filepath.Dir(fileCtx.Path), packageName: packageName}
	m.seen[fileCtx.Path] = true
	set := m.names[key]
	if set == nil {
		set = make(map[string]int)
		m.names[key] = set
	}
	if fileCtx.GoAST == nil {
		fallback := m.fallback[key]
		if fallback == nil {
			fallback = make(map[string]bool)
			m.fallback[key] = fallback
		}
		collectIdentifierWords(string(fileCtx.Content), fallback)
		return
	}
	fields := m.fieldNames[key]
	if fields == nil {
		fields = make(map[string]bool)
		m.fieldNames[key] = fields
	}
	fileFields := make(map[string]bool)
	walker := &mentionWalker{names: set, fields: fields, fileFields: fileFields, values: m.fileValues(fileCtx, key)}
	ast.Walk(&scopedWalker{walker: walker}, fileCtx.GoAST)
	if fileCtx.IsTestFile() {
		for _, importPath := range fileCtx.GoImports {
			if _, ok := m.packageScopes[importPath]; !ok {
				continue
			}
			m.importedFieldNames[importPath] = append(m.importedFieldNames[importPath], fileFields)
		}
	}
}

// fileValues lists where a file's package-level values come from: the
// variables of its own package (scanned files and the typed package of the
// same directory and name) and the members of module packages it dot-imports.
func (m *testMentions) fileValues(fileCtx *core.FileContext, key mentionPackage) fileValues {
	level := fileValues{vars: m.packageVars[key]}
	if scope := m.typedScopes[key]; scope != nil {
		level.scopes = append(level.scopes, scope)
	}
	for _, spec := range fileCtx.GoAST.Imports {
		if spec.Name == nil || spec.Name.Name != "." {
			continue
		}
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil { //nolint:silent-error-handling // A literal the scanner rejected names no package: such a file does not compile.
			continue
		}
		if scope := m.packageScopes[importPath]; scope != nil {
			level.scopes = append(level.scopes, scope)
		}
	}
	return level
}

// mentionedAsField reports whether a scanned file in the declaration's
// directory writes the name where a field goes. An embedded field is named
// after its type, and a test that only names the type (a fake, an interface
// assertion) does not reach the field. A file without an AST counts any
// mention, as mentioned does.
func (m *testMentions) mentionedAsField(declCtx *core.FileContext, name string) bool {
	dir := filepath.Dir(declCtx.Path)
	for key, set := range m.fieldNames {
		if key.dir == dir && set[name] {
			return true
		}
	}
	for key, set := range m.fallback {
		if key.dir == dir && set[name] {
			return true
		}
	}
	return false
}

// mentioned reports whether a scanned file in the declaration's directory
// uses the identifier. Fields and ordinary package members can be read by an
// external test package in that directory, so their mentions are not split by
// package name. Test helper functions use functionUsed, which must stay within
// their own package.
func (m *testMentions) mentioned(declCtx *core.FileContext, name string) bool {
	dir := filepath.Dir(declCtx.Path)
	for key, set := range m.names {
		if key.dir == dir && set[name] > 0 {
			return true
		}
	}
	for key, set := range m.fallback {
		if key.dir == dir && set[name] {
			return true
		}
	}
	return false
}

// mentionedInImportedTest reports whether a test file that imports packagePath
// writes the exported field name. The file's AST and imports were collected in
// the shared project scan, so this lookup does not parse source again.
func (m *testMentions) mentionedInImportedTest(packagePath, name string) bool {
	for _, fields := range m.importedFieldNames[packagePath] {
		if fields[name] {
			return true
		}
	}
	return false
}

// functionUsed reports whether another identifier in this package mentions
// the test helper. Its own declaration is the one identifier excluded.
func (m *testMentions) functionUsed(fileCtx *core.FileContext, name string) bool {
	key := packageKey(fileCtx)
	return m.names[key][name] > 1 || m.fallback[key][name]
}

func packageKey(fileCtx *core.FileContext) mentionPackage {
	packageName := fileCtx.GoPackage
	if fileCtx.GoAST != nil {
		packageName = fileCtx.GoAST.Name.Name
	}
	return mentionPackage{dir: filepath.Dir(fileCtx.Path), packageName: packageName}
}

// mentionedAnywhere reports whether any scanned file of the project uses the
// identifier: an exported member is reachable from tests of other packages
// (a test helper's counter asserted by the package it fakes for).
func (m *testMentions) mentionedAnywhere(name string) bool {
	for _, set := range m.names {
		if set[name] > 0 {
			return true
		}
	}
	for _, set := range m.fallback {
		if set[name] {
			return true
		}
	}
	return false
}

// collectIdentifierWords splits source text into identifier-shaped words for
// files without an AST. These conservative fallback matches can over-match;
// strings and comments in parsed files are intentionally ignored because
// neither is a code reference.
func collectIdentifierWords(content string, into map[string]bool) {
	start := -1
	for i := 0; i <= len(content); i++ {
		isWord := i < len(content) && helpers.IsIdentifierChar(content[i])
		switch {
		case isWord && start < 0:
			start = i
		case !isWord && start >= 0:
			into[content[start:i]] = true
			start = -1
		}
	}
}
