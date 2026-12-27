package duplication

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/helpers"
)

// minimumDuplicateTestFuncNodes keeps out the helpers of a line or two every
// package of tests writes for itself (a parsed date, a decimal, a JSON body):
// a shared package for them costs more than the copies.
const minimumDuplicateTestFuncNodes = 50

// testFuncCopy is a helper of a test file with its normalized text as the key
// of its copies.
type testFuncCopy struct {
	file *core.FileContext
	decl *ast.FuncDecl
	key  string
}

// testCopies reports the helpers of test files copied between the packages of
// one module: the same signature and body under any names, whatever the text of
// the failure messages. The first copy, by file, is the one the others name. A
// helper over a name of its own package is not a copy: the name means another
// thing in every package.
func (r *DuplicateFuncAcrossPackagesRule) testCopies(ctx *core.GoProjectContext) []*core.Violation {
	names := importedPackageNames(ctx)
	declared := packageDeclarations(ctx)
	modules := make(map[string]string)
	byKey := make(map[string][]testFuncCopy)
	for _, file := range ctx.Files {
		if file == nil || file.GoAST == nil || !strings.HasSuffix(file.Path, "_test.go") || file.IsGenerated() ||
			strings.Contains("/"+filepath.ToSlash(file.RelPath), "/testdata/") {
			continue
		}
		module := nearestModuleDir(filepath.Dir(file.Path), modules)
		for _, copied := range testFuncCopies(file, names, declared[packageOf(file)]) {
			key := module + "\x00" + copied.key
			byKey[key] = append(byKey[key], copied)
		}
	}
	var violations []*core.Violation
	for _, key := range slices.Sorted(maps.Keys(byKey)) {
		copies := byKey[key]
		slices.SortFunc(copies, func(a, b testFuncCopy) int { return strings.Compare(a.file.RelPath, b.file.RelPath) })
		original := copies[0]
		for _, copied := range copies[1:] {
			if filepath.Dir(copied.file.Path) == filepath.Dir(original.file.Path) || ctx.HasReportScope() && !ctx.IsReportFile(copied.file) {
				continue
			}
			line := copied.file.LineFor(copied.decl)
			if copied.file.IsSuppressed(line, r.Name()) {
				continue
			}
			v := r.CreateViolation(copied.file.RelPath, line, fmt.Sprintf(
				"Test helper %s duplicates %s of %s — move it into a package for tests both can import",
				copied.decl.Name.Name, original.decl.Name.Name, filepath.ToSlash(original.file.RelPath)))
			v.WithCode(strings.TrimSpace(copied.file.GetLine(line)))
			v.WithSuggestion("Move the helper into a package for tests (internal/testutil) and call it from both")
			violations = append(violations, v)
		}
	}
	return violations
}

// testFuncCopies returns the helpers of a test file large enough to share that
// use no name of their own package, one of declared.
func testFuncCopies(file *core.FileContext, names map[string]string, declared map[string]bool) []testFuncCopy {
	var candidates []*ast.FuncDecl
	for _, decl := range file.GoAST.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if ok && fd.Recv == nil && fd.Body != nil && !testRunnerFunc.MatchString(fd.Name.Name) &&
			countNodes(fd.Body) >= minimumDuplicateTestFuncNodes {
			candidates = append(candidates, fd)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	info := typeTestFuncs(file, candidates, names)
	dotted := slices.ContainsFunc(file.GoAST.Imports, func(spec *ast.ImportSpec) bool { return spec.Name != nil && spec.Name.Name == "." })
	var copies []testFuncCopy
	for _, fd := range candidates {
		if usesOwnPackage(fd, info, declared, dotted) {
			continue
		}
		normalizer := newFunctionBlockNormalizer(info, fd)
		normalizer.testVars = testingParams(fd, info)
		normalizer.walk(fd.Type)
		normalizer.walk(fd.Body)
		if normalizer.nodes >= minimumDuplicateTestFuncNodes {
			copies = append(copies, testFuncCopy{file: file, decl: fd, key: normalizer.b.String()})
		}
	}
	return copies
}

// testRunnerFunc matches the functions Go calls by itself, which every package
// has its own of.
var testRunnerFunc = regexp.MustCompile(`^((Test|Benchmark|Fuzz|Example)($|[^a-z])|init$)`)

// goPackage names a package of the sources: the tests of a directory may be in
// a package of their own.
type goPackage struct{ dir, name string }

func packageOf(file *core.FileContext) goPackage {
	return goPackage{filepath.Dir(file.Path), file.GoAST.Name.Name}
}

// packageDeclarations returns the names each package declares, its test files
// included.
func packageDeclarations(ctx *core.GoProjectContext) map[goPackage]map[string]bool {
	declared := make(map[goPackage]map[string]bool)
	for _, file := range ctx.Files {
		if file == nil || file.GoAST == nil {
			continue
		}
		names := declared[packageOf(file)]
		if names == nil {
			names = make(map[string]bool)
			declared[packageOf(file)] = names
		}
		for _, decl := range file.GoAST.Decls {
			for _, id := range declaredBy(decl) {
				names[id.Name] = true
			}
		}
	}
	return declared
}

// declaredBy returns the names a declaration adds to its package; a method and
// an import add none.
func declaredBy(decl ast.Decl) []*ast.Ident {
	switch d := decl.(type) {
	case *ast.FuncDecl:
		if d.Recv == nil {
			return []*ast.Ident{d.Name}
		}
	case *ast.GenDecl:
		var ids []*ast.Ident
		for _, spec := range d.Specs {
			switch s := spec.(type) {
			case *ast.TypeSpec:
				ids = append(ids, s.Name)
			case *ast.ValueSpec:
				ids = append(ids, s.Names...)
			}
		}
		return ids
	}
	return nil
}

// testingParams returns the parameters of a function and of the closures in it
// whose type is of package testing: *testing.T, testing.TB.
func testingParams(fd *ast.FuncDecl, info *types.Info) map[types.Object]bool {
	params := make(map[types.Object]bool)
	ast.Inspect(fd, func(node ast.Node) bool {
		fn, ok := node.(*ast.FuncType)
		if !ok {
			return true
		}
		for _, field := range fn.Params.List {
			typ := field.Type
			if star, ok := typ.(*ast.StarExpr); ok {
				typ = star.X
			}
			sel, ok := typ.(*ast.SelectorExpr)
			if !ok {
				continue
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok {
				continue
			}
			if pkg, ok := info.Uses[id].(*types.PkgName); ok && pkg.Imported().Path() == "testing" {
				for _, name := range field.Names {
					params[info.Defs[name]] = true
				}
			}
		}
		return true
	})
	return params
}

// typeTestFuncs resolves the names of the functions of a test file, which the
// project is loaded without: variables and imports by the functions and the
// imports of the file alone. A name of the package, of the file too, stays
// unresolved.
func typeTestFuncs(file *core.FileContext, funcs []*ast.FuncDecl, names map[string]string) *types.Info {
	alone := &ast.File{Package: file.GoAST.Package, Name: file.GoAST.Name, Imports: file.GoAST.Imports}
	for _, decl := range file.GoAST.Decls {
		if gen, ok := decl.(*ast.GenDecl); ok && gen.Tok == token.IMPORT {
			alone.Decls = append(alone.Decls, gen)
		}
	}
	for _, fd := range funcs {
		alone.Decls = append(alone.Decls, fd)
	}
	info := &types.Info{
		Types: make(map[ast.Expr]types.TypeAndValue),
		Defs:  make(map[*ast.Ident]types.Object), Uses: make(map[*ast.Ident]types.Object),
		Implicits: make(map[ast.Node]types.Object), Selections: make(map[*ast.SelectorExpr]*types.Selection),
	}
	config := types.Config{Importer: emptyPackages(names), Error: func(error) {}}
	pkg, _ := config.Check(file.GoAST.Name.Name, file.GoFileSet, []*ast.File{alone}, info) // ignored-error: safe — the packages are empty, so every name of theirs is an error; the names of variables and imports are resolved all the same
	for _, fd := range funcs {
		resolveLiteralKeys(fd, info, pkg.Scope())
	}
	return info
}

// resolveLiteralKeys resolves the keys go/types leaves out: those of a literal
// of an unknown type. The type is imported, so a key in lower case is no field
// of it but a value.
func resolveLiteralKeys(fd *ast.FuncDecl, info *types.Info, scope *types.Scope) {
	ast.Inspect(fd.Body, func(node ast.Node) bool {
		lit, ok := node.(*ast.CompositeLit)
		if !ok || !hasUnknownType(lit, info) {
			return true
		}
		for _, elt := range lit.Elts {
			pair, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			if key, ok := pair.Key.(*ast.Ident); ok && !key.IsExported() {
				if _, obj := scope.Innermost(key.Pos()).LookupParent(key.Name, key.Pos()); obj != nil {
					info.Uses[key] = obj
				}
			}
		}
		return true
	})
}

func hasUnknownType(lit *ast.CompositeLit, info *types.Info) bool {
	known := info.TypeOf(lit)
	return known == nil || known.Underlying() == types.Typ[types.Invalid]
}

// emptyPackages imports every path as a package without declarations, by the
// name it is known to have.
type emptyPackages map[string]string

func (p emptyPackages) Import(importPath string) (*types.Package, error) {
	name := p[importPath]
	if name == "" {
		name = assumedPackageName(importPath)
	}
	pkg := types.NewPackage(importPath, name)
	pkg.MarkComplete()
	return pkg, nil
}

// assumedPackageName is the name a package that only tests import most likely
// has: the end of its path without the version.
func assumedPackageName(importPath string) string {
	return path.Base(helpers.WithoutMajorVersion(importPath))
}

// importedPackageNames returns the names of the packages the project loaded and
// of their imports, by path.
func importedPackageNames(ctx *core.GoProjectContext) map[string]string {
	names := make(map[string]string)
	for _, pkg := range ctx.Packages {
		names[pkg.Package.PkgPath] = pkg.Package.Name
		for importPath, imported := range pkg.Package.Imports {
			names[importPath] = imported.Name
		}
	}
	return names
}

// usesOwnPackage reports a function that names something outside itself, its
// imports and the language. The name of a field or a method after a dot and a
// field key of a literal have no object either and are compared as written. A
// literal of an imported type is a struct or a map, unknown which: its
// key is a field unless the package declares the name or the file is dotted, it
// takes the names of an import as its own.
func usesOwnPackage(fd *ast.FuncDecl, info *types.Info, declared map[string]bool, dotted bool) bool {
	members := make(map[*ast.Ident]bool)
	own := false
	for _, root := range []ast.Node{fd.Type, fd.Body} {
		ast.Inspect(root, func(node ast.Node) bool {
			switch x := node.(type) {
			case *ast.SelectorExpr:
				members[x.Sel] = true
			case *ast.CompositeLit:
				unknown := hasUnknownType(x, info)
				for _, elt := range x.Elts {
					if pair, ok := elt.(*ast.KeyValueExpr); ok {
						if key, ok := pair.Key.(*ast.Ident); ok && unknown && !dotted && !declared[key.Name] {
							members[key] = true
						}
					}
				}
			case *ast.Ident:
				if x.Name == "_" || members[x] {
					return true
				}
				obj, defined := info.Defs[x]
				if used := info.Uses[x]; used != nil {
					obj = used
				}
				if obj == nil && !defined || obj != nil && helpers.IsPackageLevel(obj) {
					own = true
				}
			}
			return !own
		})
	}
	return own
}
