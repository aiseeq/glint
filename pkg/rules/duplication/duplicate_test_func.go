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
	modules := make(map[string]string)
	byKey := make(map[string][]testFuncCopy)
	for _, file := range ctx.Files {
		if file == nil || file.GoAST == nil || !strings.HasSuffix(file.Path, "_test.go") || file.IsGenerated() ||
			strings.Contains("/"+filepath.ToSlash(file.RelPath), "/testdata/") {
			continue
		}
		module := nearestModuleDir(filepath.Dir(file.Path), modules)
		for _, copied := range testFuncCopies(file, names) {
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
// use no name of their own package.
func testFuncCopies(file *core.FileContext, names map[string]string) []testFuncCopy {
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
	var copies []testFuncCopy
	for _, fd := range candidates {
		if usesOwnPackage(fd, info) {
			continue
		}
		normalizer := newFunctionBlockNormalizer(info, fd)
		normalizer.failureCalls = true
		normalizer.walk(fd.Type)
		normalizer.walk(fd.Body)
		if normalizer.nodes >= minimumDuplicateTestFuncNodes {
			copies = append(copies, testFuncCopy{file: file, decl: fd, key: normalizer.b.String()})
		}
	}
	return copies
}

// testRunnerFunc matches the functions go test calls by name, which every
// package has its own of.
var testRunnerFunc = regexp.MustCompile(`^(Test|Benchmark|Fuzz|Example)($|[^a-z])`)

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
		Defs: make(map[*ast.Ident]types.Object), Uses: make(map[*ast.Ident]types.Object),
		Implicits: make(map[ast.Node]types.Object), Selections: make(map[*ast.SelectorExpr]*types.Selection),
	}
	config := types.Config{Importer: emptyPackages(names), Error: func(error) {}}
	_, _ = config.Check(file.GoAST.Name.Name, file.GoFileSet, []*ast.File{alone}, info) // ignored-error: safe — the packages are empty, so every name of theirs is an error; the names of variables and imports are resolved all the same
	return info
}

// emptyPackages imports every path as a package without declarations, by the
// name it is known to have.
type emptyPackages map[string]string

func (p emptyPackages) Import(importPath string) (*types.Package, error) {
	name := p[importPath]
	if name == "" {
		name = path.Base(importPath)
	}
	pkg := types.NewPackage(importPath, name)
	pkg.MarkComplete()
	return pkg, nil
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
// field key of a literal have no object either and are compared as written.
func usesOwnPackage(fd *ast.FuncDecl, info *types.Info) bool {
	members := make(map[*ast.Ident]bool)
	own := false
	for _, root := range []ast.Node{fd.Type, fd.Body} {
		ast.Inspect(root, func(node ast.Node) bool {
			switch x := node.(type) {
			case *ast.SelectorExpr:
				members[x.Sel] = true
			case *ast.CompositeLit:
				switch x.Type.(type) {
				case *ast.MapType, *ast.ArrayType:
					return true
				}
				for _, elt := range x.Elts {
					if pair, ok := elt.(*ast.KeyValueExpr); ok {
						if key, ok := pair.Key.(*ast.Ident); ok {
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
