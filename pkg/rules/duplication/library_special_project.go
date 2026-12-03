package duplication

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"golang.org/x/tools/go/packages"
)

// specProject is the project of the function compared; pkg is its package.
type specProject struct {
	ctx *core.GoProjectContext
	pkg *packages.Package
}

// steady reports a package variable that has one value while a function runs:
// an error of the project or the standard library that nothing
// in the project writes, its tests included, or another variable of the package
// that nothing in the project writes.
func (p *specProject) steady(v *types.Var) bool {
	written, err := p.written()
	if err != nil || written[packageVarKey(v)] {
		return false
	}
	if isErrorType(v.Type()) {
		return p.steadyError(v)
	}
	return p.pkg != nil && p.pkg.Types == v.Pkg() && !namedInUnreadFile(p.pkg, v.Name())
}

func (p *specProject) steadyError(v *types.Var) bool {
	ours := func(pkg *core.GoPackageContext) bool { return pkg.Package.PkgPath == v.Pkg().Path() }
	if !slices.ContainsFunc(p.ctx.Packages, ours) {
		first, _, _ := strings.Cut(v.Pkg().Path(), "/")
		return !strings.Contains(first, ".")
	}
	names, err := p.writtenUnread()
	return err == nil && !names[v.Name()]
}

type unreadWritesKey struct{}

// writtenUnread holds the names that the Go files the load leaves out, such as
// tests, assign or take the address of.
func (p *specProject) writtenUnread() (map[string]bool, error) {
	return core.SharedLoad(p.ctx, unreadWritesKey{}, func() (map[string]bool, error) {
		names := make(map[string]bool)
		for _, pkg := range p.ctx.Packages {
			files, err := unreadFiles(pkg.Package)
			if err != nil {
				return nil, err
			}
			for _, path := range files {
				file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
				if err != nil {
					return nil, fmt.Errorf("read what %s assigns: %w", path, err)
				}
				addWrittenNames(names, file)
			}
		}
		return names, nil
	})
}

type projectWritesKey struct{}

// written holds the package variables the project writes after their
// declaration or takes the address of.
func (p *specProject) written() (map[string]bool, error) {
	return core.SharedLoad(p.ctx, projectWritesKey{}, func() (map[string]bool, error) {
		out := make(map[string]bool)
		for _, pkg := range p.ctx.Packages {
			scan := writeScan{info: pkg.Package.TypesInfo, written: make(map[types.Object]bool)}
			for _, file := range pkg.Package.Syntax {
				ast.Inspect(file, func(n ast.Node) bool {
					scan.visit(n)
					return true
				})
			}
			for obj := range scan.written {
				if v, ok := obj.(*types.Var); ok && v.Pkg() != nil && v.Parent() == v.Pkg().Scope() {
					out[packageVarKey(v)] = true
				}
			}
		}
		return out, nil
	})
}

func packageVarKey(v *types.Var) string { return v.Pkg().Path() + "." + v.Name() }

func isErrorType(t types.Type) bool {
	return types.Identical(t, types.Universe.Lookup("error").Type())
}

// namedInUnreadFile reports a name that stands in a Go file of the package
// the load leaves out, such as a test, or such a file that cannot be read.
func namedInUnreadFile(pkg *packages.Package, name string) bool {
	files, err := unreadFiles(pkg)
	return err != nil || slices.ContainsFunc(files, func(path string) bool {
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		return err != nil || helpers.IdentIn(name, file)
	})
}

// addWrittenNames adds the names a file assigns, its own or of a package, or
// takes the address of.
func addWrittenNames(names map[string]bool, file *ast.File) {
	add := func(e ast.Expr) {
		switch x := ast.Unparen(e).(type) {
		case *ast.Ident:
			names[x.Name] = true
		case *ast.SelectorExpr:
			names[x.Sel.Name] = true
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range x.Lhs {
				add(lhs)
			}
		case *ast.RangeStmt:
			add(x.Key)
			add(x.Value)
		case *ast.UnaryExpr:
			if x.Op == token.AND {
				add(x.X)
			}
		}
		return true
	})
}

// unreadFiles lists the Go files of the package the load leaves out.
func unreadFiles(pkg *packages.Package) ([]string, error) {
	dir := pkg.Dir
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("list the package directory: %w", err)
	}
	var files []string
	for _, entry := range entries {
		base, path := entry.Name(), filepath.Join(dir, entry.Name())
		if strings.HasSuffix(base, ".go") && !strings.HasPrefix(base, "_") && !strings.HasPrefix(base, ".") && !slices.Contains(pkg.GoFiles, path) {
			files = append(files, path)
		}
	}
	return files, nil
}
