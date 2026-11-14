package shellrules

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/mod/modfile"
)

type rangeFuncDecl struct {
	decl *ast.FuncDecl
	info *types.Info
	pkg  *signalPackage
}

// rangePackages are the packages whose syntax the analysis can enter: this
// one first, then every package of the run.
func (p *signalPackage) rangePackages() []*signalPackage {
	if p.project == nil {
		return []*signalPackage{p}
	}
	return append([]*signalPackage{p}, p.project.packages...)
}

// rangeFunc finds the declaration of fn in a package of the run, with the
// types that package was checked with.
func (p *signalPackage) rangeFunc(fn *types.Func) (rangeFuncDecl, bool) {
	fn = fn.Origin()
	if fn.Pkg() == nil {
		return rangeFuncDecl{}, false
	}
	for _, candidate := range p.rangePackages() {
		if candidate.info == nil || candidate.path != fn.Pkg().Path() {
			continue
		}
		if decl := candidate.rangeFuncDecls()[fn]; decl != nil {
			return rangeFuncDecl{decl: decl, info: candidate.info, pkg: candidate}, true
		}
	}
	return rangeFuncDecl{}, false
}

func (p *signalPackage) rangeFuncDecls() map[*types.Func]*ast.FuncDecl {
	p.rangeOnce.Do(func() {
		p.rangeDecls = make(map[*types.Func]*ast.FuncDecl)
		for _, file := range p.files {
			for _, decl := range file.Decls {
				function, ok := decl.(*ast.FuncDecl)
				if !ok {
					continue
				}
				if fn, ok := p.info.Defs[function.Name].(*types.Func); ok {
					p.rangeDecls[fn] = function
				}
			}
		}
	})
	return p.rangeDecls
}

// interfaceImpls lists the methods a call of an interface method may reach:
// the interface is declared in the run and names one of its package's types,
// so only a type of a package that imports it can implement it, and the
// implementations come from the types of the run's packages.
func (s *rangeScope) interfaceImpls(fn *types.Func) ([]*types.Func, bool) {
	recv := fn.Signature().Recv()
	if recv == nil {
		return nil, false
	}
	iface, ok := recv.Type().Underlying().(*types.Interface)
	named, isNamed := types.Unalias(recv.Type()).(*types.Named)
	if !ok || !isNamed || named.Obj().Pkg() == nil || !rangeSealedInterface(named, iface) {
		return nil, false
	}
	if !s.loadedPackage(named.Obj().Pkg().Path()) {
		return nil, false
	}
	if impls, ok := s.a.impls[fn]; ok {
		return impls, true
	}
	seen := make(map[*types.Func]bool)
	var impls []*types.Func
	for _, pkg := range s.pkg.rangePackages() {
		if pkg.info == nil || s.a.linked != nil && !s.a.linked[pkg.path] {
			continue
		}
		for _, obj := range pkg.info.Defs {
			if impl := rangeImplementation(obj, iface, fn); impl != nil && !seen[impl] {
				seen[impl] = true
				impls = append(impls, impl)
			}
		}
	}
	// Defs is a map: order the implementations by declaration.
	sort.Slice(impls, func(i, j int) bool { return impls[i].Pos() < impls[j].Pos() })
	s.a.impls[fn] = impls
	return impls, true
}

func (s *rangeScope) loadedPackage(path string) bool {
	for _, pkg := range s.pkg.rangePackages() {
		if pkg.path == path && pkg.info != nil {
			return true
		}
	}
	return false
}

func rangeImplementation(obj types.Object, iface *types.Interface, fn *types.Func) *types.Func {
	name, ok := obj.(*types.TypeName)
	if !ok || name.IsAlias() || types.IsInterface(name.Type()) {
		return nil
	}
	for _, t := range []types.Type{name.Type(), types.NewPointer(name.Type())} {
		if !types.Implements(t, iface) {
			continue
		}
		selection := types.NewMethodSet(t).Lookup(fn.Pkg(), fn.Name())
		if selection == nil {
			return nil
		}
		impl, _ := selection.Obj().(*types.Func)
		return impl
	}
	return nil
}

// rangeSealedInterface reports an interface a method of which names a type
// of the interface's own package: a package that does not import it cannot
// implement it.
func rangeSealedInterface(named *types.Named, iface *types.Interface) bool {
	pkg := named.Obj().Pkg()
	for method := range iface.Methods() {
		signature := method.Signature()
		for _, tuple := range []*types.Tuple{signature.Params(), signature.Results()} {
			for v := range tuple.Variables() {
				if rangeNamesPackage(v.Type(), pkg) {
					return true
				}
			}
		}
	}
	return false
}

func rangeNamesPackage(t types.Type, pkg *types.Package) bool {
	for {
		switch u := types.Unalias(t).(type) {
		case *types.Pointer:
			t = u.Elem()
		case *types.Slice:
			t = u.Elem()
		case *types.Named:
			return u.Obj().Pkg() == pkg
		default:
			return false
		}
	}
}

// rangeParserPackages read shell text and return its structure; they are
// entered only while their source, and the source of every package they
// import outside the standard library, imports nothing that can start a
// process (rangeExecImports). akit shellcmd parses with mvdan.cc/sh syntax
// and expands with expand.Format and no runner.
var rangeParserPackages = map[string]bool{
	"github.com/aiseeq/akit/shellcmd": true,
}

// rangeParserDeps are packages of another module a parser package may import
// without their source being checked: mvdan.cc/sh syntax and expand read and
// expand text, though their own imports include os and syscall.
var rangeParserDeps = map[string]bool{
	"mvdan.cc/sh/v3/syntax": true,
	"mvdan.cc/sh/v3/expand": true,
}

var rangeExecImports = map[string]bool{
	"os": true, "os/exec": true, "syscall": true, "plugin": true, "unsafe": true, "C": true,
	"golang.org/x/sys/unix": true, "golang.org/x/sys/windows": true,
	"mvdan.cc/sh/v3/interp": true,
}

func (s *rangeScope) parserCall(call *ast.CallExpr) bool {
	fn := rangeCallFunc(call, s.info)
	if fn == nil || fn.Pkg() == nil || !rangeParserPackages[fn.Pkg().Path()] || s.a.fset == nil {
		return false
	}
	path := fn.Pkg().Path()
	inert, ok := s.a.inert[path]
	if !ok {
		var err error
		// A source that cannot be read is not inert.
		inert, err = s.inertPackage(fn.Pkg())
		inert = inert && err == nil
		s.a.inert[path] = inert
	}
	return inert
}

// inertPackage walks the source of root and of the packages it imports
// outside the standard library and rangeParserDeps: none may import
// rangeExecImports. An import whose source cannot be found is not inert.
func (s *rangeScope) inertPackage(root *types.Package) (bool, error) {
	dir, ok := s.packageDir(root)
	if !ok {
		return false, nil
	}
	known := rangeImportClosure(root)
	seen := map[string]bool{root.Path(): true}
	queue := []string{dir}
	for len(queue) > 0 {
		dir := queue[0]
		queue = queue[1:]
		imports, err := rangeSourceImports(dir)
		if err != nil {
			return false, err
		}
		for _, path := range imports {
			if rangeExecImports[path] {
				return false, nil
			}
			if rangeParserDeps[path] || seen[path] {
				continue
			}
			std, err := rangeStdPackage(path)
			if err != nil {
				return false, err
			}
			if std {
				continue
			}
			depDir, ok := s.importDir(path, known, dir)
			if !ok {
				return false, nil
			}
			seen[path] = true
			queue = append(queue, depDir)
		}
	}
	return true, nil
}

// importDir finds the source of an import of the package in dir: from the
// types the checker loaded, or inside the module dir belongs to.
func (s *rangeScope) importDir(path string, known map[string]*types.Package, dir string) (string, bool) {
	if dep := known[path]; dep != nil {
		if depDir, ok := s.packageDir(dep); ok {
			return depDir, true
		}
	}
	module, root, ok := rangeModuleOf(dir)
	if !ok || !strings.HasPrefix(path, module+"/") {
		return "", false
	}
	return filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(path, module+"/"))), true
}

// rangeModuleOf is the module path and root directory of the go.mod that
// encloses dir.
func rangeModuleOf(dir string) (string, string, bool) {
	for {
		data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if err == nil {
			module := modfile.ModulePath(data)
			return module, dir, module != ""
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", "", false
		}
		dir = parent
	}
}

// rangeImportClosure indexes the packages root imports, directly or not, by
// path, as the type checker saw them.
func rangeImportClosure(root *types.Package) map[string]*types.Package {
	known := make(map[string]*types.Package)
	queue := []*types.Package{root}
	for len(queue) > 0 {
		pkg := queue[0]
		queue = queue[1:]
		if known[pkg.Path()] != nil {
			continue
		}
		known[pkg.Path()] = pkg
		queue = append(queue, pkg.Imports()...)
	}
	return known
}

// packageDir is the directory of the source a package's objects were
// declared in.
func (s *rangeScope) packageDir(pkg *types.Package) (string, bool) {
	for _, name := range pkg.Scope().Names() {
		obj := pkg.Scope().Lookup(name)
		if obj == nil || !obj.Pos().IsValid() {
			continue
		}
		if file := s.a.fset.File(obj.Pos()); file != nil {
			return filepath.Dir(file.Name()), true
		}
	}
	return "", false
}

// rangeStdPackage reports an import path the standard library of the
// installed Go provides: a directory of Go files under GOROOT/src. The go
// command resolves such a path there before any module.
func rangeStdPackage(path string) (bool, error) {
	first, _, _ := strings.Cut(path, "/")
	if strings.Contains(first, ".") || path == "cmd" || strings.HasPrefix(path, "cmd/") {
		return false, nil
	}
	goroot, err := rangeGoRoot()
	if err != nil {
		return false, err
	}
	entries, err := os.ReadDir(filepath.Join(goroot, "src", filepath.FromSlash(path)))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read standard library directory of %s: %w", path, err)
	}
	return slices.ContainsFunc(entries, func(entry os.DirEntry) bool {
		return !entry.IsDir() && strings.HasSuffix(entry.Name(), ".go")
	}), nil
}

var rangeGoRoot = sync.OnceValues(func() (string, error) {
	if goroot := os.Getenv("GOROOT"); goroot != "" {
		return goroot, nil
	}
	out, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return "", fmt.Errorf("go env GOROOT: %w", err)
	}
	goroot := strings.TrimSpace(string(out))
	if goroot == "" {
		return "", errors.New("go env GOROOT is empty")
	}
	return goroot, nil
})

// rangeSourceImports lists the imports of a package directory's Go files,
// tests aside. A directory without Go files is an error.
func rangeSourceImports(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read package directory: %w", err)
	}
	var imports []string
	found := false
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, name), nil, parser.ImportsOnly)
		if err != nil {
			return nil, fmt.Errorf("parse imports of %s: %w", name, err)
		}
		for _, spec := range file.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return nil, fmt.Errorf("import path in %s: %w", name, err)
			}
			imports = append(imports, path)
		}
		found = true
	}
	if !found {
		return nil, fmt.Errorf("no Go files in %s", dir)
	}
	return imports, nil
}

// rangeRootPackage is the package the files of pkg declare, or nil.
func rangeRootPackage(info *types.Info, pkg *signalPackage) *types.Package {
	if pkg == nil {
		return nil
	}
	for _, file := range pkg.files {
		for _, decl := range file.Decls {
			function, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			if obj := info.Defs[function.Name]; obj != nil && obj.Pkg() != nil {
				return obj.Pkg()
			}
		}
	}
	return nil
}

// rangeLinkedPackages is the import closure of root, or nil without one.
func rangeLinkedPackages(root *types.Package) map[string]bool {
	if root == nil {
		return nil
	}
	linked := make(map[string]bool)
	queue := []*types.Package{root}
	for len(queue) > 0 {
		pkg := queue[0]
		queue = queue[1:]
		if linked[pkg.Path()] {
			continue
		}
		linked[pkg.Path()] = true
		queue = append(queue, pkg.Imports()...)
	}
	return linked
}
