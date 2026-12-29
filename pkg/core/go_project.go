package core

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// GoProjectOptions controls how the typed project is loaded.
type GoProjectOptions struct {
	// RequireSSA builds the SSA program for rules that need it.
	RequireSSA bool
	// TolerateBrokenPackages keeps analysis running when some packages fail to
	// type-check: they are excluded from typed analysis and reported in
	// SkippedPackages instead of aborting the whole load. Needed to analyze a
	// tree that does not compile as a whole - historical commits, generated or
	// git-ignored sources, work in progress.
	TolerateBrokenPackages bool
	// ListPackages loads the packages of a module the way packages.Load does,
	// with the same contract; nil means packages.Load. Tests swap in a loader
	// that type-checks small throwaway modules in process.
	ListPackages func(cfg *packages.Config, patterns ...string) ([]*packages.Package, error)
}

// SkippedPackage describes a package excluded from typed analysis.
type SkippedPackage struct {
	ID      string
	PkgPath string
	Reason  string
}

// GoProjectContext contains the shared typed representation of the initial Go packages.
type GoProjectContext struct {
	ProjectRoot string
	FileSet     *token.FileSet
	Program     *ssa.Program
	Packages    []*GoPackageContext
	Files       []*FileContext
	// SkippedPackages lists packages excluded from typed analysis; always empty
	// unless GoProjectOptions.TolerateBrokenPackages is set.
	SkippedPackages []SkippedPackage
	// TolerateBrokenPackages is GoProjectOptions.TolerateBrokenPackages of the
	// load: a rule that reads sources the load did not, such as test files of
	// the module outside the analyzed files, skips a broken one the same way.
	TolerateBrokenPackages bool
	// GeneratedTSImports holds the names hand-written TypeScript imports from
	// TypeScript generated from Go types (GeneratedTSImports).
	GeneratedTSImports map[string]bool

	multipleModules    bool
	objectPackagesOnce sync.Once
	objectPackages     map[string]*types.Package
	sourcePackages     map[*types.Package]bool
	objectPairs        sync.Map // *types.Package -> func() map[types.Object]types.Object
	filesByPath        map[string]*FileContext
	reportFiles        map[*FileContext]struct{}
	reportFileList     []*FileContext
	reportTypesInfo    map[*FileContext]*types.Info

	// shared holds values built once for this project; loadShared holds
	// values built once for the load behind it, which other roots of the same
	// module see too.
	shared     sharedCache
	loadShared *sharedCache
}

// SourceObject returns the declaration from the project's source package when
// obj came from a separately loaded module. Objects without a source match are
// unchanged. A module may import another version of the package: what it does
// with a declaration counts for the one of the same name in the source, which
// it meets with the next update.
func (ctx *GoProjectContext) SourceObject(obj types.Object) types.Object {
	if ctx == nil || !ctx.multipleModules || obj == nil || obj.Pkg() == nil {
		return obj
	}
	ctx.objectPackagesOnce.Do(func() {
		ctx.objectPackages = make(map[string]*types.Package)
		ctx.sourcePackages = make(map[*types.Package]bool)
		for _, pkg := range ctx.Packages {
			if pkg != nil && pkg.Package != nil && pkg.Package.Types != nil {
				ctx.objectPackages[pkg.Package.Types.Path()] = pkg.Package.Types
				ctx.sourcePackages[pkg.Package.Types] = true
			}
		}
	})
	// An object of the sources is a declaration already, also when two modules
	// of one path below the root (examples, templates) each have the package.
	source := ctx.objectPackages[obj.Pkg().Path()]
	if source == nil || ctx.sourcePackages[obj.Pkg()] {
		return obj
	}
	// Every use of a neighbouring module asks here: the pairs of a package are
	// found once, not searched for each object.
	built, _ := ctx.objectPairs.LoadOrStore(obj.Pkg(), sync.OnceValue(func() map[types.Object]types.Object {
		return pairObjects(obj.Pkg(), source)
	}))
	pairs, ok := built.(func() map[types.Object]types.Object)
	if !ok {
		return obj
	}
	if found, ok := pairs()[obj]; ok {
		return found
	}
	return obj
}

// SourceOf is SourceObject for an object of a known kind: an object is paired
// only with one of its own kind.
func SourceOf[T types.Object](ctx *GoProjectContext, obj T) T {
	if source, ok := ctx.SourceObject(obj).(T); ok {
		return source
	}
	return obj
}

// MultipleModules reports whether the project was loaded in separate module loads.
func (ctx *GoProjectContext) MultipleModules() bool { return ctx != nil && ctx.multipleModules }

// SetReportFiles limits findings from rules that analyze files independently
// to the files selected for this run. Project indexes must still use all files.
func (ctx *GoProjectContext) SetReportFiles(files []*FileContext) {
	ctx.reportFiles = make(map[*FileContext]struct{}, len(files))
	ctx.reportFileList = slices.Clone(files)
	ctx.reportTypesInfo = make(map[*FileContext]*types.Info, len(files))
	for _, file := range files {
		ctx.reportFiles[file] = struct{}{}
	}
	for _, pkg := range ctx.Packages {
		if pkg == nil || pkg.Package == nil {
			continue
		}
		for _, file := range pkg.Files {
			if _, selected := ctx.reportFiles[file]; selected {
				if _, found := ctx.reportTypesInfo[file]; !found {
					ctx.reportTypesInfo[file] = pkg.Package.TypesInfo
				}
			}
		}
	}
}

// ReportFiles returns the files selected for this run; it means something
// only when HasReportScope is true, and an empty selection reports nothing.
func (ctx *GoProjectContext) ReportFiles() []*FileContext {
	return ctx.reportFileList
}

// HasReportScope reports whether this run explicitly selected report files.
func (ctx *GoProjectContext) HasReportScope() bool {
	return ctx != nil && ctx.reportFiles != nil
}

// ReportTypesInfo returns the typed package information for a selected file.
func (ctx *GoProjectContext) ReportTypesInfo(file *FileContext) (*types.Info, bool) {
	info, ok := ctx.reportTypesInfo[file]
	return info, ok
}

// IsReportFile reports whether a file belongs to the current run's report
// scope. An unset scope keeps direct rule runs over the whole project intact.
func (ctx *GoProjectContext) IsReportFile(file *FileContext) bool {
	if ctx.reportFiles == nil {
		return true
	}
	_, ok := ctx.reportFiles[file]
	return ok
}

type sharedCache struct {
	mu      sync.Mutex
	entries map[any]*sharedValue
}

type sharedValue struct {
	once  sync.Once
	value any
	err   error
}

// Shared returns the value build computes for key, building it once per
// project: several rules that need the same project-wide scan share one pass
// instead of each repeating it. key is a comparable value of a type private to
// the caller's package, so packages cannot collide. The value must not be
// modified by its users.
func Shared[T any](ctx *GoProjectContext, key any, build func() (T, error)) (T, error) {
	return sharedGet(&ctx.shared, key, build)
}

// SharedLoad is Shared for a value that depends only on the loaded packages —
// their syntax, types and SSA — never on which files this root analyzes
// (Files, GoPackageContext.Files, ProjectRoot). Several roots of one module
// share one load, so such a value is built once for all of them.
func SharedLoad[T any](ctx *GoProjectContext, key any, build func() (T, error)) (T, error) {
	if ctx.loadShared == nil {
		return sharedGet(&ctx.shared, key, build)
	}
	return sharedGet(ctx.loadShared, key, build)
}

func sharedGet[T any](cache *sharedCache, key any, build func() (T, error)) (T, error) {
	cache.mu.Lock()
	if cache.entries == nil {
		cache.entries = make(map[any]*sharedValue)
	}
	entry, ok := cache.entries[key]
	if !ok {
		entry = &sharedValue{}
		cache.entries[key] = entry
	}
	cache.mu.Unlock()

	entry.once.Do(func() { entry.value, entry.err = build() })
	if entry.err != nil {
		var zero T
		return zero, entry.err
	}
	value, ok := entry.value.(T)
	if !ok {
		var zero T
		return zero, fmt.Errorf("shared project value %v: stored %T, requested %T", key, entry.value, zero)
	}
	return value, nil
}

// GoPackageContext connects a loaded typed package and its optional SSA package
// to the existing file contexts used by file-level rules.
type GoPackageContext struct {
	Package *packages.Package
	SSA     *ssa.Package
	Files   []*FileContext
}

// File resolves an absolute or project-relative path to its existing file context.
func (ctx *GoProjectContext) File(path string) (*FileContext, error) {
	if ctx == nil {
		return nil, errors.New("resolve Go project file: nil project context")
	}
	if path == "" {
		return nil, errors.New("resolve Go project file: empty path")
	}
	fileCtx, ok := ctx.RunFile(path)
	if !ok {
		return nil, fmt.Errorf("resolve Go project file %q: no file context", path)
	}
	return fileCtx, nil
}

// RunFile returns the file context of an absolute or project-relative path
// and whether the run analyzes that file: a rule that looks at every file
// under the root reports only on the ones of the run.
func (ctx *GoProjectContext) RunFile(path string) (*FileContext, bool) {
	if !filepath.IsAbs(path) {
		path = filepath.Join(ctx.ProjectRoot, path)
	}
	fileCtx, ok := ctx.filesByPath[filepath.Clean(path)]
	return fileCtx, ok
}

// FileForPosition maps a position in the shared file set to its file context.
func (ctx *GoProjectContext) FileForPosition(pos token.Pos) (*FileContext, error) {
	if ctx == nil || ctx.FileSet == nil {
		return nil, errors.New("map Go position: project has no file set")
	}
	position := ctx.FileSet.PositionFor(pos, false)
	if !position.IsValid() || position.Filename == "" {
		return nil, fmt.Errorf("map Go position %d: invalid or unknown position", pos)
	}
	fileCtx, err := ctx.File(position.Filename)
	if err != nil {
		return nil, fmt.Errorf("map Go position %s: %w", position, err)
	}
	return fileCtx, nil
}

// FileForObject resolves the file that declares an object to its file in this
// project. Under -trimpath export data names the file of an object of another
// package by a trimmed path — the import path of the package, or
// module@version and the package's path in the module — instead of an
// absolute one. Such a name is resolved through the project package of the
// object, as the go command trimmed it; an object of the standard library or
// of a dependency outside the project resolves to no file. Only the file is
// resolved: a cgo package type-checks files the go command generated, so the
// declaration need not be found in the file, see DeclarationForObject.
func (ctx *GoProjectContext) FileForObject(object types.Object) (*FileContext, error) {
	file, _, err := ctx.fileForObject(object, false)
	return file, err
}

// DeclaredAt resolves the position an object is declared at as the source
// tells it, //line directives applied - the place FileSet.Position names - to
// its project file and line: the file and the line come from one position. A
// directive to a file outside the project, as a grammar the file was
// generated from, resolves to no file. An object of export data is resolved
// as by FileForObject: its position holds no directive.
func (ctx *GoProjectContext) DeclaredAt(object types.Object) (*FileContext, int, error) {
	file, _, err := ctx.fileForObject(object, true)
	if err != nil {
		return nil, 0, err
	}
	return file, ctx.FileSet.PositionFor(object.Pos(), true).Line, nil
}

// DeclarationForObject resolves an object to its project file and to the
// object of the same declaration in the syntax of that file: an object of
// another package comes from export data, its position lies outside the
// parsed files. The declaration of a trimmed position is looked up among the
// package-level objects, fields and methods of the object's package, built
// for each package on first use and shared by the roots of one load. When
// the declaration is not found there - a cgo package was type-checked from
// generated files - an ErrObjectNotInRun error is returned, as for an object
// outside the project.
func (ctx *GoProjectContext) DeclarationForObject(object types.Object) (*FileContext, types.Object, error) {
	file, trimmed, err := ctx.fileForObject(object, false)
	if err != nil {
		return nil, nil, err
	}
	if !trimmed.valid {
		return file, object, nil
	}
	declarations, err := SharedLoad(ctx, packageDeclarationsKey{pkgPath: trimmed.pkgPath}, func() (map[declarationLine][]types.Object, error) {
		return indexPackageDeclarations(ctx.FileSet, trimmed.packages), nil
	})
	if err != nil {
		return nil, nil, err
	}
	position := ctx.FileSet.PositionFor(object.Pos(), false)
	shape := declarationShape(object)
	// Export data keeps no column: of namesakes of one shape on one line the
	// first is taken.
	for _, candidate := range declarations[declarationLine{filename: trimmed.filename, line: position.Line, name: object.Name()}] {
		if declarationShape(candidate) == shape {
			return file, candidate, nil
		}
	}
	return nil, nil, fmt.Errorf("map Go object %s.%s at %s: no declaration at that source position: %w", trimmed.pkgPath, object.Name(), position, ErrObjectNotInRun)
}

// ErrObjectNotInRun marks an object declared in no file of this run: outside
// the project (the standard library, a dependency, a package the load does not
// hold, an object without a position, a //line directive to a file elsewhere)
// or in a project file the run does not analyze; or a declaration the syntax
// of the run lacks, as a cgo package type-checked from generated files. A
// rule skips such an object; other errors are failures.
var ErrObjectNotInRun = errors.New("the object is declared in no file of this run")

// trimmedObject is an object whose position export data gave under -trimpath:
// the project packages of its package path and its file.
type trimmedObject struct {
	valid    bool
	pkgPath  string
	packages []*packages.Package
	filename string
}

// fileForObject resolves the file of the position of an object, with //line
// directives applied when adjusted is set.
func (ctx *GoProjectContext) fileForObject(object types.Object, adjusted bool) (*FileContext, trimmedObject, error) {
	if ctx == nil || ctx.FileSet == nil || object == nil {
		return nil, trimmedObject{}, errors.New("map Go object: project or object is nil")
	}
	pkgPath := objectPkgPath(object)
	position := ctx.FileSet.PositionFor(object.Pos(), adjusted)
	if !position.IsValid() || position.Filename == "" {
		return nil, trimmedObject{}, fmt.Errorf("map Go object %s.%s: invalid or unknown position: %w", pkgPath, object.Name(), ErrObjectNotInRun)
	}
	if filepath.IsAbs(position.Filename) {
		file, ok := ctx.RunFile(position.Filename)
		if !ok && adjusted {
			var err error
			if file, ok, err = ctx.cgoSource(object, position.Filename); err != nil {
				return nil, trimmedObject{}, err
			}
		}
		if !ok {
			return nil, trimmedObject{}, fmt.Errorf("map Go object %s.%s at %s: no file context: %w", pkgPath, object.Name(), position, ErrObjectNotInRun)
		}
		return file, trimmedObject{}, nil
	}
	syntax, err := SharedLoad(ctx, projectSyntaxPackagesKey{}, func() (map[string][]*packages.Package, error) {
		return projectSyntaxPackages(ctx.Packages), nil
	})
	if err != nil {
		return nil, trimmedObject{}, err
	}
	sources, ok := syntax[pkgPath]
	if !ok {
		return nil, trimmedObject{}, fmt.Errorf("map Go object %s.%s at %s: the package is not loaded from project sources: %w", pkgPath, object.Name(), position, ErrObjectNotInRun)
	}
	views, err := SharedLoad(ctx, projectPackageViewsKey{}, func() (map[*types.Package]*packages.Package, error) {
		return projectPackageViews(syntax), nil
	})
	if err != nil {
		return nil, trimmedObject{}, err
	}
	view, ok := views[object.Pkg()]
	if !ok {
		return nil, trimmedObject{}, fmt.Errorf("map Go object %s.%s at %s: the package of the object is not among the loaded packages: %w", pkgPath, object.Name(), position, ErrObjectNotInRun)
	}
	// The go command trims the directory of the package to trimmedImportDir.
	rel := strings.TrimPrefix(filepath.ToSlash(position.Filename), trimmedImportDir(view)+"/")
	filename := filepath.Join(view.Dir, filepath.FromSlash(rel))
	if file, ok := ctx.filesByPath[filename]; ok {
		return file, trimmedObject{valid: true, pkgPath: pkgPath, packages: sources, filename: filename}, nil
	}
	return nil, trimmedObject{}, fmt.Errorf("map Go object %s.%s at %s: %q is not a project file: %w", pkgPath, object.Name(), position, filename, ErrObjectNotInRun)
}

// cgoSource finds the source of an object declared in a file cgo generated,
// by the name its //line directives give. Under -trimpath the build cache
// gives one generated file to every checkout of the package, so the directory
// they name may be that of another checkout. Cgo's own directive stands before
// the package clause; a file of another directory was named by the source.
func (ctx *GoProjectContext) cgoSource(object types.Object, named string) (*FileContext, bool, error) {
	syntax, err := SharedLoad(ctx, projectSyntaxPackagesKey{}, func() (map[string][]*packages.Package, error) {
		return projectSyntaxPackages(ctx.Packages), nil
	})
	if err != nil {
		return nil, false, err
	}
	generated := ctx.FileSet.File(object.Pos())
	for _, pkg := range syntax[objectPkgPath(object)] {
		if pkg.Types != object.Pkg() || slices.Contains(pkg.GoFiles, generated.Name()) {
			continue
		}
		for _, file := range pkg.Syntax {
			if ctx.FileSet.File(file.Package) != generated {
				continue
			}
			if filepath.Dir(ctx.FileSet.Position(file.Package).Filename) != filepath.Dir(named) {
				return nil, false, nil
			}
			source, ok := ctx.RunFile(filepath.Join(pkg.Dir, filepath.Base(named)))
			return source, ok, nil
		}
	}
	return nil, false, nil
}

type projectSyntaxPackagesKey struct{}

type projectPackageViewsKey struct{}

type packageDeclarationsKey struct{ pkgPath string }

type declarationLine struct {
	filename string
	line     int
	name     string
}

func objectPkgPath(object types.Object) string {
	if object.Pkg() != nil {
		return object.Pkg().Path()
	}
	return ""
}

// projectSyntaxPackages groups the packages loaded from project sources by
// package path.
func projectSyntaxPackages(loaded []*GoPackageContext) map[string][]*packages.Package {
	syntax := make(map[string][]*packages.Package)
	for _, pkgCtx := range loaded {
		syntax[pkgCtx.Package.PkgPath] = append(syntax[pkgCtx.Package.PkgPath], pkgCtx.Package)
	}
	return syntax
}

// projectPackageViews maps each package of a project package path that the
// load holds - the syntax of a root, or the export data another module of the
// project imports it from through a replace - by its types to itself. An
// object of export data belongs to the types of the importing load, so this
// names the module version and directory the go command trimmed its file
// from; a package of the same path built from another directory, as from the
// module cache, maps to files outside the project.
func projectPackageViews(syntax map[string][]*packages.Package) map[*types.Package]*packages.Package {
	var roots []*packages.Package
	for _, pkgs := range syntax {
		roots = append(roots, pkgs...)
	}
	views := make(map[*types.Package]*packages.Package)
	packages.Visit(roots, nil, func(pkg *packages.Package) {
		if _, project := syntax[pkg.PkgPath]; project {
			views[pkg.Types] = pkg
		}
	})
	return views
}

// trimmedImportDir is the directory the go command gives the files of a
// package under -trimpath: module@version and the package's path in the
// module for a module with a version, the import path otherwise.
func trimmedImportDir(pkg *packages.Package) string {
	if module := pkg.Module; module != nil && module.Version != "" {
		return module.Path + "@" + module.Version + strings.TrimPrefix(pkg.PkgPath, module.Path)
	}
	return pkg.PkgPath
}

// indexPackageDeclarations indexes the package-level objects, fields and
// methods of the packages by file, line and name, each list in source order.
func indexPackageDeclarations(fset *token.FileSet, pkgs []*packages.Package) map[declarationLine][]types.Object {
	declarations := make(map[declarationLine][]types.Object)
	for _, pkg := range pkgs {
		scope := pkg.Types.Scope()
		for _, object := range pkg.TypesInfo.Defs {
			if object == nil || !declaredByPackage(object, scope) {
				continue
			}
			position := fset.PositionFor(object.Pos(), false)
			key := declarationLine{filename: position.Filename, line: position.Line, name: object.Name()}
			declarations[key] = append(declarations[key], object)
		}
	}
	for _, list := range declarations {
		slices.SortFunc(list, func(a, b types.Object) int { return cmp.Compare(a.Pos(), b.Pos()) })
	}
	return declarations
}

// declaredByPackage reports an object another package can see: a
// package-level object, a field or a method.
func declaredByPackage(object types.Object, scope *types.Scope) bool {
	switch object := object.(type) {
	case *types.Var:
		if object.IsField() {
			return true
		}
	case *types.Func:
		if signature, ok := object.Type().(*types.Signature); ok && signature.Recv() != nil {
			return true
		}
	}
	return object.Parent() == scope
}

// declarationShape tells apart namesakes on one line, which a package can
// only hold as a package-level object, fields and methods: by type, by being
// a field, and by the receiver of a method. An object of an instantiated type
// is compared by its generic origin.
func declarationShape(object types.Object) string {
	switch origin := object.(type) {
	case *types.Var:
		object = origin.Origin()
	case *types.Func:
		object = origin.Origin()
	}
	qualifier := func(pkg *types.Package) string { return pkg.Path() }
	shape := types.TypeString(object.Type(), qualifier)
	if field, ok := object.(*types.Var); ok && field.IsField() {
		shape += ":field"
	}
	if method, ok := object.(*types.Func); ok {
		if signature, ok := method.Type().(*types.Signature); ok && signature.Recv() != nil {
			shape += ":receiver=" + types.TypeString(signature.Recv().Type(), qualifier)
		}
	}
	return shape
}

type parsedProjectFile struct {
	file *ast.File
	err  error
}

type goProjectLoader struct {
	root    string
	fset    *token.FileSet
	parsed  map[string]parsedProjectFile
	onParse func(string)
	mu      sync.Mutex
}

// LoadGoProject loads all initial packages below root from the already-read file contents.
func LoadGoProject(root string, contexts []*FileContext, opts GoProjectOptions) (*GoProjectContext, error) {
	return NewGoProjectLoader().Load(root, contexts, opts)
}

// GoProjectLoader loads Go projects for one run. The typed load of a module
// does not depend on which of its files a root analyzes, so the roots of one
// module — glint check ./cmd/a ./cmd/b ./internal/c — share a single load:
// the module is listed, parsed, type-checked and built to SSA once, and each
// root gets its own view of it.
type GoProjectLoader struct {
	onParse func(string)

	mu    sync.Mutex
	loads map[string]*moduleLoad

	inputs goInputs
}

// moduleLoad is the typed load of a set of modules, shared by the projects
// built from it.
type moduleLoad struct {
	loader      *goProjectLoader
	loaded      []*packages.Package
	skipped     []SkippedPackage
	program     *ssa.Program
	ssaPackages []*ssa.Package
	shared      sharedCache
}

// NewGoProjectLoader creates a loader with no loads cached.
func NewGoProjectLoader() *GoProjectLoader {
	return &GoProjectLoader{loads: make(map[string]*moduleLoad)}
}

// Load builds the project of root from the given file contexts, reusing a load
// of the same modules made for an earlier root.
func (l *GoProjectLoader) Load(root string, contexts []*FileContext, opts GoProjectOptions) (*GoProjectContext, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("make Go project root absolute: %w", err)
	}
	absRoot = filepath.Clean(absRoot)
	overlay, filesByPath, goFiles, err := prepareGoProjectFiles(absRoot, contexts)
	if err != nil {
		return nil, err
	}
	moduleDirs, outsideModule, err := goModuleDirs(absRoot, goFiles, opts.TolerateBrokenPackages)
	if err != nil {
		return nil, err
	}
	load, err := l.moduleLoad(absRoot, moduleDirs, overlay, opts)
	if err != nil {
		return nil, err
	}
	if len(load.loaded) == 0 && !opts.TolerateBrokenPackages {
		return nil, fmt.Errorf("load Go packages below %q: no packages found", absRoot)
	}

	project := &GoProjectContext{
		ProjectRoot:            absRoot,
		FileSet:                load.loader.fset,
		Files:                  append([]*FileContext(nil), goFiles...),
		SkippedPackages:        append(append([]SkippedPackage(nil), load.skipped...), outsideModule...),
		TolerateBrokenPackages: opts.TolerateBrokenPackages,
		GeneratedTSImports:     GeneratedTSImports(contexts),
		filesByPath:            filesByPath,
		multipleModules:        len(moduleDirs) > 1,
		loadShared:             &load.shared,
	}
	compiled, err := attachLoadedGoPackages(project, load.loaded, load.loader.parsed)
	if err != nil {
		return nil, err
	}
	unparsed, err := attachUncompiledGoFiles(project, load.loader, goFiles, compiled, opts.TolerateBrokenPackages)
	if err != nil {
		return nil, err
	}
	project.SkippedPackages = append(project.SkippedPackages, unparsed...)

	if opts.RequireSSA && len(load.loaded) > 0 {
		project.Program = load.program
		for i, ssaPkg := range load.ssaPackages {
			project.Packages[i].SSA = ssaPkg
		}
	}
	return project, nil
}

// moduleLoad returns the load of moduleDirs, making it on first use. A load
// with an overlay — contents that differ from the disk — belongs to its root
// alone and is not cached.
func (l *GoProjectLoader) moduleLoad(root string, moduleDirs []string, overlay map[string][]byte, opts GoProjectOptions) (*moduleLoad, error) {
	key := fmt.Sprintf("%q ssa=%t tolerate=%t", moduleDirs, opts.RequireSSA, opts.TolerateBrokenPackages)
	if len(overlay) == 0 {
		l.mu.Lock()
		cached, ok := l.loads[key]
		l.mu.Unlock()
		if ok {
			return cached, nil
		}
	}
	load, err := newModuleLoad(root, moduleDirs, overlay, opts, l.onParse)
	if err != nil {
		return nil, err
	}
	if len(overlay) == 0 {
		l.mu.Lock()
		l.loads[key] = load
		l.mu.Unlock()
	}
	return load, nil
}

func newModuleLoad(root string, moduleDirs []string, overlay map[string][]byte, opts GoProjectOptions, onParse func(string)) (*moduleLoad, error) {
	loader := &goProjectLoader{
		root:    root,
		fset:    token.NewFileSet(),
		parsed:  make(map[string]parsedProjectFile),
		onParse: onParse,
	}
	loaded, err := loader.loadPackages(moduleDirs, overlay, opts.ListPackages)
	if err != nil {
		return nil, err
	}
	sort.Slice(loaded, func(i, j int) bool {
		if loaded[i] == nil || loaded[j] == nil {
			return loaded[i] != nil
		}
		if loaded[i].PkgPath != loaded[j].PkgPath {
			return loaded[i].PkgPath < loaded[j].PkgPath
		}
		return loaded[i].ID < loaded[j].ID
	})
	healthy, skipped := partitionLoadedPackages(loaded, loader.fset)
	if len(skipped) > 0 && !opts.TolerateBrokenPackages {
		return nil, brokenPackagesError(skipped)
	}
	load := &moduleLoad{loader: loader, loaded: healthy, skipped: skipped}
	if opts.RequireSSA && len(healthy) > 0 {
		if err := load.buildSSA(); err != nil {
			return nil, err
		}
	}
	return load, nil
}

func (load *moduleLoad) buildSSA() error {
	program, ssaPackages := ssautil.Packages(load.loaded, ssa.InstantiateGenerics)
	if program == nil {
		return errors.New("build Go SSA: ssautil returned a nil program")
	}
	if len(ssaPackages) != len(load.loaded) {
		return fmt.Errorf("build Go SSA: got %d packages for %d initial packages", len(ssaPackages), len(load.loaded))
	}
	for i, ssaPkg := range ssaPackages {
		if ssaPkg == nil {
			return fmt.Errorf("build Go SSA for package %q: nil SSA package", load.loaded[i].ID)
		}
	}
	program.Build()
	load.program, load.ssaPackages = program, ssaPackages
	return nil
}

// goModuleDirs resolves the modules that own the analyzed files. With tolerate
// set, a file outside any module is reported instead of aborting the load: it
// still gets a syntax tree, only type information is unavailable for it.
func goModuleDirs(root string, goFiles []*FileContext, tolerate bool) ([]string, []SkippedPackage, error) {
	modules := make(map[string]bool)
	var outside []SkippedPackage
	for _, fileCtx := range goFiles {
		path, err := absoluteContextPath(root, fileCtx)
		if err != nil {
			return nil, nil, err
		}
		moduleDir, found, err := NearestGoModule(filepath.Dir(path))
		if err != nil {
			return nil, nil, err
		}
		if !found {
			if !tolerate {
				return nil, nil, fmt.Errorf("load Go project: analyzed file %q is outside a Go module; --tolerate-broken-packages checks it without type information", path)
			}
			outside = append(outside, SkippedPackage{Reason: fmt.Sprintf("file %q is outside a Go module", path)})
			continue
		}
		modules[moduleDir] = true
	}
	return slices.Sorted(maps.Keys(modules)), outside, nil
}

// FilesOfRunModules returns the files of the root a run over some of them
// loads: all of them but the Go files of modules the run's Go files are not
// in. A module of the root the run does not touch cannot change its typed
// findings, and need not even build.
func FilesOfRunModules(root string, run, all []*FileContext, tolerate bool) ([]*FileContext, error) {
	var runGo []*FileContext
	for _, fileCtx := range run {
		if fileCtx.IsGoFile() {
			runGo = append(runGo, fileCtx)
		}
	}
	moduleDirs, _, err := goModuleDirs(root, runGo, tolerate)
	if err != nil {
		return nil, err
	}
	kept := make([]*FileContext, 0, len(all))
	for _, fileCtx := range all {
		if !fileCtx.IsGoFile() {
			kept = append(kept, fileCtx)
			continue
		}
		path, err := absoluteContextPath(root, fileCtx)
		if err != nil {
			return nil, err
		}
		moduleDir, found, err := NearestGoModule(filepath.Dir(path))
		if err != nil {
			return nil, err
		}
		if found && slices.Contains(moduleDirs, moduleDir) {
			kept = append(kept, fileCtx)
		}
	}
	return kept, nil
}

// NearestGoModule walks up from a file's directory until it finds the go.mod
// that owns it. The search deliberately ignores the root of the run: scoping a
// run to a subdirectory (`glint check ./internal`) is normal, and the module
// declaring those packages almost always sits above that subdirectory.
func NearestGoModule(start string) (string, bool, error) {
	for dir := start; ; dir = filepath.Dir(dir) {
		info, err := os.Stat(filepath.Join(dir, "go.mod"))
		if err == nil {
			if info.IsDir() {
				return "", false, fmt.Errorf("find Go module: %q is a directory", filepath.Join(dir, "go.mod"))
			}
			return dir, true, nil
		}
		if !os.IsNotExist(err) {
			return "", false, fmt.Errorf("find Go module from %q: %w", start, err)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false, nil
		}
	}
}

func (loader *goProjectLoader) loadPackages(moduleDirs []string, overlay map[string][]byte, list func(*packages.Config, ...string) ([]*packages.Package, error)) ([]*packages.Package, error) {
	if list == nil {
		list = packages.Load
	}
	var loaded []*packages.Package
	for _, moduleDir := range moduleDirs {
		// Tests: true would return a package as variants (P, P [P.test],
		// P_test [P.test]) with distinct *types.Named. types.Implements across
		// variants is false when a method of the interface names a type of the
		// package, so a live interface looks dead: check every variant and
		// match implementations by the position of the declaration.
		modulePackages, err := list(&packages.Config{
			Mode:       packages.LoadSyntax | packages.NeedModule,
			Dir:        moduleDir,
			Fset:       loader.fset,
			ParseFile:  loader.parseFile,
			Tests:      false,
			Overlay:    overlay,
			BuildFlags: []string{"-trimpath"},
		}, "./...")
		if err != nil {
			return nil, fmt.Errorf("load Go packages in module %q: %w", moduleDir, err)
		}
		loaded = append(loaded, modulePackages...)
	}
	return loaded, nil
}

func prepareGoProjectFiles(root string, contexts []*FileContext) (map[string][]byte, map[string]*FileContext, []*FileContext, error) {
	overlay := make(map[string][]byte)
	filesByPath := make(map[string]*FileContext)
	goFiles := make([]*FileContext, 0)
	for _, fileCtx := range contexts {
		if fileCtx == nil {
			return nil, nil, nil, errors.New("load Go project: nil file context")
		}
		path, err := absoluteContextPath(root, fileCtx)
		if err != nil {
			return nil, nil, nil, err
		}
		if _, exists := filesByPath[path]; exists {
			return nil, nil, nil, fmt.Errorf("load Go project: duplicate file context for %q", path)
		}
		filesByPath[path] = fileCtx
		if !fileCtx.IsGoFile() {
			continue
		}
		goFiles = append(goFiles, fileCtx)
		// Only content the disk does not hold goes into the overlay: any
		// overlay makes go/packages distrust export data and type-check every
		// dependency, the standard library included, from source.
		onDisk, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, nil, nil, fmt.Errorf("load Go project: read %q: %w", path, err)
		}
		if err != nil || !bytes.Equal(onDisk, fileCtx.Content) {
			overlay[path] = fileCtx.Content
		}
	}
	sort.Slice(goFiles, func(i, j int) bool { return goFiles[i].Path < goFiles[j].Path })
	return overlay, filesByPath, goFiles, nil
}

func (loader *goProjectLoader) parseFile(callbackFset *token.FileSet, filename string, src []byte) (*ast.File, error) {
	path, err := absolutePath(loader.root, filename)
	if err != nil {
		return nil, err
	}
	if callbackFset != loader.fset {
		return nil, fmt.Errorf("parse Go file %q: packages loader used an unexpected file set", path)
	}
	if result, ok := loader.parsedFile(path); ok {
		return result.file, result.err
	}
	// go/packages parses files in parallel; the lock guards only the cache,
	// the file set is safe for concurrent use.
	file, parseErr := parseGoSource(loader.fset, path, src)
	loader.mu.Lock()
	if earlier, ok := loader.parsed[path]; ok {
		// Another package parsed the same file meanwhile: every package
		// shares the first tree.
		loader.mu.Unlock()
		return earlier.file, earlier.err
	}
	loader.parsed[path] = parsedProjectFile{file: file, err: parseErr}
	loader.mu.Unlock()
	if loader.onParse != nil {
		loader.onParse(path)
	}
	if parseErr != nil {
		return file, fmt.Errorf("parse Go file %q: %w", path, parseErr)
	}
	return file, nil
}

// parseGoSource parses one file the way the project load does: comments kept,
// identifiers left unresolved (go/types resolves them).
func parseGoSource(fset *token.FileSet, path string, src []byte) (*ast.File, error) {
	return parser.ParseFile(fset, path, src, parser.ParseComments|parser.SkipObjectResolution)
}

// ParseGoFiles gives the Go files among contexts the syntax trees a project
// load would give them, without loading packages: for a run that takes the
// project findings from a cache but still runs file rules. As in the load, a
// file that does not parse and is excluded by build constraints stays without
// a tree; any other such file fails, or with tolerate stays without one.
func ParseGoFiles(root string, contexts []*FileContext, tolerate bool) error {
	fset := token.NewFileSet()
	for _, fileCtx := range contexts {
		if fileCtx == nil || !fileCtx.IsGoFile() {
			continue
		}
		path, err := absoluteContextPath(root, fileCtx)
		if err != nil {
			return err
		}
		file, err := parseGoSource(fset, path, fileCtx.Content)
		if err != nil {
			err = ClassifyParseError(path, fmt.Errorf("parse Go file %q: %w", path, err))
			if errors.Is(err, ErrExcludedByBuild) || tolerate {
				continue
			}
			return err
		}
		fileCtx.SetGoAST(fset, file)
	}
	return nil
}

func (loader *goProjectLoader) parsedFile(path string) (parsedProjectFile, bool) {
	loader.mu.Lock()
	defer loader.mu.Unlock()
	result, ok := loader.parsed[path]
	return result, ok
}

func attachLoadedGoPackages(project *GoProjectContext, loaded []*packages.Package, parsed map[string]parsedProjectFile) (map[string]bool, error) {
	compiled := make(map[string]bool)
	for _, pkg := range loaded {
		if len(pkg.Syntax) != len(pkg.CompiledGoFiles) {
			return nil, fmt.Errorf("load Go package %q: got %d syntax trees for %d compiled files", pkg.ID, len(pkg.Syntax), len(pkg.CompiledGoFiles))
		}
		pkgCtx := &GoPackageContext{Package: pkg}
		for i, filename := range pkg.CompiledGoFiles {
			path, err := absolutePath(project.ProjectRoot, filename)
			if err != nil {
				return nil, err
			}
			result, ok := parsed[path]
			if !ok || result.file == nil {
				return nil, fmt.Errorf("load Go package %q: compiled file %q has no parsed AST", pkg.ID, path)
			}
			if result.file != pkg.Syntax[i] {
				return nil, fmt.Errorf("load Go package %q: compiled file %q syntax does not match parser result", pkg.ID, path)
			}
			compiled[path] = true
			if fileCtx, analyzed := project.filesByPath[path]; analyzed {
				fileCtx.SetGoAST(project.FileSet, result.file)
				fileCtx.GoTypesInfo = pkg.TypesInfo
				pkgCtx.Files = append(pkgCtx.Files, fileCtx)
			}
		}
		sort.Slice(pkgCtx.Files, func(i, j int) bool { return pkgCtx.Files[i].Path < pkgCtx.Files[j].Path })
		project.Packages = append(project.Packages, pkgCtx)
	}
	return compiled, nil
}

// attachUncompiledGoFiles parses the analyzed files that no typed package
// claimed. With tolerate set, a file that does not parse at all is reported and
// left without a syntax tree instead of failing the whole load.
func attachUncompiledGoFiles(project *GoProjectContext, loader *goProjectLoader, goFiles []*FileContext, compiled map[string]bool, tolerate bool) ([]SkippedPackage, error) {
	var unparsed []SkippedPackage
	for _, fileCtx := range goFiles {
		path, err := absoluteContextPath(project.ProjectRoot, fileCtx)
		if err != nil {
			return nil, err
		}
		if compiled[path] {
			continue
		}
		file, err := loader.parseFile(project.FileSet, path, fileCtx.Content)
		if err != nil {
			err = ClassifyParseError(path, err)
			if errors.Is(err, ErrExcludedByBuild) {
				// Not part of any build, so not a package that failed to
				// type-check either; line rules still read the file.
				continue
			}
			if !tolerate {
				return nil, err
			}
			unparsed = append(unparsed, SkippedPackage{Reason: err.Error()})
			continue
		}
		fileCtx.SetGoAST(project.FileSet, file)
	}
	return unparsed, nil
}

func absoluteContextPath(root string, ctx *FileContext) (string, error) {
	path := ctx.Path
	if !filepath.IsAbs(path) && ctx.RelPath != "" {
		path = ctx.RelPath
	}
	return absolutePath(root, path)
}

func absolutePath(root, path string) (string, error) {
	if path == "" {
		return "", errors.New("resolve Go source path: empty path")
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(root, path)
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("make Go source path %q absolute: %w", path, err)
	}
	return filepath.Clean(absPath), nil
}

// partitionLoadedPackages splits loaded packages into those usable for typed
// analysis and those that are not, with the reason each one was rejected.
func partitionLoadedPackages(loaded []*packages.Package, fset *token.FileSet) ([]*packages.Package, []SkippedPackage) {
	healthy := make([]*packages.Package, 0, len(loaded))
	var skipped []SkippedPackage
	for _, pkg := range loaded {
		if pkg == nil {
			skipped = append(skipped, SkippedPackage{Reason: "load Go packages: nil package"})
			continue
		}
		var reasons []string
		for _, pkgErr := range pkg.Errors {
			reasons = append(reasons, pkgErr.Error())
		}
		if pkg.Module != nil && pkg.Module.Error != nil {
			reasons = append(reasons, "module: "+pkg.Module.Error.Err)
		}
		if pkg.IllTyped {
			reasons = append(reasons, "package is ill-typed")
		}
		if pkg.Types == nil || pkg.TypesInfo == nil || pkg.Fset == nil {
			reasons = append(reasons, "package has incomplete typed syntax")
		} else if pkg.Fset != fset {
			reasons = append(reasons, "package does not use the shared file set")
		}
		if len(reasons) > 0 {
			skipped = append(skipped, SkippedPackage{
				ID:      pkg.ID,
				PkgPath: pkg.PkgPath,
				Reason:  strings.Join(reasons, "; "),
			})
			continue
		}
		healthy = append(healthy, pkg)
	}
	return healthy, skipped
}

func brokenPackagesError(skipped []SkippedPackage) error {
	packageErrors := make([]error, 0, len(skipped))
	for _, pkg := range skipped {
		if pkg.ID == "" {
			packageErrors = append(packageErrors, errors.New(pkg.Reason))
			continue
		}
		packageErrors = append(packageErrors, fmt.Errorf("package %q: %s", pkg.ID, pkg.Reason))
	}
	return fmt.Errorf("load Go project: %w", errors.Join(packageErrors...))
}
