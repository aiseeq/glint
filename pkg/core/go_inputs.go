package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/scanner"
	"go/token"
	"hash"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/mod/modfile"
)

// goEnvKeys are the go env values that change what a typed load sees.
var goEnvKeys = []string{"GOVERSION", "GOOS", "GOARCH", "GOFLAGS", "CGO_ENABLED", "GOEXPERIMENT", "GOWORK", "GOAMD64", "GOARM", "GOARM64"}

// cgoSourceExts are the non-Go sources cgo compiles into a package.
var cgoSourceExts = map[string]bool{
	".c": true, ".h": true, ".cc": true, ".cpp": true, ".cxx": true, ".hh": true, ".hpp": true,
	".hxx": true, ".m": true, ".s": true, ".S": true, ".sx": true, ".f": true, ".F": true,
	".for": true, ".f90": true, ".syso": true, ".swig": true, ".swigcxx": true,
}

// goInputs memoizes the input hashes of the modules of one run: the roots of
// a module share them.
type goInputs struct {
	mu      sync.Mutex
	modules map[string]moduleInputs
}

type moduleInputs struct {
	hash      string
	cacheable bool
	err       error
}

// GoInputs identifies everything the typed load of root reads, and the SQL
// and template files under root, which project rules check code against: the
// analyzed Go, SQL and template files, every Go and cgo source and module
// file of the modules that own them and of their workspace, and the Go
// toolchain and build environment, and the names hand-written TypeScript
// imports from generated TypeScript (GeneratedTSImports). tolerate is part of
// the key: a load that leaves out broken packages answers for itself alone.
// Modules come from the module cache by the versions go.sum pins, so they are
// covered by go.sum. cacheable is false when the load reads a local replace
// target that is not a Go module.
//
// The walk skips what the go command ignores (directories starting with . or
// _, unimported testdata, nested modules) and node_modules, which holds no Go
// packages. Explicitly imported testdata packages are hashed separately.
func (l *GoProjectLoader) GoInputs(root string, contexts []*FileContext, tolerate bool) (hash string, cacheable bool, err error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", false, fmt.Errorf("make Go project root absolute: %w", err)
	}
	var goFiles, analyzed []*FileContext
	for _, fileCtx := range contexts {
		if fileCtx == nil {
			continue
		}
		if fileCtx.IsGoFile() {
			goFiles = append(goFiles, fileCtx)
		}
		if fileCtx.IsGoFile() || strings.EqualFold(filepath.Ext(fileCtx.RelPath), ".sql") || fileCtx.IsTemplate() {
			analyzed = append(analyzed, fileCtx)
		}
	}
	moduleDirs, _, err := goModuleDirs(absRoot, goFiles, tolerate)
	if err != nil {
		return "", false, err
	}

	sum := sha256.New()
	writeHashLine(sum, "tolerate=%t\n", tolerate)
	writeHashLine(sum, "GOPACKAGESDRIVER=%s\n", os.Getenv("GOPACKAGESDRIVER"))
	for _, moduleDir := range moduleDirs {
		inputs := l.moduleInputs(moduleDir)
		if inputs.err != nil || !inputs.cacheable {
			return "", false, inputs.err
		}
		writeHashLine(sum, "module %s %s\n", moduleDir, inputs.hash)
	}
	relPaths := make([]string, 0, len(analyzed))
	for _, fileCtx := range analyzed {
		relPaths = append(relPaths, fileCtx.RelPath)
	}
	sort.Strings(relPaths)
	byPath := make(map[string]*FileContext, len(analyzed))
	for _, fileCtx := range analyzed {
		byPath[fileCtx.RelPath] = fileCtx
	}
	for _, relPath := range relPaths {
		content := sha256.Sum256(byPath[relPath].Content)
		writeHashLine(sum, "analyzed %s %x\n", relPath, content)
	}
	imports := slices.Sorted(maps.Keys(GeneratedTSImports(contexts)))
	writeHashLine(sum, "generated TS imports %q\n", imports)
	return hex.EncodeToString(sum.Sum(nil)), true, nil
}

func (l *GoProjectLoader) moduleInputs(moduleDir string) moduleInputs {
	l.inputs.mu.Lock()
	defer l.inputs.mu.Unlock()
	if l.inputs.modules == nil {
		l.inputs.modules = make(map[string]moduleInputs)
	}
	if inputs, ok := l.inputs.modules[moduleDir]; ok {
		return inputs
	}
	hash, cacheable, err := hashModuleInputs(moduleDir)
	inputs := moduleInputs{hash: hash, cacheable: cacheable, err: err}
	l.inputs.modules[moduleDir] = inputs
	return inputs
}

// hashModuleInputs hashes the go env of the module, its sources and those of
// the other modules of its workspace.
func hashModuleInputs(moduleDir string) (string, bool, error) {
	env, err := goEnv(moduleDir)
	if err != nil {
		return "", false, err
	}
	// go env GOWORK is the go.work the load uses, "" when none is found and
	// "off" when GOWORK=off: both of the latter load without a workspace.
	if env["GOWORK"] == "off" {
		env["GOWORK"] = ""
	}
	env["GOFLAGS"] = withoutBuildParallelism(env["GOFLAGS"])
	sum := sha256.New()
	for _, key := range goEnvKeys {
		writeHashLine(sum, "%s=%s\n", key, env[key])
	}
	dirs := []string{moduleDir}
	if work := env["GOWORK"]; work != "" {
		uses, localReplaces, err := workspaceModules(work)
		if err != nil {
			return "", false, err
		}
		for _, target := range localReplaces {
			cacheable, err := isLocalReplaceModule(target)
			if err != nil || !cacheable {
				return "", false, err
			}
		}
		if err := hashFile(sum, work); err != nil {
			return "", false, err
		}
		if err := hashOptionalFile(sum, work+".sum"); err != nil {
			return "", false, err
		}
		dirs = append(dirs, uses...)
		dirs = append(dirs, localReplaces...)
	}
	slices.Sort(dirs)
	dirs = slices.Compact(dirs)
	visited := make(map[string]struct{})
	for _, dir := range dirs {
		cacheable, err := hashModuleTree(sum, dir, visited)
		if err != nil || !cacheable {
			return "", false, err
		}
	}
	return hex.EncodeToString(sum.Sum(nil)), true, nil
}

func goEnv(dir string) (map[string]string, error) {
	cmd := exec.Command("go", append([]string{"env", "-json"}, goEnvKeys...)...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go env in %s: %w", dir, err)
	}
	env := make(map[string]string, len(goEnvKeys))
	if err := json.Unmarshal(out, &env); err != nil {
		return nil, fmt.Errorf("decode go env in %s: %w", dir, err)
	}
	return env, nil
}

// workspaceModules returns the module directories and local replace targets
// a go.work makes the load read.
func workspaceModules(workFile string) ([]string, []string, error) {
	data, err := os.ReadFile(workFile)
	if err != nil {
		return nil, nil, fmt.Errorf("read %s: %w", workFile, err)
	}
	work, err := modfile.ParseWork(workFile, data, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("parse %s: %w", workFile, err)
	}
	dirs := make([]string, 0, len(work.Use))
	localReplaces := make([]string, 0, len(work.Replace))
	for _, use := range work.Use {
		dir := use.Path
		if !filepath.IsAbs(dir) {
			dir = filepath.Join(filepath.Dir(workFile), dir)
		}
		dirs = append(dirs, filepath.Clean(dir))
	}
	for _, replace := range work.Replace {
		if replace.New.Version != "" {
			continue
		}
		dir := replace.New.Path
		if !filepath.IsAbs(dir) {
			dir = filepath.Join(filepath.Dir(workFile), dir)
		}
		localReplaces = append(localReplaces, filepath.Clean(dir))
	}
	return dirs, localReplaces, nil
}

// HashGoModuleTree returns a content hash of the Go sources and module files
// rooted at dir, following local replace directives.
func HashGoModuleTree(dir string) (string, error) {
	sum := sha256.New()
	cacheable, err := hashModuleTree(sum, dir, make(map[string]struct{}))
	if err != nil {
		return "", err
	}
	if !cacheable {
		return "", fmt.Errorf("module tree %s is not cacheable", dir)
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// hashModuleTree hashes the sources and module files of the module rooted at
// dir, along with the modules reached through local replace directives.
func hashModuleTree(sum hash.Hash, dir string, visited map[string]struct{}) (bool, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return false, fmt.Errorf("make module directory absolute: %w", err)
	}
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return false, fmt.Errorf("resolve module directory: %w", err)
	}
	dir = filepath.Clean(dir)
	if _, ok := visited[dir]; ok {
		return true, nil
	}
	visited[dir] = struct{}{}
	goMod := filepath.Join(dir, "go.mod")
	data, err := os.ReadFile(goMod)
	if err != nil {
		return false, fmt.Errorf("read %s: %w", goMod, err)
	}
	mod, err := modfile.Parse(goMod, data, nil)
	if err != nil {
		return false, fmt.Errorf("parse %s: %w", goMod, err)
	}
	var localReplaces []string
	for _, replace := range mod.Replace {
		if replace.New.Version != "" {
			continue
		}
		target := replace.New.Path
		if !filepath.IsAbs(target) {
			target = filepath.Join(dir, target)
		}
		target = filepath.Clean(target)
		writeHashLine(sum, "replace %s\n", target)
		localReplaces = append(localReplaces, target)
	}
	imports := make(map[string]struct{})
	if err := hashModuleSources(sum, dir, dir, visited, false, imports); err != nil {
		var linkedErr *linkedTreeReadError
		if errors.As(err, &linkedErr) {
			return false, nil
		}
		return false, fmt.Errorf("hash Go sources of %s: %w", dir, err)
	}
	if err := hashImportedTestdataPackages(sum, dir, mod.Module.Mod.Path, imports); err != nil {
		return false, fmt.Errorf("hash imported testdata packages of %s: %w", dir, err)
	}
	for _, target := range localReplaces {
		cacheable, err := isLocalReplaceModule(target)
		if err != nil || !cacheable {
			return false, err
		}
		cacheable, err = hashModuleTree(sum, target, visited)
		if err != nil || !cacheable {
			return cacheable, err
		}
	}
	return true, nil
}

func isLocalReplaceModule(target string) (bool, error) {
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return false, fmt.Errorf("make local replace target absolute: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(absTarget)
	if unresolvableLink(absTarget, err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("resolve local replace target %s: %w", target, err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return false, fmt.Errorf("stat local replace target %s: %w", target, err)
	}
	if !info.IsDir() {
		return false, nil
	}
	if _, err := os.Stat(filepath.Join(resolved, "go.mod")); os.IsNotExist(err) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("stat local replace module file in %s: %w", target, err)
	}
	return true, nil
}

type linkedTreeReadError struct {
	err error
}

func (e *linkedTreeReadError) Error() string { return e.err.Error() }
func (e *linkedTreeReadError) Unwrap() error { return e.err }

// hashModuleSources walks module files and Go sources, following symlinks.
func hashModuleSources(sum hash.Hash, dir, moduleRoot string, visited map[string]struct{}, underExternalLink bool, imports map[string]struct{}) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return markLinkedTreeReadError(err, underExternalLink)
	}
	for _, entry := range entries {
		name := entry.Name()
		path := filepath.Join(dir, name)
		info, err := entry.Info()
		if err != nil {
			if os.IsNotExist(err) && !underExternalLink {
				continue
			}
			return markLinkedTreeReadError(err, underExternalLink)
		}
		isSymlink := info.Mode()&fs.ModeSymlink != 0
		resolved := path
		childUnderExternalLink := underExternalLink
		if isSymlink {
			var dangling bool
			resolved, info, dangling, err = followLink(sum, path)
			if err != nil {
				return markLinkedTreeReadError(err, underExternalLink)
			}
			if dangling {
				continue
			}
			childUnderExternalLink = underExternalLink || !pathWithin(moduleRoot, resolved)
		}
		if info.IsDir() {
			if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "testdata" || name == "node_modules" {
				continue
			}
			if _, err := os.Stat(filepath.Join(resolved, "go.mod")); err == nil {
				continue
			} else if !os.IsNotExist(err) {
				return markLinkedTreeReadError(err, childUnderExternalLink)
			}
			resolved, err = filepath.Abs(resolved)
			if err != nil {
				return markLinkedTreeReadError(err, childUnderExternalLink)
			}
			resolved = filepath.Clean(resolved)
			if _, ok := visited[resolved]; ok {
				continue
			}
			visited[resolved] = struct{}{}
			if err := hashModuleSources(sum, resolved, moduleRoot, visited, childUnderExternalLink, imports); err != nil {
				return err
			}
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		isModuleFile := filepath.Dir(path) == dir && (name == "go.mod" || name == "go.sum")
		isVendorList := name == "modules.txt" && filepath.Base(filepath.Dir(path)) == "vendor"
		if strings.HasSuffix(name, ".go") || cgoSourceExts[filepath.Ext(name)] || isModuleFile || isVendorList {
			if err := hashModuleSourceFile(sum, path, name, childUnderExternalLink, imports); err != nil {
				return err
			}
		}
	}
	return nil
}

func hashModuleSourceFile(sum hash.Hash, path, name string, underExternalLink bool, imports map[string]struct{}) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return markLinkedTreeReadError(err, underExternalLink)
	}
	hashFileContent(sum, path, data)
	if strings.HasSuffix(name, ".go") {
		collectGoImportsFromSource(path, data, imports)
	}
	return nil
}

func collectGoImportsFromSource(path string, source []byte, imports map[string]struct{}) {
	fileSet := token.NewFileSet()
	file := fileSet.AddFile(path, -1, len(source))
	var scan scanner.Scanner
	scan.Init(file, source, nil, 0)
	inImportGroup := false
	for {
		_, tok, literal := scan.Scan()
		// Imports precede every other declaration, so the first one ends them.
		if tok == token.EOF || tok == token.FUNC || tok == token.TYPE || tok == token.VAR || tok == token.CONST {
			return
		}
		if tok == token.IMPORT {
			_, tok, literal = scan.Scan()
			if tok == token.LPAREN {
				inImportGroup = true
				continue
			}
			if tok == token.IDENT || tok == token.PERIOD {
				_, tok, literal = scan.Scan()
			}
			if tok == token.STRING {
				addGoImport(literal, imports)
			}
			continue
		}
		if tok == token.RPAREN {
			inImportGroup = false
		} else if inImportGroup && tok == token.STRING {
			addGoImport(literal, imports)
		}
	}
}

func addGoImport(literal string, imports map[string]struct{}) {
	importPath, err := strconv.Unquote(literal)
	if err == nil {
		imports[importPath] = struct{}{}
	}
}

// hashImportedTestdataPackages hashes only testdata packages reached by Go
// imports in the module, following further testdata imports transitively.
func hashImportedTestdataPackages(sum hash.Hash, moduleDir, modulePath string, imports map[string]struct{}) error {
	queue := slices.Sorted(maps.Keys(imports))
	seen := make(map[string]struct{})
	for len(queue) > 0 {
		slices.Sort(queue)
		importPath := queue[0]
		queue = queue[1:]
		packageDir, ok := importedTestdataPackageDir(moduleDir, modulePath, importPath)
		if !ok {
			continue
		}
		if _, ok := seen[importPath]; ok {
			continue
		}
		seen[importPath] = struct{}{}
		packageImports, err := hashTestdataPackageSources(sum, packageDir)
		if err != nil {
			return err
		}
		for _, candidate := range packageImports {
			if _, done := seen[candidate]; !done {
				queue = append(queue, candidate)
			}
		}
	}
	return nil
}

func importedTestdataPackageDir(moduleDir, modulePath, importPath string) (string, bool) {
	prefix := modulePath + "/"
	if !strings.HasPrefix(importPath, prefix) {
		return "", false
	}
	rel := strings.TrimPrefix(importPath, prefix)
	if !filepath.IsLocal(filepath.FromSlash(rel)) {
		return "", false
	}
	for segment := range strings.SplitSeq(rel, "/") {
		if segment == "testdata" {
			return filepath.Join(moduleDir, filepath.FromSlash(rel)), true
		}
	}
	return "", false
}

func hashTestdataPackageSources(sum hash.Hash, dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	imports := make(map[string]struct{})
	for _, entry := range entries {
		if entry.IsDir() || !entry.Type().IsRegular() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") && !cgoSourceExts[filepath.Ext(name)] {
			continue
		}
		path := filepath.Join(dir, name)
		source, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		hashFileContent(sum, path, source)
		if strings.HasSuffix(name, ".go") {
			collectGoImportsFromSource(path, source, imports)
		}
	}
	return slices.Sorted(maps.Keys(imports)), nil
}

// followLink writes the link at path and its target into the hash and
// returns the target; a link that leads nowhere is written as dangling.
func followLink(sum hash.Hash, path string) (string, fs.FileInfo, bool, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if unresolvableLink(path, err) {
		writeHashLine(sum, "link %s -> dangling\n", path)
		return "", nil, true, nil
	}
	if err != nil {
		return "", nil, false, err
	}
	writeHashLine(sum, "link %s -> %s\n", path, resolved)
	info, err := os.Stat(resolved)
	if os.IsNotExist(err) {
		writeHashLine(sum, "link %s -> dangling\n", path)
		return "", nil, true, nil
	}
	return resolved, info, false, err
}

func pathWithin(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func markLinkedTreeReadError(err error, underExternalLink bool) error {
	if underExternalLink {
		return &linkedTreeReadError{err: err}
	}
	return err
}

// writeHashLine adds a formatted line to a hash. hash.Hash.Write never
// returns an error, so there is none to handle.
func writeHashLine(sum hash.Hash, format string, args ...any) {
	_, _ = fmt.Fprintf(sum, format, args...)
}

func hashFile(sum hash.Hash, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	hashFileContent(sum, path, data)
	return nil
}

func hashFileContent(sum hash.Hash, path string, data []byte) {
	writeHashLine(sum, "file %s %x\n", path, sha256.Sum256(data))
}

func hashOptionalFile(sum hash.Hash, path string) error {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		writeHashLine(sum, "absent %s\n", path)
		return nil
	}
	return hashFile(sum, path)
}

// unresolvableLink reports a symlink that leads nowhere: its target is
// missing, or the links loop. The go command reads neither, so the link counts
// as dangling rather than as an error of the hash.
func unresolvableLink(path string, err error) bool {
	if err == nil {
		return false
	}
	if os.IsNotExist(err) {
		return true
	}
	_, statErr := os.Stat(path)
	return os.IsNotExist(statErr) || errors.Is(statErr, syscall.ELOOP)
}

// withoutBuildParallelism drops -p from GOFLAGS: it sets how many builds run
// at once, not what the load reads, and graft exec appends its own -p=N, so a
// gate and a plain run of the same tree would otherwise never share the cache.
// GOFLAGS holds space-separated -flag=value settings.
func withoutBuildParallelism(goflags string) string {
	fields := strings.Fields(goflags)
	kept := fields[:0]
	for _, field := range fields {
		if strings.HasPrefix(field, "-p=") || strings.HasPrefix(field, "--p=") {
			continue
		}
		kept = append(kept, field)
	}
	return strings.Join(kept, " ")
}
