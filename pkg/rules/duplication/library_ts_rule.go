package duplication

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/toolcache"
)

func (idx *nearIndex) empty() bool { return idx == nil || len(idx.groups) == 0 }

// tsLibrary is the TypeScript functions a file is compared with: those long
// enough for a near copy, and those of one return by their key.
type tsLibrary struct {
	near      *nearIndex
	one       map[string]libraryMatch
	inlineOne map[string]libraryMatch
	dates     map[string]bool
	project   map[string]*core.FileContext
	// tails tells that one holds the body of some function (tailKey).
	tails bool
}

// tsOneReturn is a library function of one return (oneReturnKey).
type tsOneReturn struct {
	key string
	fn  libraryMatch
}

func newTSLibrary(near []*nearCandidate, one []tsOneReturn) *tsLibrary {
	byKey := make(map[string]libraryMatch, len(one))
	tails := false
	for i := range one {
		o := &one[i]
		tails = tails || strings.HasPrefix(o.key, "tail\x00")
		if known, ok := byKey[o.key]; !ok || libraryMatchLess(o.fn, known) {
			byKey[o.key] = o.fn
		}
	}
	return &tsLibrary{near: newNearIndex(near, minTSNearCopyTokens), one: byKey, tails: tails}
}

func (l *tsLibrary) empty() bool { return l == nil || l.near.empty() && len(l.one) == 0 }

// match is the library function f copies, and how it does.
func (l *tsLibrary) match(src *tsSource, f tsFunc) (libraryMatch, string, bool) {
	candidate, score, body := l.near.best(src.tsNearBody(f, false), func() nearBody { return src.tsNearBody(f, true) })
	if candidate != nil {
		if slices.Equal(body.Tokens, candidate.body.Tokens) && slices.Equal(body.Vars, candidate.body.Vars) {
			return candidate.fn, "duplicates", true
		}
		return candidate.fn, fmt.Sprintf("is a near copy (%d%% alike) of", int(score*100)), true
	}
	if fn, ok := l.one[src.oneReturnKey(f)]; ok {
		return fn, "duplicates", true
	}
	fn, ok := l.one[src.foldedKey(f)]
	return fn, "duplicates", ok
}

// UseProjectFiles prepares the TypeScript comparison of the root: every
// TypeScript file is compared with the TypeScript functions of the libraries
// its Go module requires, or of all modules of the root when it lies in none
// (a frontend next to the backend). The libraries are the ones
// AnalyzeGoProject loaded, or are loaded here when its findings came from the
// cache.
func (r *DuplicateFuncOfLibraryRule) UseProjectFiles(files []*core.FileContext) {
	var tsFiles []*core.FileContext
	for _, file := range files {
		if libraryTSSourceFile(file) {
			tsFiles = append(tsFiles, file)
		}
	}
	if len(tsFiles) == 0 {
		return
	}
	allowed, _, err := r.GetStringListSetting("library_modules")
	if err != nil {
		r.warnLibraryInput(r.Name(), "read library_modules", err)
		return
	}
	moduleDirs := make(map[string]string)
	modules := make(map[string]goModule)
	fileModule := make(map[string]string, len(tsFiles))
	for _, file := range files {
		if !file.IsGoFile() && !libraryTSSourceFile(file) {
			continue
		}
		dir := nearestModuleDir(filepath.Dir(file.Path), moduleDirs)
		if dir == "" {
			continue
		}
		m := goModule{dir: dir, goMod: filepath.Join(dir, "go.mod")}
		id := moduleIdentity(m)
		if _, seen := modules[id]; !seen {
			path, err := readProjectModule(dir)
			if err != nil {
				r.warnLibraryInput(dir, "read module", err)
				continue
			}
			m.path = path
			modules[id] = m
		}
		fileModule[file.Path] = id
	}
	libraries := r.loadProjectLibraryKeys(modules, allowed, true)
	projectFiles := make(map[string]*core.FileContext, len(tsFiles))
	for _, file := range tsFiles {
		projectFiles[filepath.Clean(file.Path)] = file
	}
	skipped := make(map[string]bool)
	newLibrary := func(lib *moduleLibrary) *tsLibrary {
		one, changed := tsUnchangedOne(lib)
		near := slices.DeleteFunc(uniqueNearCandidates(lib.tsNear), func(c *nearCandidate) bool { return c.fn.oneReturn && changed[c.fn.packageName][c.fn.name] })
		out := newTSLibrary(near, one)
		out.project = projectFiles
		var differ []string
		out.inlineOne, out.dates, differ = tsRootFunctions(lib, changed)
		for _, warning := range differ {
			skipped[warning] = true
		}
		return out
	}
	all := &moduleLibrary{}
	for _, id := range slices.Sorted(maps.Keys(libraries)) {
		lib := libraries[id]
		all.tsNear = append(all.tsNear, lib.tsNear...)
		all.tsOne = append(all.tsOne, lib.tsOne...)
		all.tsInlineOne = append(all.tsInlineOne, lib.tsInlineOne...)
		all.tsDate = append(all.tsDate, lib.tsDate...)
		all.tsPackages = append(all.tsPackages, lib.tsPackages...)
		all.tsNames = append(all.tsNames, lib.tsNames...)
	}
	// built holds the libraries by module, those of all modules under "".
	built := make(map[string]*tsLibrary)
	index := make(map[string]*tsLibrary, len(tsFiles))
	for _, file := range tsFiles {
		id := fileModule[file.Path]
		if _, ok := built[id]; !ok {
			if id == "" {
				built[id] = newLibrary(all)
			} else if lib := libraries[id]; lib != nil {
				built[id] = newLibrary(lib)
			}
		}
		index[file.Path] = built[id]
	}
	for _, warning := range slices.Sorted(maps.Keys(skipped)) {
		pkg, reason, _ := strings.Cut(warning, "\x00")
		r.warnLibraryInput(pkg, "compare TypeScript with", errors.New(reason))
	}
	r.mu.Lock()
	r.tsFiles = index
	r.mu.Unlock()
}

// tsUnchangedOne returns the functions of one return a file is compared with:
// those that every copy of their package that has them writes alike. What an
// import gives of the others depends on the copy; changed names them by their
// package. A function one version does not have yet is no doubt.
func tsUnchangedOne(lib *moduleLibrary) (one []tsOneReturn, changed map[string]map[string]bool) {
	keys := make(map[string]map[string]map[string]bool) // function → copy → keys
	of := func(fn *libraryMatch) map[string]bool {
		copies := keys[tsRootName(fn)]
		if copies == nil {
			copies = make(map[string]map[string]bool)
			keys[tsRootName(fn)] = copies
		}
		if copies[fn.source] == nil {
			copies[fn.source] = make(map[string]bool)
		}
		return copies[fn.source]
	}
	for i := range lib.tsNames {
		of(&lib.tsNames[i])
	}
	for i := range lib.tsOne {
		o := &lib.tsOne[i]
		of(&o.fn)[tsKeyWithoutResult(o.key)] = true
	}
	changed = make(map[string]map[string]bool)
	for i := range lib.tsOne {
		o := &lib.tsOne[i]
		alike := true
		for _, written := range keys[tsRootName(&o.fn)] {
			alike = alike && written[tsKeyWithoutResult(o.key)]
		}
		if alike {
			one = append(one, *o)
			continue
		}
		addName(changed, &o.fn)
	}
	return one, changed
}

// tsKeyWithoutResult leaves out of a oneReturnKey the type of the result,
// which TypeScript finds by itself when a version does not write it.
func tsKeyWithoutResult(key string) string {
	params, body, ok := strings.Cut(key, "\x00{\x00")
	if !ok {
		return key
	}
	params, _, _ = strings.Cut(params, "=>")
	return params + "=>\x00{\x00" + body
}

func addName(names map[string]map[string]bool, fn *libraryMatch) {
	if names[fn.packageName] == nil {
		names[fn.packageName] = make(map[string]bool)
	}
	names[fn.packageName][fn.name] = true
}

// tsRootFunctions returns the functions of the package roots an expression is
// compared with: those that format a day, by their key, and those that return a
// Date. A package the project gets in several copies, two versions of a library
// or two libraries of one name, does not say which of them an import resolves
// to: a function counts when it is the same in every copy. The rest are named
// in differ with those changed holds, as the package, a zero byte and the
// reason; they matter only where some copy formats a day.
func tsRootFunctions(lib *moduleLibrary, changed map[string]map[string]bool) (days map[string]libraryMatch, dates map[string]bool, differ []string) {
	copies := make(map[string]map[string]string) // package → digest → module and version
	for i := range lib.tsPackages {
		pkg := &lib.tsPackages[i]
		if copies[pkg.packageName] == nil {
			copies[pkg.packageName] = make(map[string]string)
		}
		copies[pkg.packageName][pkg.source] = pkg.module
	}
	dayCopies, dateCopies := make(tsFunctionCopies), make(tsFunctionCopies)
	for i := range lib.tsInlineOne {
		day := &lib.tsInlineOne[i]
		if tsCalendarKey(day.key) {
			dayCopies.add(&day.fn)
		}
	}
	for i := range lib.tsDate {
		fn := &lib.tsDate[i]
		dateCopies.add(fn)
	}
	unsure := make(map[string]map[string]bool)
	same := func(functions tsFunctionCopies, fn *libraryMatch) bool {
		if len(functions[tsRootName(fn)]) >= len(copies[fn.packageName]) {
			return true
		}
		addName(unsure, fn)
		return false
	}
	var agreed []tsOneReturn
	formats := make(map[string]bool)
	for i := range lib.tsInlineOne {
		day := &lib.tsInlineOne[i]
		if !tsCalendarKey(day.key) {
			continue
		}
		formats[day.fn.packageName] = true
		if same(dayCopies, &day.fn) {
			agreed = append(agreed, *day)
		}
	}
	dates = make(map[string]bool)
	for i := range lib.tsDate {
		fn := &lib.tsDate[i]
		if same(dateCopies, fn) {
			dates[tsRootName(fn)] = true
		}
	}
	for _, pkg := range slices.Sorted(maps.Keys(copies)) {
		names := make(map[string]bool)
		maps.Copy(names, changed[pkg])
		if formats[pkg] {
			maps.Copy(names, unsure[pkg])
		}
		if len(names) > 0 {
			differ = append(differ, fmt.Sprintf("%s\x00%s: not the same in %s", pkg,
				strings.Join(slices.Sorted(maps.Keys(names)), ", "), strings.Join(slices.Sorted(maps.Values(copies[pkg])), " and ")))
		}
	}
	return newTSLibrary(nil, agreed).one, dates, differ
}

// tsFunctionCopies holds the copies of the package that have a function, by
// tsRootName.
type tsFunctionCopies map[string]map[string]bool

func (c tsFunctionCopies) add(fn *libraryMatch) {
	name := tsRootName(fn)
	if c[name] == nil {
		c[name] = make(map[string]bool)
	}
	c[name][fn.source] = true
}

func tsRootName(fn *libraryMatch) string { return fn.packageName + "\x00" + fn.name }

// uniqueNearCandidates leaves one of the functions several modules of the root
// get alike. A long one that two versions write differently stays in both
// forms: a copy of either is a near copy of the other.
func uniqueNearCandidates(list []*nearCandidate) []*nearCandidate {
	seen := make(map[string]bool, len(list))
	out := list[:0:0]
	for _, c := range list {
		key := c.fn.module + "\x00" + c.fn.importPath + "\x00" + c.fn.name + "\x00" + strings.Join(c.body.Tokens, "\x00")
		if !seen[key] {
			seen[key] = true
			out = append(out, c)
		}
	}
	return out
}

// nearestModuleDir is the directory of the go.mod nearest above dir, or ""
// when there is none; known remembers the answer of every directory asked.
func nearestModuleDir(dir string, known map[string]string) string {
	var asked []string
	found := ""
	for {
		if answer, ok := known[dir]; ok {
			found = answer
			break
		}
		asked = append(asked, dir)
		if info, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil && info.Mode().IsRegular() {
			found = dir
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	for _, d := range asked {
		known[d] = found
	}
	return found
}

// libraryTSSourceFile is a TypeScript source the comparison reads: no test,
// declaration or generated file.
func libraryTSSourceFile(file *core.FileContext) bool {
	return file.IsTypeScriptFile() && !file.IsTestFile() && !strings.HasSuffix(file.Path, ".d.ts") && !file.IsGenerated()
}

// AnalyzeFile compares the TypeScript functions of a file with the exported
// TypeScript functions of the libraries; UseProjectFiles prepared them for the
// TypeScript sources only, so a Go file finds none and is AnalyzeGoProject's.
func (r *DuplicateFuncOfLibraryRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	r.mu.Lock()
	lib := r.tsFiles[ctx.Path]
	r.mu.Unlock()
	if lib.empty() {
		return nil
	}
	src := parseTSSource(ctx.Lines)
	var out []*core.Violation
	var covered []tsFunc
	for _, f := range slices.Concat(src.funcs, src.arrows) {
		if ctx.IsSuppressed(f.line, r.Name()) {
			covered = append(covered, f)
			continue
		}
		match, copies, found := lib.match(src, f)
		line := f.line
		if !found {
			var whole bool
			if match, line, whole, found = lib.tail(src, f); whole {
				copies, line = "duplicates", f.line
			} else {
				copies = "ends with the body of"
			}
		}
		if !found || ctx.IsSuppressed(line, r.Name()) {
			continue
		}
		if key := src.oneReturnKey(f); tsCalendarKey(key) {
			root, ok := lib.inlineOne[key]
			if !ok || root.peer {
				continue
			}
			match = root
		}
		message := fmt.Sprintf("%s %s function %s of library %s (%s) — import %s from %s instead", src.displayName(f), copies, match.name, match.module, match.importPath, match.name, match.packageName)
		v := r.CreateViolation(ctx.RelPath, line, message)
		v.WithCode(strings.TrimSpace(ctx.GetLine(line)))
		v.WithSuggestion(fmt.Sprintf("Import %s from %s instead of keeping a copy", match.name, match.packageName))
		out = append(out, v)
		covered = append(covered, f)
	}
	if match, ok := lib.calendarExport(); ok {
		for _, line := range lib.inlineCalendarLines(src, ctx.Path, covered) {
			if ctx.IsSuppressed(line, r.Name()) {
				continue
			}
			message := fmt.Sprintf("Expression duplicates function %s of library %s (%s) — import %s from %s instead", match.name, match.module, match.importPath, match.name, match.packageName)
			v := r.CreateViolation(ctx.RelPath, line, message)
			v.WithCode(strings.TrimSpace(ctx.GetLine(line)))
			v.WithSuggestion(fmt.Sprintf("Import %s from %s instead of keeping this expression", match.name, match.packageName))
			out = append(out, v)
		}
	}
	return out
}

// libraryTSFiles lists the TypeScript sources of a library module: not its
// tests, declarations, dependencies or nested modules.
func libraryTSFiles(dir string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := entry.Name()
		if entry.IsDir() {
			if path == dir {
				return nil
			}
			switch {
			case strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_"),
				name == "node_modules", name == "testdata", name == "vendor", name == "test", name == "tests", name == "__tests__":
				return filepath.SkipDir
			}
			if _, err := os.Stat(filepath.Join(path, "go.mod")); err == nil {
				return filepath.SkipDir
			} else if !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			return nil
		}
		if !entry.Type().IsRegular() || !slices.Contains(core.TypeScriptExtensions, filepath.Ext(name)) ||
			strings.HasSuffix(name, ".d.ts") || strings.Contains(name, ".test.") || strings.Contains(name, ".spec.") {
			return nil
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list TypeScript of library %s: %w", dir, err)
	}
	return files, nil
}

// libraryTSFunctions reads the exported TypeScript functions of a library
// module; the package name is the one of its package.json, which a project
// imports, or the module path without one.
func libraryTSFunctions(dir string) ([]libraryNearFunction, string, error) {
	files, err := libraryTSFiles(dir)
	if err != nil || len(files) == 0 {
		return nil, "", err
	}
	packageName, err := libraryPackageName(dir)
	if err != nil {
		return nil, "", err
	}
	sources := make(map[string]*tsSource, len(files))
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, "", fmt.Errorf("read library TypeScript %s: %w", path, err)
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return nil, "", fmt.Errorf("locate library TypeScript %s: %w", path, err)
		}
		rel = filepath.ToSlash(rel)
		sources[rel] = parseTSSource(strings.Split(string(data), "\n"))
	}
	root, err := libraryTSRootExports(dir, sources)
	if err != nil {
		return nil, "", err
	}
	var out []libraryNearFunction
	for _, rel := range slices.Sorted(maps.Keys(sources)) {
		src := sources[rel]
		for _, f := range slices.Concat(src.funcs, src.arrows) {
			if !f.exported {
				continue
			}
			body := src.tsNearBody(f, true)
			one, shapes := src.oneReturnKey(f), src.libraryShapeKeys(f)
			dateResult := src.exportedDateFunction(f)
			if len(body.Tokens) < minTSNearCopyTokens && one == "" && len(shapes) == 0 && !dateResult {
				continue
			}
			fn := libraryFunction{Name: f.name, Package: packageName, ImportPath: rel}
			out = append(out, libraryNearFunction{libraryFunction: fn, Lang: "ts", File: rel, Body: body, One: one, Shapes: shapes, DateResult: dateResult, RootNames: root[rel+"\x00"+f.name]})
		}
	}
	return out, packageName, nil
}

func libraryPackageName(dir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if errors.Is(err, fs.ErrNotExist) {
		module, err := readProjectModule(dir)
		if err != nil {
			return "", err
		}
		return module, nil
	}
	if err != nil {
		return "", fmt.Errorf("read package.json of library %s: %w", dir, err)
	}
	var manifest struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return "", fmt.Errorf("parse package.json of library %s: %w", dir, err)
	}
	if manifest.Name != "" {
		return manifest.Name, nil
	}
	return readProjectModule(dir)
}

// hashLibraryTSFiles is the digest of the TypeScript sources of a local
// library, which HashGoModuleTree does not read.
func hashLibraryTSFiles(dir string) (string, error) {
	files, err := libraryTSFiles(dir)
	if err != nil {
		return "", err
	}
	sum := sha256.New()
	for _, path := range append(files, filepath.Join(dir, "package.json")) {
		data, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("hash library TypeScript %s: %w", path, err)
		}
		_, _ = sum.Write([]byte(path + "\x00"))
		digest := toolcache.Key(data)
		_, _ = sum.Write([]byte(digest + "\x00"))
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// libraryTSRootExports maps an original file and function to the names by
// which the package root exports it. Ambiguous or unresolvable paths are
// omitted: a name in an internal file alone is not a package export.
func libraryTSRootExports(dir string, sources map[string]*tsSource) (map[string][]string, error) {
	manifestPath := filepath.Join(dir, "package.json")
	data, err := os.ReadFile(manifestPath)
	if errors.Is(err, fs.ErrNotExist) {
		// A library without a package manifest supplies no proven root.
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read library package root %s: %w", manifestPath, err)
	}
	entry, err := libraryTSRootEntry(data)
	if err != nil {
		return nil, fmt.Errorf("parse library package root %s: %w", manifestPath, err)
	}
	root := libraryTSResolveSource("", entry, sources)
	if root == "" {
		return nil, nil
	}
	exports := libraryTSReadExports(root, sources, make(map[string]bool), make(map[string]map[string]string))
	byOrigin := make(map[string][]string)
	for name, origin := range exports {
		if origin != "" {
			byOrigin[origin] = append(byOrigin[origin], name)
		}
	}
	for _, names := range byOrigin {
		slices.Sort(names)
	}
	return byOrigin, nil
}

func libraryTSRootEntry(data []byte) (string, error) {
	var manifest struct {
		Exports json.RawMessage `json:"exports"`
		Source  string          `json:"source"`
		Types   string          `json:"types"`
		Main    string          `json:"main"`
		Module  string          `json:"module"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return "", fmt.Errorf("parse manifest: %w", err)
	}
	if len(manifest.Exports) != 0 {
		return libraryTSExportEntry(manifest.Exports)
	}
	entry := manifest.Main
	if entry == "" {
		entry = "index.ts"
	}
	// Different entry fields can be chosen by different consumers. A source
	// or type declaration identifying another file does not prove the root.
	for _, alternative := range []string{manifest.Source, manifest.Types, manifest.Module} {
		if alternative != "" && filepath.Clean(alternative) != filepath.Clean(entry) {
			return "", nil
		}
	}
	return entry, nil
}

func libraryTSExportEntry(raw json.RawMessage) (string, error) {
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", fmt.Errorf("parse exports: %w", err)
	}
	if obj, ok := value.(map[string]any); ok {
		if root, exists := obj["."]; exists {
			value = root
		} else if slices.ContainsFunc(slices.Collect(maps.Keys(obj)), func(k string) bool { return strings.HasPrefix(k, ".") }) {
			return "", nil
		}
	}
	return libraryTSSingleEntry(value), nil
}

func libraryTSReadExports(file string, sources map[string]*tsSource, visiting map[string]bool, memo map[string]map[string]string) map[string]string {
	if visiting[file] {
		return nil
	}
	if cached, ok := memo[file]; ok {
		return cached
	}
	visiting[file] = true
	s := sources[file]
	out := make(map[string]string)
	for _, f := range s.funcs {
		if f.exported && s.fileFacts().top[f.paramsOpen] {
			libraryTSAddExport(out, f.name, file+"\x00"+f.name)
		}
	}
	libraryTSReadReexports(s, file, sources, visiting, memo, out)
	delete(visiting, file)
	memo[file] = out
	return out
}

func libraryTSAddExport(out map[string]string, name, origin string) {
	if previous, exists := out[name]; exists && previous != origin {
		out[name] = ""
	} else if !exists {
		out[name] = origin
	}
}

func libraryTSReadReexports(s *tsSource, file string, sources map[string]*tsSource, visiting map[string]bool, memo map[string]map[string]string, out map[string]string) {
	for i := 0; i < len(s.toks); i++ {
		if s.text(i) != "export" || !s.fileFacts().top[i] {
			continue
		}
		if s.text(i+1) == "*" && s.text(i+2) == "from" {
			libraryTSReadStarExport(s, i, file, sources, visiting, memo, out)
			continue
		}
		if s.text(i+1) != "{" || s.match[i+1] < 0 {
			continue
		}
		close := s.match[i+1]
		if s.text(close+1) != "from" {
			continue
		}
		target := libraryTSResolveSource(file, libraryTSString(s.text(close+2)), sources)
		if target != "" {
			libraryTSReadNamedExports(s, i+2, close, libraryTSReadExports(target, sources, visiting, memo), out)
		}
	}
}

func libraryTSReadStarExport(s *tsSource, at int, file string, sources map[string]*tsSource, visiting map[string]bool, memo map[string]map[string]string, out map[string]string) {
	target := libraryTSResolveSource(file, libraryTSString(s.text(at+3)), sources)
	if target == "" {
		return
	}
	for name, origin := range libraryTSReadExports(target, sources, visiting, memo) {
		if origin != "" && name != "default" {
			libraryTSAddExport(out, name, origin)
		}
	}
}

func libraryTSReadNamedExports(s *tsSource, start, close int, names, out map[string]string) {
	s.namedSpecifiers(start, close, func(original, public string) {
		if origin := names[original]; origin != "" {
			libraryTSAddExport(out, public, origin)
		}
	})
}

// namedSpecifiers reads the list of an import or an export between braces and
// gives every value of it: its name and the name after as. Types are skipped.
func (s *tsSource) namedSpecifiers(start, close int, each func(original, alias string)) {
	for j := start; j < close; j++ {
		if s.text(j) == "type" {
			for j < close && s.text(j) != "," {
				j++
			}
			continue
		}
		if !s.isIdent(j) {
			continue
		}
		original, alias := s.text(j), s.text(j)
		if s.text(j+1) == "as" && s.isIdent(j+2) {
			alias = s.text(j + 2)
			j += 2
		}
		each(original, alias)
	}
}

func libraryTSSingleEntry(value any) string {
	switch x := value.(type) {
	case string:
		return x
	case map[string]any:
		entry := ""
		for _, v := range x {
			part := libraryTSSingleEntry(v)
			if part == "" || entry != "" && entry != part {
				return ""
			}
			entry = part
		}
		return entry
	}
	return ""
}

func libraryTSString(value string) string {
	if len(value) < 2 || value[0] != '\'' && value[0] != '"' || value[len(value)-1] != value[0] || strings.Contains(value, `\`) {
		return ""
	}
	return value[1 : len(value)-1]
}

func libraryTSResolveSource(from, target string, sources map[string]*tsSource) string {
	if target == "" || from != "" && !strings.HasPrefix(target, ".") {
		return ""
	}
	base := filepath.ToSlash(filepath.Clean(filepath.Join(filepath.Dir(from), target)))
	if base == ".." || strings.HasPrefix(base, "../") {
		return ""
	}
	return tsModuleFile(sources, base)
}
