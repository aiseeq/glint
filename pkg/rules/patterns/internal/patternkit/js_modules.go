package patternkit

import (
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
)

// JsImport is a static import or re-export of a module of the project.
type JsImport struct {
	Clause string // what stands between import and from; empty for a bare import
	Module string // the module as written: ./types, @/types
	Pos    int
}

var (
	jsStaticImport     = regexp.MustCompile(`(?m)^[ \t]*(?:import|export)\s*(?:([\w$*{},\s]*?)\s*from\s*)?['"]((?:\.{1,2}|@)/[^'"\n]*)['"]`)
	jsModuleExtensions = []string{".ts", ".tsx", ".js", ".jsx", ".mts", ".mjs", "/index.ts", "/index.tsx", "/index.js"}
)

// ProjectImports returns the imports of the file that name a module of the
// project: by a relative path, or from src as @/module.
func (f JsFlat) ProjectImports() []JsImport {
	var imports []JsImport
	for _, m := range jsStaticImport.FindAllStringSubmatchIndex(f.Text, -1) {
		if strings.TrimSpace(f.Code[m[0]:m[1]]) == "" {
			continue // the text of a string
		}
		found := JsImport{Module: f.Text[m[4]:m[5]], Pos: m[0]}
		if m[2] >= 0 {
			found.Clause = f.Text[m[2]:m[3]]
		}
		imports = append(imports, found)
	}
	return imports
}

// ImportedModule reads the module a file of ctx's project imports; from is the
// project-relative path of that file. False when no such file is there.
func ImportedModule(ctx *core.FileContext, from, module string) (*core.FileContext, bool) {
	base := path.Join(path.Dir(from), module)
	if rest, ok := strings.CutPrefix(module, "@/"); ok {
		src, found := sourceRoot(ctx.ProjectRoot, from)
		if !found {
			return nil, false
		}
		base = path.Join(src, rest)
	}
	if base == ".." || strings.HasPrefix(base, "../") {
		return nil, false
	}
	names := []string{base}
	for _, stem := range []string{base, strings.TrimSuffix(base, path.Ext(base))} { // ./upload.js is upload.ts
		for _, extension := range jsModuleExtensions {
			names = append(names, stem+extension)
		}
	}
	for _, name := range names {
		full := filepath.Join(ctx.ProjectRoot, filepath.FromSlash(name))
		if info, err := os.Stat(full); err == nil && info.Mode().IsRegular() {
			return readModule(ctx, full)
		}
	}
	return nil, false
}

func readModule(ctx *core.FileContext, full string) (*core.FileContext, bool) {
	content, err := os.ReadFile(full)
	if err != nil {
		slog.Warn("imported module is not read", "file", full, "error", err)
		return nil, false
	}
	file, err := core.NewFileContextChecked(full, ctx.ProjectRoot, content, ctx.Config)
	if err != nil {
		slog.Warn("imported module is not parsed", "file", full, "error", err)
		return nil, false
	}
	return file, file.IsTypeScriptFile() || file.IsJavaScriptFile()
}

// sourceRoot is the src directory of the npm package the file belongs to.
func sourceRoot(root, from string) (string, bool) {
	_, dir, ok := NearestPackage(root, from)
	return path.Join(dir, "src"), ok
}

// NearestPackage reads the package.json that governs the file rel of the
// project, the first one up from it, and returns its directory with it.
func NearestPackage(root, rel string) (manifest []byte, dir string, ok bool) {
	for dir = path.Dir(filepath.ToSlash(rel)); ; dir = path.Dir(dir) {
		if data, err := os.ReadFile(filepath.Join(root, dir, "package.json")); err == nil {
			return data, dir, true
		}
		if dir == "." || dir == "/" {
			return nil, "", false
		}
	}
}
