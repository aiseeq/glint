package frontendrules

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() {
	rules.Register(NewDependencyGroupMismatchRule())
}

// DependencyGroupMismatchRule detects a server source that imports a package
// its package.json lists in devDependencies only:
//
//	{ "dependencies": { "fastify": "^5.0.0" }, "devDependencies": { "pino": "^9.0.0" } }
//	import pino from 'pino'
//
// npm ci --omit=dev leaves the package out, and the import fails when the
// service starts. A project with a bundler is left out: its output holds the
// package, and node_modules is not read.
type DependencyGroupMismatchRule struct {
	*rules.BaseRule
}

// NewDependencyGroupMismatchRule creates the rule
func NewDependencyGroupMismatchRule() *DependencyGroupMismatchRule {
	return &DependencyGroupMismatchRule{BaseRule: rules.NewBaseRule(
		"dependency-group-mismatch",
		"patterns",
		"Detects a server source importing a package that is only in devDependencies — an install without them fails at the import",
		core.SeverityHigh,
	)}
}

// ReadsOtherFiles reports that the findings depend on package.json.
func (r *DependencyGroupMismatchRule) ReadsOtherFiles() bool { return true }

var (
	jsImportedPackage = regexp.MustCompile(`(?m)^[ \t]*(?:import|export)\s*(?:([\w$*{},\s]*?)\s*from\s*)?['"]([^'"./\n][^'"\n]*)['"]|\brequire\s*\(\s*['"]([^'"./\n][^'"\n]*)['"]\s*\)`)
	jsImportedName    = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
	nodeStartScript   = regexp.MustCompile(`^(?:[A-Z_]+=\S+\s+)*(?:node|tsx|ts-node|bun)\b`)
	toolingPath       = regexp.MustCompile(`(?:^|/)(?:scripts?|tools?|tests?|__tests__|__mocks__|mocks|bench(?:marks?)?|examples?|docs|config|\.[^/]+)/|\.config\.[cm]?[jt]s$|\.(?:stories|bench|d)\.[jt]sx?$|(?:^|/)(?:[Gg]ulpfile|[Gg]runtfile|\.[^/]*rc)\.`)
	serverPackages    = []string{"fastify", "express", "koa", "hono", "@hono/node-server", "@nestjs/core", "@hapi/hapi", "restify", "polka", "apollo-server", "@apollo/server"}
	bundlerPackages   = []string{"vite", "webpack", "next", "nuxt", "esbuild", "rollup", "parcel", "tsup", "tsdown", "rolldown", "turbopack", "react-scripts", "@angular/cli", "@sveltejs/kit", "astro", "@vercel/ncc", "@rspack/core", "@rsbuild/core", "electron-vite", "@remix-run/dev", "bun-types", "@types/bun", "wrangler", "expo", "react-native", "gatsby", "snowpack", "unbuild", "microbundle"}
)

// npmManifest is what a package.json says about its packages and its start.
type npmManifest struct {
	Dependencies, DevDependencies, PeerDependencies, OptionalDependencies map[string]any
	Scripts                                                               map[string]string
}

// AnalyzeFile reports the imports of a server source that a production
// install leaves out.
func (r *DependencyGroupMismatchRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	rel := filepath.ToSlash(ctx.RelPath)
	if !productionFrontendFile(ctx) || ctx.IsGenerated() || toolingPath.MatchString(rel) {
		return nil
	}
	f := patternkit.NewJSFlat(ctx)
	imports := jsImportedPackage.FindAllStringSubmatchIndex(f.Text, -1)
	if len(imports) == 0 {
		return nil
	}
	manifest, ok := nearestManifest(ctx.ProjectRoot, rel)
	if !ok || !manifest.runsFromNodeModules() {
		return nil
	}
	var violations []*core.Violation
	for _, m := range imports {
		at := m[1] - 1
		if strings.TrimSpace(f.Code[m[0]:at]) == "" {
			continue // the text of a string
		}
		clause, module := "", ""
		if m[2] >= 0 {
			clause = f.Text[m[2]:m[3]]
		}
		if m[4] >= 0 {
			module = f.Text[m[4]:m[5]]
		} else {
			module = f.Text[m[6]:m[7]]
		}
		name := npmPackage(module)
		if !manifest.onlyDev(name) || clause != "" && (typeOnlyClause(clause) || usedAsTypes(f.Code[m[1]:], clause)) {
			continue
		}
		violations = patternkit.JsReport(violations, r.BaseRule, ctx, f.Line(at),
			"Package "+name+" is imported at run time and stands in devDependencies — npm ci --omit=dev leaves it out, and the import fails",
			"Move "+name+" to dependencies of package.json, or make it import type")
	}
	return violations
}

// nearestManifest reads the package.json that governs the file.
func nearestManifest(root, rel string) (npmManifest, bool) {
	for dir := path.Dir(rel); ; dir = path.Dir(dir) {
		if data, err := os.ReadFile(filepath.Join(root, dir, "package.json")); err == nil {
			var manifest npmManifest
			return manifest, json.Unmarshal(data, &manifest) == nil
		}
		if dir == "." || dir == "/" {
			return npmManifest{}, false
		}
	}
}

// runsFromNodeModules reports a package started by node, with no bundler: a
// server framework in dependencies, or a start script that runs node.
func (m npmManifest) runsFromNodeModules() bool {
	for _, bundler := range bundlerPackages {
		if m.Dependencies[bundler] != nil || m.DevDependencies[bundler] != nil {
			return false
		}
	}
	return nodeStartScript.MatchString(m.Scripts["start"]) ||
		slices.ContainsFunc(serverPackages, func(name string) bool { return m.Dependencies[name] != nil })
}

func (m npmManifest) onlyDev(name string) bool {
	return m.DevDependencies[name] != nil && m.Dependencies[name] == nil && m.PeerDependencies[name] == nil && m.OptionalDependencies[name] == nil
}

// npmPackage is the package of a module path: pino/file, @scope/name/sub.
func npmPackage(module string) string {
	parts := strings.SplitN(module, "/", 3)
	if strings.HasPrefix(module, "@") && len(parts) > 1 {
		return parts[0] + "/" + parts[1]
	}
	return parts[0]
}

// usedAsTypes reports an import whose names stand only where a type does:
// the compiler drops it.
func usedAsTypes(code, clause string) bool {
	used := false
	for _, name := range jsImportedName.FindAllString(clause, -1) {
		if name == "as" || name == "type" {
			continue
		}
		quoted := regexp.QuoteMeta(name)
		all := regexp.MustCompile(`(?:^|[^\w$.])`+quoted+`(?:[^\w$]|$)`).FindAllStringIndex(code, -1)
		types := regexp.MustCompile(`(?:[\w$)\]?]\s*:\s*|\bas\s+|[\w$]<\s*|[|&]\s*|\b(?:extends|implements)\s+)`+quoted+`(?:\s*[,;)=|&>\[\]{}\n<]|\.[A-Z]|$)`).FindAllStringIndex(code, -1)
		if len(types) < len(all) {
			return false
		}
		used = used || len(all) > 0
	}
	return used
}
