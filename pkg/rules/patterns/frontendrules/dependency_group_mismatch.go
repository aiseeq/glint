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
// package, and node_modules is not read. In such a project a test runner in
// dependencies is reported too: it is installed in production with the server.
type DependencyGroupMismatchRule struct {
	*rules.BaseRule
}

// NewDependencyGroupMismatchRule creates the rule
func NewDependencyGroupMismatchRule() *DependencyGroupMismatchRule {
	return &DependencyGroupMismatchRule{BaseRule: rules.NewBaseRule(
		"dependency-group-mismatch",
		"patterns",
		"Detects a server source importing a package that is only in devDependencies — an install without them fails at the import; and a test runner in dependencies, which a production install brings along",
		core.SeverityHigh,
	)}
}

// ReadsOtherFiles reports that the findings depend on package.json.
func (r *DependencyGroupMismatchRule) ReadsOtherFiles() bool { return true }

var (
	jsImportedPackage = regexp.MustCompile(`(?m)^[ \t]*(?:import|export)\s*(?:([\w$*{},\s]*?)\s*from\s*)?['"]([^'"./\n][^'"\n]*)['"]|\brequire\s*\(\s*['"]([^'"./\n][^'"\n]*)['"]\s*\)`)
	jsImportedName    = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
	nodeStartScript   = regexp.MustCompile(`^(?:[A-Z_]+=\S+\s+)*(?:node|tsx|ts-node|bun)\b`)
	toolingPath       = regexp.MustCompile(`(?:^|/)(?:scripts?|tools?|tests?|__tests__|__mocks__|mocks|bench(?:marks?)?|examples?|seeds?|seeders?|(?:__)?fixtures(?:__)?|testing|test-?(?:utils?|helpers?|support|setup)|\.[^/]+)/|^(?:config|docs|prisma|cypress)/|^(?:build|release|deploy)\.[cm]?[jt]s$|(?:^|/)seed(?:er)?\.[cm]?[jt]s$|(?:^|/)(?:[\w-]+[.-])?(?:[sS]etup-?[tT]ests?|(?:jest|vitest|test)[.-]setup|test-?(?:utils?|helpers?))\.[cm]?[jt]sx?$|\.config\.[cm]?[jt]s$|\.(?:stories|bench|d)\.[jt]sx?$|(?:^|/)(?:[Gg]ulpfile|[Gg]runtfile|\.[^/]*rc)\.`)
	serverPackages    = []string{"fastify", "express", "koa", "hono", "@hono/node-server", "@nestjs/core", "@hapi/hapi", "restify", "polka", "apollo-server", "@apollo/server"}
	bundlerPackages   = []string{"vite", "webpack", "next", "nuxt", "esbuild", "rollup", "parcel", "tsup", "tsdown", "rolldown", "turbopack", "react-scripts", "@angular/cli", "@sveltejs/kit", "astro", "@vercel/ncc", "@rspack/core", "@rsbuild/core", "electron-vite", "@remix-run/dev", "bun-types", "@types/bun", "wrangler", "expo", "react-native", "gatsby", "snowpack", "unbuild", "microbundle"}
)

// npmManifest is what a package.json says about its packages and its start.
type npmManifest struct {
	Name                                                                  string
	Dependencies, DevDependencies, PeerDependencies, OptionalDependencies map[string]any
	Scripts                                                               map[string]string
}

// AnalyzeFile reports the imports of a server source that a production
// install leaves out.
func (r *DependencyGroupMismatchRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	rel := filepath.ToSlash(ctx.RelPath)
	if path.Base(rel) == "package.json" {
		return r.testTools(ctx)
	}
	if !productionFrontendFile(ctx) || ctx.IsGenerated() {
		return nil
	}
	f := patternkit.NewJSFlat(ctx)
	imports := jsImportedPackage.FindAllStringSubmatchIndex(f.Text, -1)
	if len(imports) == 0 {
		return nil
	}
	manifest, dir, ok := nearestManifest(ctx.ProjectRoot, rel)
	if !ok || toolingPath.MatchString(strings.TrimPrefix(rel, dir+"/")) || !manifest.runsFromNodeModules() {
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
		if !manifest.onlyDev(name) || clause != "" && (typeOnlyClause(clause) || ctx.IsTypeScriptFile() && usedAsTypes(f.Code, clause, m[1])) || insideTry(f, at) {
			continue
		}
		violations = patternkit.JsReport(violations, r.BaseRule, ctx, f.Line(at),
			"Package "+name+" is imported at run time and stands in devDependencies — npm ci --omit=dev leaves it out, and the import fails",
			"Move "+name+" to dependencies of package.json, or make it import type")
	}
	return violations
}

// RequiresAdditionalFile includes the manifests, which the walker leaves out.
func (r *DependencyGroupMismatchRule) RequiresAdditionalFile(file string) bool {
	file = filepath.ToSlash(file)
	return path.Base(file) == "package.json" && !strings.Contains(file, "/node_modules/")
}

var (
	// testTool is a package that does nothing outside a test run.
	// @playwright/test is not one: servers take a browser from it.
	testTool = regexp.MustCompile(`^(?:vitest|jest|mocha|ava|jasmine|cypress|supertest|sinon|nock|chai|nyc|c8|ts-jest|babel-jest|@vitest/.+|@jest/.+|@testing-library/.+)$`)
	// testProject is a package made of tests, by its name or its directory.
	testProject      = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:e2e|tests?|testing|qa|spec)(?:[^a-z]|$)`)
	jsonDependencies = regexp.MustCompile(`"dependencies"\s*:\s*\{([^{}]*)\}`)
	jsonKey          = regexp.MustCompile(`"([^"]+)"\s*:`)
)

// testTools reports the test runners a manifest lists in dependencies.
func (r *DependencyGroupMismatchRule) testTools(ctx *core.FileContext) []*core.Violation {
	var manifest npmManifest
	if ctx.IsTestFile() || json.Unmarshal(ctx.Content, &manifest) != nil || !manifest.runsFromNodeModules() || testProject.MatchString(manifest.Name) || testProject.MatchString(path.Dir(filepath.ToSlash(ctx.RelPath))) {
		return nil
	}
	text := string(ctx.Content)
	group := jsonDependencies.FindStringSubmatchIndex(text)
	if group == nil {
		return nil
	}
	var violations []*core.Violation
	for _, m := range jsonKey.FindAllStringSubmatchIndex(text[group[2]:group[3]], -1) {
		name := text[group[2]+m[2] : group[2]+m[3]]
		if !testTool.MatchString(name) {
			continue
		}
		violations = patternkit.JsReport(violations, r.BaseRule, ctx, 1+strings.Count(text[:group[2]+m[0]], "\n"),
			name+" runs tests and stands in dependencies — a production install brings it along",
			"Move "+name+" to devDependencies")
	}
	return violations
}

// nearestManifest reads the package.json that governs the file, and returns its
// directory with it.
func nearestManifest(root, rel string) (npmManifest, string, bool) {
	for dir := path.Dir(rel); ; dir = path.Dir(dir) {
		if data, err := os.ReadFile(filepath.Join(root, dir, "package.json")); err == nil {
			var manifest npmManifest
			err := json.Unmarshal(data, &manifest)
			return manifest, dir, err == nil
		}
		if dir == "." || dir == "/" {
			return npmManifest{}, "", false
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

// insideTry reports a place in a try block: a package that is not there is
// expected.
func insideTry(f patternkit.JsFlat, pos int) bool {
	brace := f.EnclosingBrace(pos)
	if brace < 0 {
		return false
	}
	head, _ := f.Header(brace)
	return head == "try"
}

// usedAsTypes reports an import whose names stand after it only where a type
// does: the compiler drops it.
func usedAsTypes(code, clause string, after int) bool {
	used := false
	for _, name := range jsImportedName.FindAllString(clause, -1) {
		if name == "as" || name == "type" {
			continue
		}
		for at := range nameOffsets(code, name) {
			if at < after || code[at-1] == '.' && !strings.HasSuffix(code[:at], "...") {
				continue
			}
			if !typeCode(code).typeAt(at) {
				return false
			}
			used = true
		}
	}
	return used
}
