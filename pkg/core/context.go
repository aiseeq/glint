package core

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	pathpkg "path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unsafe"

	"github.com/aiseeq/akit/v2/secretmask"
)

// FileContext contains all information about a file being analyzed
type FileContext struct {
	// Path information
	Path        string // Absolute path
	RelPath     string // Relative to project root
	ProjectRoot string // Project root directory

	// File content
	Content []byte   // Raw file content; never written to: Lines share its memory
	Lines   []string // Lines for positional access
	// VirtualJavaScript marks extracted inline script whose diagnostic path is
	// the original template path rather than a .js path.
	VirtualJavaScript bool

	// Go-specific (nil for non-Go files)
	GoAST       *ast.File
	GoFileSet   *token.FileSet
	GoPackage   string
	GoTypesInfo *types.Info
	GoImports   []string

	// Configuration
	Config *Config

	// shared holds views derived from the content (masked source and the
	// like), computed once per file for every rule that asks.
	shared sharedCache

	// suppression records the inline markers that silenced a finding.
	suppression suppressionLog
}

// FileShared returns the value build derives from the file, building it once
// per file however many rules ask. key is a comparable value of a type private
// to the caller's package, so packages cannot collide. The value must not be
// modified by its users.
func FileShared[T any](ctx *FileContext, key any, build func() T) T {
	value, err := sharedGet(&ctx.shared, key, func() (T, error) { return build(), nil })
	if err != nil {
		// build cannot fail: only one key requested with two types gets here.
		panic(err)
	}
	return value
}

// NewFileContext creates a file context and panics on an invalid path pair.
// It exists for tests, which build contexts from literal paths; the analysis
// pipeline uses NewFileContextChecked and reports the error instead.
func NewFileContext(path, projectRoot string, content []byte, cfg *Config) *FileContext {
	ctx, err := NewFileContextChecked(path, projectRoot, content, cfg)
	if err != nil {
		panic(err)
	}
	return ctx
}

// NewFileContextChecked creates a file context and reports invalid path
// relationships. The context keeps content: the caller must not change it.
func NewFileContextChecked(path, projectRoot string, content []byte, cfg *Config) (*FileContext, error) {
	relPath, err := filepath.Rel(projectRoot, path)
	if err != nil {
		return nil, fmt.Errorf("make %q relative to project root %q: %w", path, projectRoot, err)
	}

	ctx := &FileContext{
		Path:        path,
		RelPath:     relPath,
		ProjectRoot: projectRoot,
		Content:     content,
		// A string made by a copy would hold every file of the project twice
		// for the whole run.
		Lines:  strings.Split(unsafe.String(unsafe.SliceData(content), len(content)), "\n"),
		Config: cfg,
	}

	return ctx, nil
}

// IsGoFile returns true if this is a Go file
func (ctx *FileContext) IsGoFile() bool {
	return strings.HasSuffix(ctx.Path, ".go")
}

// TypeScriptExtensions are the extensions of TypeScript sources, ES and
// CommonJS module variants included.
var TypeScriptExtensions = []string{".ts", ".tsx", ".mts", ".cts"}

// JavaScriptExtensions are the extensions of JavaScript sources, ES and
// CommonJS module variants included.
var JavaScriptExtensions = []string{".js", ".jsx", ".mjs", ".cjs"}

// IsTypeScriptFile returns true if this is a TypeScript file
func (ctx *FileContext) IsTypeScriptFile() bool {
	return slices.Contains(TypeScriptExtensions, filepath.Ext(ctx.Path))
}

// IsJavaScriptFile returns true if this is a JavaScript file
func (ctx *FileContext) IsJavaScriptFile() bool {
	return ctx.VirtualJavaScript || slices.Contains(JavaScriptExtensions, filepath.Ext(ctx.Path))
}

// IsShellFile reports a shell script: a .sh or .bash file, or a file
// without an extension whose shebang runs sh, bash, dash or ksh.
func (ctx *FileContext) IsShellFile() bool {
	return IsShellScriptName(ctx.Path) || filepath.Ext(ctx.Path) == "" && HasShellShebang(ctx.Content)
}

// IsShellScriptName reports a name that marks a shell script by itself.
func IsShellScriptName(path string) bool {
	return strings.HasSuffix(path, ".sh") || strings.HasSuffix(path, ".bash")
}

// shellShebang matches the first line of a script run by a shell shellcheck
// reads (zsh it does not).
var shellShebang = regexp.MustCompile(`^#!\s*(?:/usr/bin/env\s+(?:-S\s+)?)?(?:\S*/)?(?:ba|da|k)?sh(?:\s|$)`)

// HasShellShebang reports content that starts with the shebang of a shell.
func HasShellShebang(content []byte) bool {
	return shellShebang.Match(content)
}

// IsMakefile reports a make file: Makefile, GNUmakefile, makefile or *.mk.
func (ctx *FileContext) IsMakefile() bool {
	return isMakefileName(filepath.Base(ctx.Path))
}

func isMakefileName(name string) bool {
	switch name {
	case "Makefile", "GNUmakefile", "makefile":
		return true
	}
	return strings.HasSuffix(name, ".mk")
}

// IsTemplate reports an HTML or Go template file: *.html, *.tmpl, *.gohtml.
func (ctx *FileContext) IsTemplate() bool {
	return !ctx.VirtualJavaScript && IsTemplateName(ctx.Path)
}

// IsTemplateName reports the name of an HTML or Go template file.
func IsTemplateName(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".html", ".tmpl", ".gohtml":
		return true
	}
	return false
}

// IsDockerfile reports a container build file: Dockerfile, Dockerfile.<name>,
// <name>.dockerfile or Containerfile.
func (ctx *FileContext) IsDockerfile() bool {
	return isDockerfileName(filepath.Base(ctx.Path))
}

func isDockerfileName(name string) bool {
	switch {
	case name == "Dockerfile", name == "Containerfile":
		return true
	case strings.HasPrefix(name, "Dockerfile."), strings.HasPrefix(name, "Containerfile."):
		// Dockerfile.dockerignore is the ignore list of that Dockerfile.
		ext := strings.ToLower(filepath.Ext(name))
		return ext != ".md" && ext != ".txt" && ext != ".dockerignore"
	}
	return strings.HasSuffix(strings.ToLower(name), ".dockerfile")
}

// IsSystemdService reports a systemd service unit: *.service.
func (ctx *FileContext) IsSystemdService() bool {
	return isSystemdServiceName(ctx.Path)
}

func isSystemdServiceName(name string) bool {
	return strings.ToLower(filepath.Ext(name)) == ".service"
}

// IsSystemdServiceDropIn reports a file that changes the settings of a
// service unit: app.service.d/limits.conf.
func (ctx *FileContext) IsSystemdServiceDropIn() bool {
	return strings.ToLower(filepath.Ext(ctx.Path)) == ".conf" &&
		strings.HasSuffix(filepath.Base(filepath.Dir(ctx.Path)), ".service.d")
}

// IsComposeFile reports a Compose file: compose.yaml, docker-compose.yml and
// their variants (docker-compose.prod.yml, compose.override.yaml).
func (ctx *FileContext) IsComposeFile() bool {
	return IsComposeFileName(filepath.Base(ctx.Path))
}

// IsGraftConfig reports the graft task configuration file.
func (ctx *FileContext) IsGraftConfig() bool {
	return IsGraftConfigName(filepath.Base(ctx.Path))
}

// IsGraftConfigName reports the graft task configuration file name.
func IsGraftConfigName(name string) bool { return name == ".graft.yaml" }

// IsTSConfig reports a TypeScript project file: tsconfig.json or a variant
// such as tsconfig.test.json.
func (ctx *FileContext) IsTSConfig() bool {
	return IsTSConfigName(filepath.Base(ctx.Path))
}

// IsTSConfigName reports the base name of a TypeScript project file.
func IsTSConfigName(name string) bool {
	return strings.HasPrefix(name, "tsconfig") && strings.HasSuffix(name, ".json")
}

// IsComposeFileName reports the base name of a Compose file.
func IsComposeFileName(name string) bool {
	lower := strings.ToLower(name)
	if !strings.HasSuffix(lower, ".yml") && !strings.HasSuffix(lower, ".yaml") {
		return false
	}
	return strings.HasPrefix(lower, "compose.") || strings.HasPrefix(lower, "docker-compose")
}

// IsEnvTemplate reports the committed template of an environment file:
// .env.example, .env.sample, .env.template or .env.dist, with an optional
// prefix (backend.env.example).
func (ctx *FileContext) IsEnvTemplate() bool {
	return isEnvTemplateName(filepath.Base(ctx.Path))
}

func isEnvTemplateName(name string) bool {
	return secretmask.IsEnvTemplate(name)
}

// IsCIConfig reports the pipeline configuration of a CI service:
// bitbucket-pipelines.yml, .gitlab-ci.yml or a GitHub Actions workflow.
func (ctx *FileContext) IsCIConfig() bool {
	return isCIConfigPath(ctx.Path)
}

func isCIConfigPath(path string) bool {
	path = filepath.ToSlash(path)
	switch base := pathpkg.Base(path); {
	case base == "bitbucket-pipelines.yml", base == ".gitlab-ci.yml":
		return true
	case strings.HasSuffix(base, ".yml"), strings.HasSuffix(base, ".yaml"):
		return strings.HasSuffix(pathpkg.Dir(path), ".github/workflows")
	}
	return false
}

// IsTestFile reports whether the file is test code: a Go _test.go file, a
// shell _test.sh file, a JS/TS *.test.* or *.spec.* file, or any file under
// a test directory of the project. Directories are matched in the project-relative path: the absolute
// one also names where the checkout lives, and a project cloned into
// /builds/test/ is not test code as a whole. A Go file named test_*.go is
// compiled into its package like any other and is not a test.
func (ctx *FileContext) IsTestFile() bool {
	return ctx.IsTestFileBesidesTestdata() || strings.Contains(ctx.relDir(), "/testdata/")
}

// IsTestFileBesidesTestdata is IsTestFile without the testdata directories of
// the project: the go command builds no file of a testdata directory of the
// file's own module, which a directory above the module or the root of the
// run does not decide.
func (ctx *FileContext) IsTestFileBesidesTestdata() bool {
	name := filepath.Base(ctx.Path)

	if strings.HasSuffix(name, "_test.go") || strings.HasSuffix(name, "_test.sh") {
		return true
	}
	if strings.Contains(name, ".test.") || strings.Contains(name, ".spec.") {
		return true
	}

	dir := ctx.relDir()
	for _, marker := range []string{"/test/", "/tests/", "/__tests__/"} {
		if strings.Contains(dir, marker) {
			return true
		}
	}
	return false
}

// relDir is the project-relative directory of the file between slashes.
func (ctx *FileContext) relDir() string {
	return "/" + filepath.ToSlash(filepath.Dir(ctx.RelPath)) + "/"
}

// IsTestHelperDir reports whether dir holds a Go test-helper package, the idiom
// of net/http/httptest and testing/fstest: the package name ends in "test" and
// one of its files imports testing. Such a package is compiled like any other
// so that tests of several packages can share it, but its code is test code:
// fixtures built there are not the program's construction sites. The name
// alone is not enough — a package latest is not a test helper. It is the name
// of the package that counts, not of the directory: internal/helpers may hold
// package srvtest. Only the files the build compiles on this platform decide,
// as in the project load: a //go:build ignore generator that imports testing,
// or a template whose package clause does not parse, is no part of the
// package. A compiled file that does not parse cannot tell its package name or
// imports either; without --tolerate-broken-packages the load has already
// failed on it, with the flag it is reported as a package that does not
// type-check, so here it is left out rather than failing the rule a second
// time. It reads the other files of dir, so only project-wide rules may ask
// it; IsTestFile stays a property of the file alone.
func IsTestHelperDir(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, fmt.Errorf("test helper dir %s: %w", dir, err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	return AreTestHelperFiles(dir, names)
}

// AreTestHelperFiles is IsTestHelperDir for files of dir whose package is not
// to be read further than them.
func AreTestHelperFiles(dir string, names []string) (bool, error) {
	fset := token.NewFileSet()
	named, imports := false, false
	for _, n := range names {
		if !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		compiled, err := build.Default.MatchFile(dir, n)
		if err != nil {
			return false, fmt.Errorf("test helper dir %s: evaluate build constraints of %s: %w", dir, n, err)
		}
		if !compiled {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, n), nil, parser.ImportsOnly)
		//nolint:silent-error-handling -- the project load fails on or reports a compiled file that does not parse
		if err != nil {
			continue
		}
		named = named || strings.HasSuffix(f.Name.Name, "test")
		for _, im := range f.Imports {
			path, err := strconv.Unquote(im.Path.Value) // `testing` is the same import as "testing"
			if err != nil {
				return false, fmt.Errorf("test helper dir %s: import path %s of %s: %w", dir, im.Path.Value, n, err)
			}
			imports = imports || path == "testing"
		}
	}
	return named && imports, nil
}

// generatedMarker is the line the Go convention puts before the first code of
// a generated file (https://go.dev/s/generatedcode); code generators for other
// languages reuse it.
var generatedMarker = regexp.MustCompile(`^// Code generated .* DO NOT EDIT\.$`)

// IsGenerated reports whether the file is generated code: it carries the
// "// Code generated ... DO NOT EDIT." marker before its first code line.
// Nobody edits such a file by hand, so findings in it are not actionable.
func (ctx *FileContext) IsGenerated() bool {
	if ctx.GoAST != nil {
		return ast.IsGenerated(ctx.GoAST)
	}
	inBlock := false
	for _, line := range ctx.Lines {
		trimmed := strings.TrimSpace(line)
		switch {
		case inBlock:
			inBlock = !strings.Contains(trimmed, "*/")
		case generatedMarker.MatchString(strings.TrimRight(line, "\r")):
			return true
		case trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#!"):
		case strings.HasPrefix(trimmed, "/*"):
			inBlock = !strings.Contains(trimmed[2:], "*/")
		default:
			return false
		}
	}
	return false
}

// IsSuppressed reports whether a violation of the given rule at the given
// line is suppressed by an inline comment. Two forms are recognized, on the
// violation line itself or on a line of their own directly above it (a
// marker after code on the line above is that line's):
//
//	//nolint:<rule-name>
//	// <rule-name>: safe — <reason>
//
// The marker must start a comment of the file's language, as
// SuppressionMarkers reads them: the marker rules judge exactly the markers
// that suppress, and text in a literal or a file without comments suppresses
// nothing. Rule names match exactly: "nolint:my-rule" does not suppress rule
// "my-rule-extended" and vice versa.
//
// The marker that answers is recorded for the rule (TakeSuppressionHits), so
// that a marker nothing needs can be told apart.
func (ctx *FileContext) IsSuppressed(line int, ruleName string) bool {
	marker, ok := ctx.suppressingMarker(line, ruleName)
	if ok {
		ctx.suppression.record(ruleName, marker)
	}
	return ok
}

// SuppressesFinding is IsSuppressed for a finding of the given severity: the
// marker that answers keeps the highest severity of the findings it
// silenced, so that the finding about a marker without a reason is as severe
// as what it hides (TakeSuppressions).
func (ctx *FileContext) SuppressesFinding(line int, ruleName string, severity Severity) bool {
	marker, ok := ctx.suppressingMarker(line, ruleName)
	if ok {
		ctx.suppression.rate(ruleName, marker, severity)
	}
	return ok
}

// suppressingMarker returns the line of the marker that suppresses the rule
// at line: on the line itself first, then of its own on the line above — a
// marker of the line is the one written for its finding, and the marker above
// stays free for its own line.
func (ctx *FileContext) suppressingMarker(line int, ruleName string) (int, bool) {
	if ctx.lineSuppresses(line, ruleName, false) {
		return line, true
	}
	if ctx.lineSuppresses(line-1, ruleName, true) {
		return line - 1, true
	}
	return 0, false
}

// LineSuppresses reports whether the given line itself (1-based) carries a
// suppression marker for the rule, and records the marker when it does. Rules
// that tie a marker to one line — a declaration's — use it instead of
// IsSuppressed.
func (ctx *FileContext) LineSuppresses(line int, ruleName string) bool {
	if !ctx.lineSuppresses(line, ruleName, false) {
		return false
	}
	ctx.suppression.record(ruleName, line)
	return true
}

// CommentOf returns the comment part of a line of the file, in the comment
// syntax of its language; "" when the line has none.
func (ctx *FileContext) CommentOf(line string) string {
	if ctx.HashComments() {
		return hashCommentPart(line)
	}
	return commentPart(line)
}

// HashComments reports a file whose comments start with '#': a shell
// script, a make file, a Dockerfile, a systemd unit, YAML or an env template.
func (ctx *FileContext) HashComments() bool {
	lower := strings.ToLower(ctx.Path)
	return ctx.IsShellFile() || ctx.IsMakefile() || ctx.IsDockerfile() || ctx.IsEnvTemplate() ||
		ctx.IsSystemdService() || ctx.IsSystemdServiceDropIn() ||
		strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")
}

// hashCommentPart returns the substring of a line starting at its '#'
// comment, or "" when it has none. A '#' inside quotes, or within a word
// (${#var}, a#b), starts no comment.
func hashCommentPart(line string) string {
	inQuote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case inQuote != 0:
			if c == '\\' && inQuote == '"' {
				i++
			} else if c == inQuote {
				inQuote = 0
			}
		case c == '\\':
			i++
		case c == '"' || c == '\'':
			inQuote = c
		case c == '#' && (i == 0 || strings.IndexByte(" \t;&|()", line[i-1]) >= 0):
			return line[i:]
		}
	}
	return ""
}

// nolintNames returns the rule names of the comment's nolint:<list>, and found
// reports whether the comment has a nolint list at all. The list is
// comma-separated and may have spaces after the commas (nolint:a, b). Prose
// after the last rule name ends the list: in "nolint:a, b justified because"
// only "a" and "b" are rule names.
func nolintNames(comment string) (names []string, found bool) {
	const prefix = "nolint:"
	_, after, ok := strings.Cut(comment, prefix)
	if !ok {
		return nil, false
	}
	list := after
	for segment := range strings.SplitSeq(list, ",") {
		fields := strings.Fields(segment)
		if len(fields) == 0 {
			break
		}
		name := fields[0]
		if strings.HasSuffix(name, ":") && ruleNameShape.MatchString(strings.TrimSuffix(name, ":")) {
			name = strings.TrimSuffix(name, ":")
		}
		names = append(names, name)
		if len(fields) > 1 {
			break
		}
	}
	return names, true
}

// CommentPart returns the substring of a line starting at its comment marker
// ("//" or "/*"), or "" when the line has no comment. A marker inside a string
// literal is not a comment start — this is the single implementation rules
// must use when they match comment text, so that a regexp source containing
// "//" is not mistaken for a comment.
func CommentPart(line string) string {
	return commentPart(line)
}

// commentPart returns the substring of the line starting at its comment
// marker ("//" or "/*"), or "" when the line has no comment. A marker inside
// a string literal is not treated as a comment start.
func commentPart(line string) string {
	inString := byte(0)
	for i := 0; i < len(line)-1; i++ {
		c := line[i]
		if inString != 0 {
			switch c {
			case '\\':
				i++
			case inString:
				inString = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			inString = c
		case '/':
			if line[i+1] == '/' || line[i+1] == '*' {
				return line[i:]
			}
		case '*':
			// Continuation line of a block comment ("  * text"). A name char
			// right after the star is a pointer dereference (*target = ...),
			// not a comment.
			if strings.TrimSpace(line[:i]) == "" && !isRuleNameChar(line[i+1]) {
				return line[i:]
			}
		}
	}
	return ""
}

// isRuleNameChar reports whether c can be part of a rule name.
func isRuleNameChar(c byte) bool {
	return c == '-' || c == '_' ||
		(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// GetLine returns a specific line (1-based index)
func (ctx *FileContext) GetLine(lineNum int) string {
	if lineNum < 1 || lineNum > len(ctx.Lines) {
		return ""
	}
	return ctx.Lines[lineNum-1]
}

// GetLines returns a range of lines (1-based, inclusive)
func (ctx *FileContext) GetLines(startLine, endLine int) []string {
	if startLine < 1 {
		startLine = 1
	}
	if endLine > len(ctx.Lines) {
		endLine = len(ctx.Lines)
	}
	if startLine > endLine {
		return nil
	}
	return ctx.Lines[startLine-1 : endLine]
}

// GetContext returns lines around a specific line for context
func (ctx *FileContext) GetContext(lineNum, contextLines int) []string {
	startLine := lineNum - contextLines
	endLine := lineNum + contextLines
	return ctx.GetLines(startLine, endLine)
}

// HasGoAST returns true if Go AST is available
func (ctx *FileContext) HasGoAST() bool {
	return ctx.GoAST != nil
}

// SetGoAST sets the Go AST for this file
func (ctx *FileContext) SetGoAST(fset *token.FileSet, file *ast.File) {
	ctx.GoFileSet = fset
	ctx.GoAST = file

	if file != nil {
		ctx.GoPackage = file.Name.Name

		// Extract imports
		ctx.GoImports = make([]string, 0, len(file.Imports))
		for _, imp := range file.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil { //nolint:silent-error-handling // A literal the scanner rejected names no package: such a file does not compile.
				continue
			}
			ctx.GoImports = append(ctx.GoImports, path)
		}
	}
}

// PositionFor returns the position for a given ast.Node
func (ctx *FileContext) PositionFor(node ast.Node) token.Position {
	if node == nil || ctx.GoFileSet == nil {
		return token.Position{}
	}
	return ctx.GoFileSet.Position(node.Pos())
}

// LineFor returns the one-based source line for an AST node.
func (ctx *FileContext) LineFor(node ast.Node) int {
	if node == nil {
		return 1
	}
	return ctx.LineForPos(node.Pos())
}

// LineForPos returns the one-based source line for a position. Rules must use
// it rather than counting newlines in Content: token.Pos is an offset into the
// shared file set, not into a single file, so hand-rolled arithmetic silently
// reports the wrong line once several files share a set.
func (ctx *FileContext) LineForPos(pos token.Pos) int {
	if ctx.GoFileSet == nil || pos == token.NoPos {
		return 1
	}
	line := ctx.GoFileSet.Position(pos).Line
	if line < 1 {
		return 1
	}
	return line
}

// EnclosingFunction returns the name of the function or method declared
// around the given one-based line; "" when the line lies outside every
// declaration or the file has no Go AST. Methods report the bare method name,
// the same key rules use when they annotate findings themselves.
func (ctx *FileContext) EnclosingFunction(line int) string {
	if ctx.GoAST == nil || ctx.GoFileSet == nil {
		return ""
	}
	for _, decl := range ctx.GoAST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		start := ctx.GoFileSet.Position(fn.Pos()).Line
		end := ctx.GoFileSet.Position(fn.End()).Line
		if line >= start && line <= end {
			return fn.Name.Name
		}
	}
	return ""
}

// AnnotateFunction records the enclosing function of a finding under
// Context["function"] unless the rule already named one, so that function
// exceptions in the configuration apply to every rule alike.
func (ctx *FileContext) AnnotateFunction(v *Violation) {
	if v == nil {
		return
	}
	if v.Context != nil {
		if _, ok := v.Context["function"]; ok {
			return
		}
	}
	if name := ctx.EnclosingFunction(v.Line); name != "" {
		v.WithContext("function", name)
	}
}

// Extension returns the file extension
func (ctx *FileContext) Extension() string {
	return filepath.Ext(ctx.Path)
}

// BaseName returns the base name of the file
func (ctx *FileContext) BaseName() string {
	return filepath.Base(ctx.Path)
}

// Dir returns the directory containing the file
func (ctx *FileContext) Dir() string {
	return filepath.Dir(ctx.Path)
}
