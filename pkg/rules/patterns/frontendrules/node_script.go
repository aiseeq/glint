package frontendrules

import (
	"bytes"
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

// The pieces of a statement of the file header, as masked code has it: a
// string keeps its quotes, its text is blanked. No piece holds an
// expression: names, braces, keywords and literals only, so there is no
// code inside a header statement for the masking to read wrong. The one
// literal that may hold code, a template with a ${…} substitution, ends the
// header (see serverImport).
const (
	// headerString is a module name in quotes or backquotes.
	headerString = `["'\x60][^"'\x60\r\n]*["'\x60]`
	// headerEnd ends a statement: a semicolon or a line feed (a file with
	// another line end has no header sign, see headerSign).
	headerEnd = `\s*(?:;|\n)`
	// headerAttributes are import attributes: with { type: 'json' }, keys
	// and strings. The word with is reserved, so after a line feed it still
	// continues the import; assert is a name, and after a line feed it starts
	// a statement of its own.
	headerAttributes = `(?:(?:\s*with|[^\S\n]*assert)\s*\{(?:[\w:,\s]|` + headerString + `)*\})?`
	// headerRequire is require of a module and the members read from it.
	headerRequire = `require\s*\(\s*` + headerString + `\s*\)(?:\s*\.\s*[\w$]+|\s*\[\s*` + headerString + `\s*\])*`
	// headerBinding is a name or a flat destructuring pattern.
	headerBinding = `(?:[\w$]+|\{[\w$:,\s]*\}|\[[\w$,\s]*\])`
)

var (
	// headerImport is a static import: group 1 is its clause ("type { A }",
	// "fs", "* as fs"), group 2 the module. Minified code glues the keyword
	// to a brace, a star or a quote, so the keyword ends at a character that
	// is not of a name (see keywordEnds), not at a space.
	headerImport = regexp.MustCompile(`^import\s*(?:([\w$*{},\s]*?)\s*from\s*)?(` + headerString + `)` + headerAttributes + headerEnd)
	// headerImportEquals is "import x = require(…)", exported or not: group 1
	// is the type keyword, group 2 the module.
	headerImportEquals = regexp.MustCompile(`^(?:export\s+)?import\s+(type\s+)?[\w$]+\s*=\s*require\s*\(\s*(` + headerString + `)\s*\)` + headerEnd)
	// headerRequireStatement is a declaration with require or a bare require.
	headerRequireStatement = regexp.MustCompile(`^(?:(?:const|let|var)\s+` + headerBinding + `\s*=\s*` + headerRequire +
		`(?:\s*,\s*` + headerBinding + `\s*=\s*` + headerRequire + `)*|` + headerRequire + `)` + headerEnd)
	// headerReexport is a re-export: a header statement that imports nothing.
	// Its keyword ends as that of headerImport.
	headerReexport = regexp.MustCompile(`^export\s*(?:type\s*)?(?:\*(?:\s*as\s+[\w$]+)?|\{[\w$,\s]*\})\s*from\s*` + headerString + headerAttributes + headerEnd)
	// requireModule is the module of a require: group 1.
	requireModule = regexp.MustCompile(`require\s*\(\s*(` + headerString + `)`)
	// typeClause is the clause of "import type …" or of Flow's "import
	// typeof …": not a default import named type.
	typeClause = regexp.MustCompile(`^type(?:of)?(?:\s+[\w$]|\s*[{*])`)
	// jsDirective is the string of a directive, as masked code has it: group 2
	// is its text. Masked, a string has no quote inside, so the quote that
	// ends it is of the kind that opens it ('use server";' is one string).
	jsDirective = regexp.MustCompile(`^\s*(["'])([^"'\r\n]*)["']`)
	// directiveSemicolon is the semicolon that ends a directive on its line.
	directiveSemicolon = regexp.MustCompile(`^[ \t]*;`)
	// statementStart is a word that always starts a statement, so the string
	// before it is a whole one.
	statementStart = regexp.MustCompile(`^(?:import|export|const|let|var|function|async\s+function|class|type|interface|declare|enum)\b`)
	// oddLineEnd is a line terminator of JavaScript other than a line feed:
	// a line or paragraph separator, or a carriage return without a line
	// feed after it.
	oddLineEnd = regexp.MustCompile(`\x{2028}|\x{2029}|\r(?:[^\n]|\z)`)
	// jsxTag is what may close a JSX tag ("</p>", "</ _Row>", "/>", "/ >"),
	// read wide: a script it wrongly takes for a component keeps the
	// findings it had before.
	jsxTag = regexp.MustCompile(`</\s*[A-Za-z_$]|/\s*>`)
	// nextServerRoute is a Next.js API route, relative to the directory of
	// its package.json: a file under pages/api or an
	// app router route handler, in the project directory or its src. What
	// precedes the match is the project directory.
	nextServerRoute = regexp.MustCompile(`^(?:src/)?(?:pages/api/|app/(?:.+/)?route\.[jt]s$)`)
)

// serverModules are packages that run only on the server: web servers, native
// database drivers, the Next.js server API and the marker package that keeps a
// module out of the client bundle. A builtin module of node named without the
// node: scheme is not here: a browser build resolves path, crypto, stream,
// http and the others to an installed npm package or a polyfill.
var serverModules = map[string]bool{
	"express": true, "koa": true, "fastify": true, "better-sqlite3": true,
	"pg": true, "mysql2": true, "server-only": true,
	"next/server": true, "next/headers": true,
	"next/server.js": true, "next/headers.js": true,
}

// serverFile tells whether the whole file runs on the server, never in a
// browser bundle. A file with JSX holds a component, so it is never one: a
// .tsx or .jsx file always, another one when its raw text has a jsxTag (raw,
// since text in JSX, "You'll pay" or "https://…", is not a string or a
// comment to the masking of literals). A file without JSX is one when it
// starts with a shebang (a script a runtime runs), when its directive
// prologue, after a byte order mark, says "use server", when its header
// imports a node: module or a server package (see serverImport), or when it
// is an API route of a Next.js project (see nextRoute).
//
// The prologue and the header count only when the raw text of the file has
// no oddLineEnd: the masking of comments ends a line comment only at a line
// feed, so the text of a string, a template or a comment after such a line
// end may read as a directive or an import.
func serverFile(ctx *core.FileContext, f patternkit.JsFlat) bool {
	if ext := filepath.Ext(ctx.Path); ext == ".tsx" || ext == ".jsx" || jsxTag.Match(ctx.Content) {
		return false
	}
	return bytes.HasPrefix(ctx.Content, []byte("#!")) || headerSign(ctx, f) || nextRoute(ctx)
}

// headerSign tells whether the directive prologue says "use server" or the
// header imports a server module, in a file without an oddLineEnd.
func headerSign(ctx *core.FileContext, f patternkit.JsFlat) bool {
	if oddLineEnd.Match(ctx.Content) {
		return false
	}
	directives, end := prologue(f)
	return directives["use server"] || serverImport(f, end)
}

// prologue reads the directive prologue at the file start, after a byte
// order mark: the texts of its directives and the offset in masked code where
// it ends. A string is a directive only when it is a whole statement: a
// semicolon follows it on its line, or a directive or a word that always
// starts a statement follows it. Anything else may go on with the expression
// ("'use server' + x", "'use server'\n  in x"), so the string is no
// directive. Whether a string without a semicolon is whole depends on what
// follows the strings after it, so the strings are read forward once and
// decided backward once: the time is linear in the prologue.
func prologue(f patternkit.JsFlat) (directives map[string]bool, end int) {
	type statement struct {
		text  string
		end   int
		whole bool
	}
	end = len(f.Code) - len(strings.TrimPrefix(f.Code, "\uFEFF"))
	var strs []statement
	pos := end
	for m := jsDirective.FindStringSubmatchIndex(f.Code[pos:]); len(m) > 0; m = jsDirective.FindStringSubmatchIndex(f.Code[pos:]) {
		s := statement{text: f.Text[pos+m[4] : pos+m[5]], end: pos + m[1]}
		if semicolon := directiveSemicolon.FindStringIndex(f.Code[s.end:]); semicolon != nil {
			s.end += semicolon[1]
			s.whole = true
		}
		strs = append(strs, s)
		pos = s.end
	}
	whole := statementStart.MatchString(strings.TrimLeft(f.Code[pos:], " \t\r\n"))
	for i := len(strs) - 1; i >= 0; i-- {
		whole = whole || strs[i].whole
		strs[i].whole = whole
	}
	// A string that is no whole statement is followed by none, so the
	// whole strings are the prologue.
	directives = make(map[string]bool)
	for _, s := range strs {
		if s.whole {
			directives[s.text] = true
			end = s.end
		}
	}
	return directives, end
}

// serverImport tells whether the file header imports or requires a node:
// module or a server package, other than only its types, which the compiler
// erases. The header starts at pos, the end of the directive prologue, and
// ends before the first statement of another kind: it holds imports,
// "import x = require(…)", re-exports, declarations with require and bare
// requires, between comments and blank lines. An import below it is no
// sign: there the masking of literals may take the text of a string or a
// template for code, and a require inside a function may never run. A
// statement with a template substitution ends the header as well: the
// masking may read the code of the substitution wrong. The masking keeps
// the ${ of a substitution as code and hides the text "${" of a string, an
// escaped \${ or a comment, so only a substitution ends it.
func serverImport(f patternkit.JsFlat, pos int) bool {
	for {
		pos += len(f.Code[pos:]) - len(strings.TrimLeft(f.Code[pos:], " \t\r\n;"))
		rest := f.Code[pos:]
		var n int
		var modules [][]int
		if m := headerImport.FindStringSubmatchIndex(rest); m != nil && keywordEnds(rest, len("import")) {
			n = m[1]
			if m[2] < 0 || !typeOnlyClause(rest[m[2]:m[3]]) {
				modules = append(modules, m[4:6])
			}
		} else if m := headerImportEquals.FindStringSubmatchIndex(rest); m != nil {
			n = m[1]
			if m[2] < 0 {
				modules = append(modules, m[4:6])
			}
		} else if m := headerRequireStatement.FindStringIndex(rest); m != nil {
			n = m[1]
			for _, r := range requireModule.FindAllStringSubmatchIndex(rest[:n], -1) {
				modules = append(modules, r[2:4])
			}
		} else if m := headerReexport.FindStringIndex(rest); m != nil && keywordEnds(rest, len("export")) {
			n = m[1]
		} else {
			return false
		}
		if strings.Contains(f.Code[pos:pos+n], "${") {
			return false
		}
		for _, m := range modules {
			if serverModule(f.Text[pos+m[0]+1 : pos+m[1]-1]) {
				return true
			}
		}
		pos += n
	}
}

// keywordEnds tells whether the keyword at the start of s, n bytes long,
// ends there: "importPrices" and "import$" are names, "import{" and
// "import*" a keyword. A non-ASCII letter after the keyword needs no check:
// neither headerImport nor headerReexport matches it.
func keywordEnds(s string, n int) bool {
	c := s[n]
	return !(c == '$' || patternkit.IsIdentChar(c))
}

// serverModule tells whether the module is a node: module or a server package.
func serverModule(module string) bool {
	root, _, _ := strings.Cut(module, "/")
	return strings.HasPrefix(module, "node:") || serverModules[module] || serverModules[root]
}

// typeOnlyClause tells whether the clause of an import imports only types:
// "type …", "typeof …" or "{ type A, typeof B }".
func typeOnlyClause(clause string) bool {
	if typeClause.MatchString(clause) {
		return true
	}
	for spec := range strings.SplitSeq(strings.NewReplacer("{", " ", "}", " ").Replace(clause), ",") {
		if words := strings.Fields(spec); len(words) > 0 && !typeSpecifier(words) {
			return false
		}
	}
	return true
}

// typeSpecifier tells whether the words of an import specifier import a
// type: type, or Flow's typeof, is a modifier when a name, or a name renamed
// with as, follows it ("type A", "type as", "type A as B", "type as as x").
// Three words are a value named type under another name ("type as kind",
// "type as as"), as tsc reads them.
func typeSpecifier(words []string) bool {
	return (words[0] == "type" || words[0] == "typeof") && (len(words) == 2 || len(words) == 4)
}

// nextRoute tells whether the file is an API route of a Next.js project:
// the package.json nearest to it depends on next, and the file is a route
// relative to the directory of that package.json, in a pages or app
// directory Next.js reads (see shadowedSrc).
func nextRoute(ctx *core.FileContext) bool {
	rel := filepath.ToSlash(ctx.RelPath)
	for dir := path.Dir(rel); ; dir = path.Dir(dir) {
		data, err := os.ReadFile(filepath.Join(ctx.ProjectRoot, dir, "package.json"))
		if err == nil {
			var pkg struct {
				Dependencies, DevDependencies map[string]any
			}
			route := strings.TrimPrefix(rel, dir+"/")
			return nextServerRoute.MatchString(route) && !shadowedSrc(filepath.Join(ctx.ProjectRoot, dir), route) &&
				json.Unmarshal(data, &pkg) == nil && (pkg.Dependencies["next"] != nil || pkg.DevDependencies["next"] != nil)
		}
		if dir == "." {
			return false
		}
	}
}

// shadowedSrc tells whether the file at route, relative to the package
// directory pkg, lies in src/pages or src/app while the package directory
// has its own pages or app: Next.js then reads that one and ignores the one
// in src.
func shadowedSrc(pkg, route string) bool {
	inner, ok := strings.CutPrefix(route, "src/")
	top, _, _ := strings.Cut(inner, "/")
	_, err := os.Stat(filepath.Join(pkg, top))
	return ok && err == nil
}
