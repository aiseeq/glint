package shellrules

import (
	"go/ast"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/aiseeq/akit/v2/shellcmd"
	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() {
	rules.Register(NewHandRolledDotenvParserRule())
}

// HandRolledDotenvParserRule detects a hand-written .env parser in a project
// that already parses .env files with a library:
//
//	func parseEnvFile(data []byte) map[string]string {
//	    for _, line := range strings.Split(string(data), "\n") {
//	        if strings.HasPrefix(line, "#") { continue }
//	        if eq := strings.Index(line, "="); eq > 0 { vars[line[:eq]] = line[eq+1:] }
//	    }
//	}
//
// The copy reads the same files as the library and reads them differently:
// quotes stay in the value, "export KEY=..." becomes a key with a space, an
// inline comment joins the value. A secret that loads fine through the
// library arrives quoted through the copy. Use the library's parser
// (godotenv.Parse / godotenv.Read, gotenv.StrictParse).
// The shape: a loop over lines that skips "#" comments and splits at "=".
// In a script or a make recipe, a sed or awk program that turns .env into
// another env file is the same parser, whatever library the code uses.
type HandRolledDotenvParserRule struct {
	*rules.BaseRule
	// library is the dotenv package some production file of the root imports,
	// "" when none does.
	library string
}

// NewHandRolledDotenvParserRule creates the rule
func NewHandRolledDotenvParserRule() *HandRolledDotenvParserRule {
	return &HandRolledDotenvParserRule{BaseRule: rules.NewBaseRule(
		"hand-rolled-dotenv-parser",
		"patterns",
		"Detects a hand-written .env parser in a project that already uses a dotenv library — the copy reads quotes, export and comments differently",
		core.SeverityMedium,
	)}
}

// dotenvLibraries are the import paths of .env parsers.
var dotenvLibraries = []string{`"github.com/joho/godotenv"`, `"github.com/subosito/gotenv"`, `"github.com/hashicorp/go-envparse"`}

// UseProjectFiles finds the dotenv library the root uses.
func (r *HandRolledDotenvParserRule) UseProjectFiles(files []*core.FileContext) {
	r.library = ""
	for _, ctx := range files {
		if !patternkit.ProductionGoFile(ctx) {
			continue
		}
		for _, spec := range ctx.GoAST.Imports {
			for _, library := range dotenvLibraries {
				if spec.Path != nil && spec.Path.Value == library {
					r.library = strings.Trim(library, `"`)
					return
				}
			}
		}
	}
}

// ResetState drops the library of the previous root.
func (r *HandRolledDotenvParserRule) ResetState() { r.library = "" }

// AnalyzeFile reports the functions of a file that parse .env by hand.
func (r *HandRolledDotenvParserRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if src, ok := patternkit.ReadShell(ctx); ok {
		return append(r.shellRewrites(src), r.shellKeyReads(src)...)
	}
	if r.library == "" || !patternkit.ProductionGoFile(ctx) {
		return nil
	}
	var violations []*core.Violation
	for _, decl := range ctx.GoAST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || !parsesDotenv(fn.Body) {
			continue
		}
		line := ctx.LineFor(fn)
		if ctx.IsSuppressed(line, r.Name()) {
			continue
		}
		v := r.CreateViolation(ctx.RelPath, line, fn.Name.Name+" parses KEY=VALUE lines by hand while the project reads .env with "+r.library+" — the two disagree on quotes, export and comments")
		v.WithCode(strings.TrimSpace(ctx.GetLine(line)))
		v.WithSuggestion("Parse with the library the project already uses (godotenv.Parse / godotenv.Read)")
		violations = append(violations, v)
	}
	return violations
}

// parsesDotenv reports a loop that skips lines starting with "#" and splits
// a line at "=".
func parsesDotenv(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		var loopBody *ast.BlockStmt
		switch loop := n.(type) {
		case *ast.RangeStmt:
			loopBody = loop.Body
		case *ast.ForStmt:
			loopBody = loop.Body
		default:
			return !found
		}
		comment, split := false, false
		ast.Inspect(loopBody, func(m ast.Node) bool {
			call, ok := m.(*ast.CallExpr)
			if !ok || len(call.Args) < 2 {
				return true
			}
			arg, ok := patternkit.LiteralText(call.Args[1])
			if !ok {
				return true
			}
			switch patternkit.CalledName(call) {
			case "HasPrefix":
				comment = comment || arg == "#"
			case "Index", "Cut", "SplitN", "IndexByte":
				split = split || arg == "="
			}
			return true
		})
		found = found || (comment && split)
		return !found
	})
	return found
}

var (
	// dotenvPath is .env or a .env.<stage> file.
	dotenvPath   = regexp.MustCompile(`(?:^|[\s/"'])\.env(?:\.[\w-]+)*(?:["'\s;)]|$)`)
	textFilter   = regexp.MustCompile(`(?:^|[\s|;(])(?:sed|awk|gawk)\s`)
	dotenvSyntax = regexp.MustCompile(`\^#|="|\\"|'\\''|"'"'"'`)
)

// inPlaceEdits returns the commands of a shell text that edit files in place,
// as written: sed -E -i, perl -pi.
func inPlaceEdits(text string) []string {
	var out []string
	calls := shellCalls(text)
	for i := range calls {
		if _, inPlace := shellcmd.InPlaceFiles(calls[i].Name, calls[i].Args); inPlace {
			out = append(out, calls[i].Raw)
		}
	}
	return out
}

// rewritesDotenv reports a step whose sed or awk reads .env with a program for
// its comments or quotes, and not the line of one key.
func rewritesDotenv(text string) bool {
	return textFilter.MatchString(text) && dotenvPath.MatchString(text) && dotenvSyntax.MatchString(text) &&
		!dotenvKeyGrep.MatchString(text) && !dotenvParamKeyGrep.MatchString(text)
}

// shellRewrites reports sed or awk turning .env into another env file: the
// program strips comments and quotes its own way, and a value with quotes,
// $ or an inline comment arrives changed. An in-place edit of a key is not
// a parser.
func (r *HandRolledDotenvParserRule) shellRewrites(src *patternkit.ShellSource) []*core.Violation {
	var out []*core.Violation
	// Read once a line needs it: most scripts have none.
	edits := sync.OnceValue(func() []string {
		if src.Make {
			return nil
		}
		return inPlaceEdits(strings.Join(src.Ctx.Lines, "\n"))
	})
	for _, l := range src.Lines {
		for _, seg := range patternkit.Segments(l.Text) {
			text := seg.Text
			if !rewritesDotenv(text) {
				continue
			}
			for _, edit := range slices.Concat(edits(), inPlaceEdits(patternkit.CommandPrefix.ReplaceAllString(seg.Trimmed(), ""))) {
				text = strings.ReplaceAll(text, edit, "")
			}
			if !rewritesDotenv(text) {
				continue
			}
			out = appendReport(out, src.Report(r, l.LineAt(seg.Offset),
				"sed/awk rewrites .env by hand — quotes, export, $ and inline comments come out differently than the shell or a dotenv parser reads them",
				"Source the file (set -a; . ./.env; set +a) and print the evaluated values, or use a dotenv parser"))
		}
	}
	return out
}

var (
	// dotenvKeyGrep is a grep for the line of one key: grep '^KEY='.
	dotenvKeyGrep      = regexp.MustCompile(`\bgrep\b[^|]*\^([A-Za-z_][A-Za-z0-9_]*)=`)
	dotenvParamKeyGrep = regexp.MustCompile(`\bgrep\b[^|]*\^"?\$[1-9]=`)
	cutAfterEquals     = regexp.MustCompile(`\bcut\s+-d\s*['"]?=['"]?\s+-f\s*2`)
	sedAfterEquals     = regexp.MustCompile(`\bsed\b[^|]*s/[^/]*=[^/]*/`)
	captureVar         = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)=\$\(`)
)

// shellKeyReads reports a key read out of .env with grep and its name cut
// off - by cut -d= -f2-, sed 's/^KEY=//' or ${line#KEY=}: the value keeps
// its quotes, an export prefix and an inline comment, which the shell or a
// dotenv parser would strip.
func (r *HandRolledDotenvParserRule) shellKeyReads(src *patternkit.ShellSource) []*core.Violation {
	var out []*core.Violation
	for i, l := range src.Lines {
		m := dotenvKeyGrep.FindStringSubmatch(l.Text)
		paramKey := dotenvParamKeyGrep.MatchString(l.Text)
		if (m == nil && !paramKey) || !dotenvPath.MatchString(l.Text) || strings.Contains(l.Text, "grep -q") {
			continue
		}
		key := ""
		if m != nil {
			key = m[1]
		}
		stripped := cutAfterEquals.MatchString(l.Text) || sedAfterEquals.MatchString(l.Text)
		if !stripped && key != "" {
			stripped = strings.Contains(l.Text, "s/^"+key+"=//")
		}
		if !stripped && key != "" {
			stripped = laterShellLineStrips(src.Lines[i+1:], l.Text, key)
		}
		if !stripped {
			continue
		}
		out = appendReport(out, src.Report(r, l.LineAt(0),
			"A .env value is read with grep and its name cut off — quotes, export and an inline comment stay in the value the shell would strip",
			"Source the file in a subshell (set -a; . ./.env; printf '%s' \"$KEY\") or use a dotenv parser"))
	}
	return out
}

func laterShellLineStrips(lines []patternkit.ShellLine, text, key string) bool {
	capture := captureVar.FindStringSubmatch(text)
	if capture == nil {
		return false
	}
	needle := "${" + capture[1] + "#" + key + "=}"
	for _, line := range lines {
		if strings.Contains(line.Text, needle) {
			return true
		}
	}
	return false
}

// ReportsOn reports whether this rule can report on this file.
func (r *HandRolledDotenvParserRule) ReportsOn(ctx *core.FileContext) bool {
	return ctx.IsGoFile() || shellProjectReportsOn(ctx)
}
