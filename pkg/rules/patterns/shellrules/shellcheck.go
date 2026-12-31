package shellrules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"

	"github.com/aiseeq/akit/v2/shellcmd"
	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/toolcache"
)

func init() {
	rules.Register(NewShellcheckRule())
}

// shellcheckCache keeps shellcheck's answers between runs.
var shellcheckCache = toolcache.New("shellcheck")

// ShellcheckRule runs shellcheck on every shell script: its errors are high
// findings, its warnings medium ones; info and style notes are not reported.
// shellcheck reads the project's .shellcheckrc and the files a script
// sources, so the rule is not file-local: it keeps shellcheck's answers in
// a cache of its own, keyed by everything shellcheck read.
type ShellcheckRule struct {
	*rules.BaseRule
	// program is the shellcheck to run; tests point it at a stand-in.
	program string
	version func() (string, error)
}

// NewShellcheckRule creates the shellcheck rule.
func NewShellcheckRule() *ShellcheckRule {
	r := &ShellcheckRule{
		BaseRule: rules.NewBaseRule("shellcheck", "patterns",
			"Runs shellcheck on shell scripts (.sh, .bash, and files whose shebang runs a shell): its errors are high, its warnings medium",
			core.SeverityHigh),
		program: "shellcheck",
	}
	r.version = sync.OnceValues(func() (string, error) {
		out, err := exec.Command(r.program, "--version").Output()
		if err != nil {
			return "", fmt.Errorf("%s --version: %w", r.program, err)
		}
		return string(out), nil
	})
	return r
}

// ReadsOtherFiles reports that the findings depend on .shellcheckrc and on
// sourced files, not on the script alone.
func (r *ShellcheckRule) ReadsOtherFiles() bool { return true }

// StartsProcesses marks the rule as one that waits for its tool.
func (r *ShellcheckRule) StartsProcesses() {}

// CheckTools fails when the files hold a shell script and shellcheck is
// not installed.
func (r *ShellcheckRule) CheckTools(files []*core.FileContext) error {
	scripts := 0
	for _, ctx := range files {
		if ctx.IsShellFile() {
			scripts++
		}
	}
	if scripts == 0 {
		return nil
	}
	if _, err := exec.LookPath(r.program); err != nil {
		return fmt.Errorf("%d shell scripts need shellcheck, which is not installed (dnf install ShellCheck, apt install shellcheck): %w", scripts, err)
	}
	if _, err := r.version(); err != nil {
		return err
	}
	return nil
}

// shellcheckComment is one finding of shellcheck --format=json1.
type shellcheckComment struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Column  int    `json:"column"`
	Level   string `json:"level"`
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// AnalyzeFile reports what shellcheck finds in a shell script.
func (r *ShellcheckRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if !ctx.IsShellFile() {
		return nil
	}
	comments, err := r.check(ctx)
	if err != nil {
		v := r.CreateViolation(ctx.RelPath, 1, "shellcheck could not check this script, so nothing in it was checked: "+err.Error())
		return []*core.Violation{v.WithSuggestion("Fix what the error names: the script, its .shellcheckrc or a file it sources")}
	}
	var found []*core.Violation
	for _, c := range comments {
		v := r.CreateViolation(ctx.RelPath, c.Line, fmt.Sprintf("SC%d: %s", c.Code, c.Message)).
			WithColumn(c.Column).
			WithCode(ctx.GetLine(c.Line)).
			WithSuggestion(fmt.Sprintf("See https://www.shellcheck.net/wiki/SC%d", c.Code))
		if c.Level != "error" {
			v.Severity = core.SeverityMedium
		}
		found = append(found, v)
	}
	return found
}

// check returns shellcheck's errors and warnings on the script, from the
// cache when nothing shellcheck reads has changed.
func (r *ShellcheckRule) check(ctx *core.FileContext) ([]shellcheckComment, error) {
	version, err := r.version()
	if err != nil {
		return nil, err
	}
	inputs, known, err := r.inputs(ctx)
	if err != nil {
		return nil, err
	}
	if !known {
		return r.run(ctx)
	}
	key := toolcache.Key(append([][]byte{[]byte(version), []byte(ctx.RelPath), ctx.Content}, inputs...)...)
	var comments []shellcheckComment
	found, err := shellcheckCache.Load(key, &comments)
	if err != nil {
		return nil, err
	}
	if found {
		return comments, nil
	}
	if comments, err = r.run(ctx); err != nil {
		return nil, err
	}
	if err := shellcheckCache.Store(key, comments); err != nil {
		return nil, err
	}
	return comments, nil
}

// run returns shellcheck's errors and warnings on the script.
func (r *ShellcheckRule) run(ctx *core.FileContext) ([]shellcheckComment, error) {
	// From the project root, as a developer runs it: a source path
	// relative to the working directory resolves the same way.
	cmd := exec.Command(r.program, "--format=json1", "--severity=warning", ctx.Path)
	cmd.Dir = ctx.ProjectRoot
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	// Exit status 1 means findings; anything else is a failure.
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || exit.ExitCode() != 1) {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	var report struct {
		Comments []shellcheckComment `json:"comments"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		return nil, fmt.Errorf("read shellcheck output: %w", err)
	}
	// A sourced file's own findings belong to its own check.
	comments := []shellcheckComment{}
	for _, c := range report.Comments {
		if c.File == ctx.Path {
			comments = append(comments, c)
		}
	}
	return comments, nil
}

var (
	shellcheckDirective = regexp.MustCompile(`#\s*shellcheck\s.*`)
	// sourceSetting is a source= or source-path= setting of a directive or an
	// rc file.
	sourceSetting = regexp.MustCompile(`\b(source|source-path)=(?:"([^"]*)"|'([^']*)'|(\S+))`)
	// sourceWord is in every script that sources a file, and in others.
	sourceWord = regexp.MustCompile(`source|\.[\s\\]`)
	// quotedEscape is a character bash takes the backslash from in double quotes.
	quotedEscape = regexp.MustCompile("\\\\(?:([$`\"\\\\])|\n)")
)

// inputs returns everything besides the script that shellcheck may read for it:
// its configuration, and what is at each place shellcheck looks for a file the
// script sources, directly or through others. Those places are the project
// root, where shellcheck runs, and every source-path, in which SCRIPTDIR is the
// directory of the script and not of the file that sources. Places and names
// are keyed as they are written, so the same tree in another worktree has the
// same inputs. known is false when shellcheck may read a file these leave out.
func (r *ShellcheckRule) inputs(ctx *core.FileContext) (inputs [][]byte, known bool, err error) {
	if os.Getenv("SHELLCHECK_OPTS") != "" {
		return nil, false, nil // it may name an rc file and search directories
	}
	config, err := shellcheckConfig(ctx.Path)
	if err != nil {
		return nil, false, err
	}
	inputs = append(inputs, config)
	var names []string
	places := []string{""}
	search := func(files, dirs []string) {
		for _, file := range files {
			names = append(names, file)
			if filepath.IsAbs(file) { // shellcheck looks for it inside each place first
				names = append(names, strings.TrimLeft(file, "/"))
			}
		}
		places = append(places, dirs...)
	}
	search(sourceSettings(string(config)))
	follow := func(content []byte) bool {
		files, dirs, ok := sourcedNames(string(content))
		search(files, dirs)
		return ok
	}
	if !follow(ctx.Content) {
		return nil, false, nil
	}
	// The files found add names and places, so the search goes on until it
	// brings none; both come from the text of files, so they run out.
	type lookup struct{ place, name string }
	seen := map[lookup]bool{}
	for searched := -1; searched < len(seen); {
		searched = len(seen)
		for _, place := range places {
			for _, name := range names {
				if seen[lookup{place, name}] {
					continue
				}
				seen[lookup{place, name}] = true
				content, found := contentAt(searchedPath(ctx, place, name))
				if !found {
					continue
				}
				inputs = append(inputs, []byte(place), []byte(name), content)
				if !follow(content) {
					return nil, false, nil
				}
			}
		}
	}
	return inputs, true, nil
}

// searchedPath returns the path at which shellcheck looks for the name in a
// source-path, or in the directory it runs in for the place "". The path is not
// cleaned: .. after a symlink leads out of the directory the symlink names.
func searchedPath(ctx *core.FileContext, place, name string) string {
	path := name
	if place != "" {
		path = place + "/" + name
	}
	if rest, ok := strings.CutPrefix(path, "SCRIPTDIR/"); ok {
		return filepath.Dir(ctx.Path) + "/" + rest
	}
	if filepath.IsAbs(path) {
		return path
	}
	return ctx.ProjectRoot + "/" + path
}

// sourcedNames returns the files a script asks shellcheck to follow, by the
// names shellcheck looks for: those of source and . commands and of source=
// directives, with the source-path values of its directives. ok is false for a
// script outside the bash grammar that seems to source something.
func sourcedNames(content string) (names, places []string, ok bool) {
	for _, directive := range shellcheckDirective.FindAllString(content, -1) {
		files, dirs := sourceSettings(directive)
		names, places = append(names, files...), append(places, dirs...)
	}
	if !sourceWord.MatchString(content) {
		return names, places, true
	}
	file := parseShellUnit(content)
	if file == nil {
		return nil, nil, false
	}
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		if command, _ := shellcmd.WordValue(call.Args[0]); command != "source" && command != "." {
			return true
		}
		args := call.Args[1:]
		if len(args) == 0 {
			return true
		}
		// The options are read as shellcheck reads them, not as bash does
		// (shellcmd.SourceFile): it skips one -- or one -p PATH and takes the
		// next word for the file, so -p PATH -- lib.sh makes it look for "--".
		switch option, _ := shellcmd.WordValue(args[0]); {
		case len(args) > 2 && option == "-p":
			args = args[2:]
		case len(args) > 1 && option == "--":
			args = args[1:]
		}
		if name := followedName(args[0]); name != "" {
			names = append(names, name)
		}
		return true
	})
	return names, places, true
}

// sourceSettings returns the source= and source-path= values in the text.
func sourceSettings(text string) (files, dirs []string) {
	for _, m := range sourceSetting.FindAllStringSubmatch(text, -1) {
		if value := m[2] + m[3] + m[4]; m[1] == "source" {
			files = append(files, value)
		} else {
			dirs = append(dirs, value)
		}
	}
	return files, dirs
}

// followedName returns the name shellcheck looks for when a script sources the
// word: shellcheck takes one expansion at its start followed by / for the
// current directory, and does not follow a word with any other ("").
func followedName(word *syntax.Word) string {
	var name strings.Builder
	expanded := false
	for _, part := range word.Parts {
		pieces := []syntax.WordPart{part}
		quoted, inQuotes := part.(*syntax.DblQuoted)
		if inQuotes {
			pieces = quoted.Parts
		}
		for _, piece := range pieces {
			switch p := piece.(type) {
			case *syntax.Lit:
				if inQuotes {
					name.WriteString(quotedEscape.ReplaceAllString(p.Value, "$1"))
				} else {
					name.WriteString(unescapeLit(p.Value))
				}
			case *syntax.SglQuoted:
				text, ok := followedSingleQuoted(p)
				if !ok {
					return ""
				}
				name.WriteString(text)
			default:
				if expanded || name.Len() > 0 {
					return ""
				}
				expanded = true
			}
		}
	}
	if !expanded {
		return name.String()
	}
	if !strings.HasPrefix(name.String(), "/") {
		return ""
	}
	return "." + name.String()
}

func followedSingleQuoted(p *syntax.SglQuoted) (string, bool) {
	if !p.Dollar {
		return p.Value, true
	}
	// expand.Literal fails only on a parameter, command or arithmetic
	// expansion, and $'…' holds none.
	text, err := expand.Literal(nil, &syntax.Word{Parts: []syntax.WordPart{p}})
	return text, err == nil
}

// shellcheckConfig returns the content of the rc file shellcheck reads for the
// script, nil without one: the nearest one in the directory of the file a
// symlink leads to and those above it, then the user's own.
func shellcheckConfig(script string) ([]byte, error) {
	script, err := filepath.EvalSymlinks(script)
	if err != nil {
		return nil, fmt.Errorf("resolve the script: %w", err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("locate the user's .shellcheckrc: %w", err)
	}
	userConfig, err := os.UserConfigDir()
	if err != nil {
		return nil, fmt.Errorf("locate the user's shellcheckrc: %w", err)
	}
	var files []string
	for dir, below := filepath.Dir(script), ""; dir != below; dir, below = filepath.Dir(dir), dir {
		files = append(files, filepath.Join(dir, ".shellcheckrc"), filepath.Join(dir, "shellcheckrc"))
	}
	files = append(files, filepath.Join(home, ".shellcheckrc"), filepath.Join(userConfig, "shellcheckrc"))
	for _, file := range files {
		if content, found := contentAt(file); found {
			return content, nil
		}
	}
	return nil, nil
}

// contentAt returns the content of the file at the path; found is false where
// shellcheck finds no file and looks on. What stands for the content of a file
// that cannot be read, or that is a pipe or a device, says so.
func contentAt(path string) (content []byte, found bool) {
	info, err := os.Stat(path)
	// shellcheck, too, looks on past a path it cannot stat.
	if err != nil || info.IsDir() { //nolint:masked-error-in-or-condition -- see above
		return nil, false
	}
	if !info.Mode().IsRegular() {
		return []byte(info.Mode().String()), true
	}
	content, err = os.ReadFile(path)
	if err != nil { //nolint:error-masking -- the error is the content: shellcheck stops at the file, and its text keys the cache
		return []byte(err.Error()), true
	}
	return content, true
}
