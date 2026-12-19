package shellrules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"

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

	mu    sync.Mutex
	named map[string]func() (map[string][]string, error) // by root: its files by name
}

// NewShellcheckRule creates the shellcheck rule.
func NewShellcheckRule() *ShellcheckRule {
	r := &ShellcheckRule{
		BaseRule: rules.NewBaseRule("shellcheck", "patterns",
			"Runs shellcheck on shell scripts (.sh, .bash, and files whose shebang runs a shell): its errors are high, its warnings medium",
			core.SeverityHigh),
		program: "shellcheck",
		named:   make(map[string]func() (map[string][]string, error)),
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
	sourceWord    = regexp.MustCompile(`(?m)(?:^|[\s;&|({` + "`" + `])(?:source|\.)\s`)
)

// inputs returns the contents of everything besides the script that
// shellcheck may read for it: the rc files that apply and the files it
// sources, directly or through them. Where shellcheck looks for a sourced
// file depends on the directories of the files on the way and on every
// source-path in force, so each file of the project with its name counts;
// outside the project, the one the name leads to from the sourcing file or
// the root. Names are relative to the root, so the same tree in another
// worktree has the same inputs. known is false when shellcheck may read a
// file these do not name.
func (r *ShellcheckRule) inputs(ctx *core.FileContext) (inputs [][]byte, known bool, err error) {
	if os.Getenv("SHELLCHECK_OPTS") != "" {
		return nil, false, nil // it may name an rc file and search directories
	}
	// shellcheck looks for .shellcheckrc from the file a symlink leads to.
	script, err := filepath.EvalSymlinks(ctx.Path)
	if err != nil {
		return nil, false, fmt.Errorf("resolve the script: %w", err)
	}
	rcFiles, err := shellcheckRCFiles(filepath.Dir(script))
	if err != nil {
		return nil, false, err
	}
	root, err := filepath.EvalSymlinks(ctx.ProjectRoot)
	if err != nil {
		return nil, false, fmt.Errorf("resolve the project root: %w", err)
	}
	var searched []string // values of source-path
	read := func(path string) (content []byte, err error) {
		content, err = readIfExists(path)
		if err != nil || content == nil {
			return nil, err // how many places there are depends on how deep the worktree lies
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil, fmt.Errorf("name a file shellcheck reads from the project root: %w", err)
		}
		inputs = append(inputs, []byte(rel), content)
		return content, nil
	}
	for _, rc := range rcFiles {
		content, err := read(rc)
		if err != nil {
			return nil, false, err
		}
		_, paths := sourceSettings(string(content))
		searched = append(searched, paths...)
	}
	// A file is told by its directory without symlinks and its name: another
	// spelling of the path leads shellcheck to the same files.
	seen := map[string]bool{}
	dirs := map[string]bool{}
	var follow func(dir string, content []byte) (bool, error)
	follow = func(dir string, content []byte) (bool, error) {
		names, paths, ok := sourcedNames(string(content))
		if !ok {
			return false, nil
		}
		searched = append(searched, paths...)
		dirs[dir] = true
		for _, name := range names {
			listed, err := r.filesNamed(root, filepath.Base(name))
			if err != nil {
				return false, err
			}
			candidates := append([]string{dir + "/" + name, root + "/" + name}, listed...)
			if filepath.IsAbs(name) {
				candidates = []string{name}
			}
			for _, candidate := range candidates {
				cut := strings.LastIndexByte(candidate, '/') + 1
				from, err := filepath.EvalSymlinks(candidate[:cut])
				if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
					continue
				}
				if err != nil {
					return false, fmt.Errorf("look up a file shellcheck reads: %w", err)
				}
				path := filepath.Join(from, candidate[cut:])
				if seen[path] {
					continue
				}
				seen[path] = true
				content, err := read(path)
				if err != nil {
					return false, err
				}
				if content == nil {
					continue
				}
				if ok, err := follow(from, content); !ok || err != nil {
					return false, err
				}
			}
		}
		return true, nil
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(ctx.Path))
	if err != nil {
		return nil, false, fmt.Errorf("resolve the script: %w", err)
	}
	if ok, err := follow(dir, ctx.Content); !ok || err != nil {
		return nil, false, err
	}
	for _, path := range searched {
		for dir := range dirs {
			if !searchedInside(root, dir, path) {
				return nil, false, nil
			}
		}
	}
	return inputs, true, nil
}

// sourcedNames returns the files a script asks shellcheck to follow, by the
// names shellcheck looks for: those of source and . commands and of source=
// directives, with the source-path values of its directives. ok is false for a
// script outside the bash grammar that seems to source something.
func sourcedNames(content string) (names, paths []string, ok bool) {
	for _, directive := range shellcheckDirective.FindAllString(content, -1) {
		files, dirs := sourceSettings(directive)
		names, paths = append(names, files...), append(paths, dirs...)
	}
	if !sourceWord.MatchString(content) {
		return names, paths, true
	}
	file := parseShellUnit(content)
	if file == nil {
		return nil, nil, false
	}
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) < 2 || call.Args[0].Lit() != "source" && call.Args[0].Lit() != "." {
			return true
		}
		arg := call.Args[1]
		if arg.Lit() == "--" && len(call.Args) > 2 {
			arg = call.Args[2]
		}
		if name := followedName(arg); name != "" {
			names = append(names, name)
		}
		return true
	})
	return names, paths, true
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
	parts := word.Parts
	if quoted, ok := parts[0].(*syntax.DblQuoted); ok {
		parts = append(slices.Clone(quoted.Parts), parts[1:]...)
	}
	if len(parts) == 0 {
		return ""
	}
	prefix := ""
	switch parts[0].(type) {
	case *syntax.Lit, *syntax.SglQuoted, *syntax.DblQuoted:
	default:
		prefix, parts = ".", parts[1:]
	}
	var name strings.Builder
	for _, part := range parts {
		word := &syntax.Word{Parts: []syntax.WordPart{part}}
		text, ok := wordValue(word)
		if !ok {
			return ""
		}
		if quoted, ok := part.(*syntax.SglQuoted); ok && quoted.Dollar {
			var err error
			if text, err = expand.Literal(nil, word); err != nil {
				return "" // $'…' holds nothing to expand
			}
		}
		name.WriteString(text)
	}
	if prefix != "" && !strings.HasPrefix(name.String(), "/") {
		return ""
	}
	return prefix + name.String()
}

// searchedInside reports whether a source-path value leads a file in dir to a
// directory whose files filesNamed knows.
func searchedInside(root, dir, path string) bool {
	if rest, ok := strings.CutPrefix(path+"/", "SCRIPTDIR/"); ok {
		path = dir + "/" + rest
	} else if !filepath.IsAbs(path) {
		path = root + "/" + path
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	rel, err := filepath.Rel(root, path)
	return err == nil && filepath.IsLocal(rel) && !slices.ContainsFunc(strings.Split(rel, "/"), unlistedDir)
}

// unlistedDir reports a directory filesNamed does not look into.
func unlistedDir(name string) bool { return name == ".git" || name == "node_modules" }

// filesNamed returns the files of the project with the name, in the order of
// their paths.
func (r *ShellcheckRule) filesNamed(root, name string) ([]string, error) {
	r.mu.Lock()
	list, ok := r.named[root]
	if !ok {
		list = sync.OnceValues(func() (map[string][]string, error) { return filesByName(root) })
		r.named[root] = list
	}
	r.mu.Unlock()
	files, err := list()
	return files[name], err
}

func filesByName(root string) (map[string][]string, error) {
	files := make(map[string][]string)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		switch {
		case errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission):
			return nil // shellcheck cannot read it either
		case err != nil:
			return err
		case !entry.IsDir():
			files[entry.Name()] = append(files[entry.Name()], path)
		case path != root && unlistedDir(entry.Name()):
			return filepath.SkipDir
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list the project files shellcheck may read: %w", err)
	}
	return files, nil
}

// shellcheckRCFiles are the configuration files shellcheck may read for a
// script in dir: .shellcheckrc or shellcheckrc in dir and every directory above
// it, and the user's own.
func shellcheckRCFiles(dir string) ([]string, error) {
	var files []string
	for {
		files = append(files, filepath.Join(dir, ".shellcheckrc"), filepath.Join(dir, "shellcheckrc"))
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("locate the user's .shellcheckrc: %w", err)
	}
	config, err := os.UserConfigDir()
	if err != nil {
		return nil, fmt.Errorf("locate the user's shellcheckrc: %w", err)
	}
	return append(files, filepath.Join(home, ".shellcheckrc"), filepath.Join(config, "shellcheckrc")), nil
}

// readIfExists returns a file's content, or nil when there is no such
// file: a missing file is part of the input too.
func readIfExists(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("look up a file shellcheck reads: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, nil
	}
	return os.ReadFile(path)
}
