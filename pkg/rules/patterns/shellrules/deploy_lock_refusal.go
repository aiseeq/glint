package shellrules

import (
	"bytes"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/aiseeq/akit/v2/shellcmd"
	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
	"mvdan.cc/sh/v3/syntax"
)

// lockRefusalRule reports a deploy that gives up on a busy lock after tests,
// a build or the transfer of an image: the work is lost, and the next deploy
// repeats it. A refusal before any work costs nothing and is not reported.
type lockRefusalRule struct {
	*rules.BaseRule
	refusals map[string]map[int]string // path -> line of flock -> the work before it
}

func init() {
	r := &lockRefusalRule{BaseRule: rules.NewBaseRule("deploy-lost-to-busy-lock", "patterns",
		"Detects a deploy script that exits on a busy lock (flock -n, flock -w) after tests, a build or the transfer of an image, its own or of the script that runs it — the finished work is thrown away",
		core.SeverityHigh)}
	r.ResetState()
	rules.Register(r)
}

// ResetState drops the findings.
func (r *lockRefusalRule) ResetState() { r.refusals = make(map[string]map[int]string) }

// ReportsOn reports whether this rule can report on this file.
func (r *lockRefusalRule) ReportsOn(ctx *core.FileContext) bool { return ctx.IsShellFile() }

// scriptName is the name of a shell script in a text.
var scriptName = regexp.MustCompile(`[A-Za-z0-9_.-]+\.(?:sh|bash)\b`)

// UseProjectFiles follows every script of the root that reaches a lock.
func (r *lockRefusalRule) UseProjectFiles(files []*core.FileContext) {
	r.ResetState()
	var reach []*core.FileContext
	names := make(map[string][]string)               // base name -> the scripts with it
	mentions := make(map[string][]*core.FileContext) // base name -> the scripts that name it
	for _, ctx := range files {
		if !ctx.IsShellFile() || testScript.MatchString(ctx.RelPath) {
			continue
		}
		base := path.Base(ctx.RelPath)
		names[base] = append(names[base], ctx.RelPath)
		if bytes.Contains(ctx.Content, []byte("flock")) {
			reach = append(reach, ctx)
		}
	}
	if len(reach) == 0 {
		return
	}
	seen := make(map[string]bool)
	for _, ctx := range reach {
		seen[ctx.RelPath] = true
	}
	for _, ctx := range files {
		if names[path.Base(ctx.RelPath)] == nil {
			continue
		}
		for _, name := range scriptName.FindAllString(string(ctx.Content), -1) {
			mentions[name] = append(mentions[name], ctx)
		}
	}
	// The scripts with a lock, then those that name one of them.
	for i := 0; i < len(reach); i++ {
		name := path.Base(reach[i].RelPath)
		for _, ctx := range mentions[name] {
			if !seen[ctx.RelPath] {
				seen[ctx.RelPath] = true
				reach = append(reach, ctx)
			}
		}
		delete(mentions, name)
	}
	parsed := make(map[string]*lockScript, len(reach))
	for _, ctx := range reach {
		if file, err := syntax.NewParser().Parse(strings.NewReader(string(ctx.Content)), ""); err == nil {
			parsed[ctx.RelPath] = &lockScript{ctx: ctx, file: file, text: string(ctx.Content), calls: make(map[*syntax.Stmt][]shellcmd.Call)}
		}
	}
	w := &lockWalk{rule: r, scripts: parsed, names: names, entries: make(map[lockEntry]lockState)}
	for _, ctx := range reach {
		if script := parsed[ctx.RelPath]; script != nil {
			w.script(script, "")
		}
	}
}

// AnalyzeFile reports the refusals found in a script.
func (r *lockRefusalRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	src := &patternkit.ShellSource{Ctx: ctx}
	var out []*core.Violation
	for line, work := range r.refusals[ctx.RelPath] {
		out = appendReport(out, src.Report(r, line,
			"The deploy gives up on a busy lock after the work at "+work+" — that work is lost, and the next deploy repeats it",
			"Take the lock before the work, or wait for it: loop on flock -w N and print that the lock is busy"))
	}
	slices.SortFunc(out, func(a, b *core.Violation) int { return a.Line - b.Line })
	return out
}

// lockScript is a parsed script.
type lockScript struct {
	ctx   *core.FileContext
	file  *syntax.File
	text  string
	calls map[*syntax.Stmt][]shellcmd.Call
}

// lockFunc is a function with the script that declares it.
type lockFunc struct {
	script *lockScript
	body   *syntax.Stmt
}

// lockWalk follows a script in the order it runs: functions where they are
// called, scripts where they are run.
type lockWalk struct {
	rule    *lockRefusalRule
	scripts map[string]*lockScript
	names   map[string][]string     // base name -> the scripts of the root with it
	entries map[lockEntry]lockState // what a walked way in led to
	stack   []any                   // the scripts and function bodies being walked
	waits   int                     // above 0 in a subshell or a loop condition: a refusal there is an answer
}

// lockState is what a path through a script has done by now.
type lockState struct {
	work string // the place of the last work, "" before any
	left string // exit or return: the path has left the script or the function
}

var deployPath = regexp.MustCompile(`(?:^|[-_/])(?:deploy(?:ment|ments)?|rollout|release)(?:[-_./]|$)`)

// deploys reports that a script being walked is named a deploy.
func (w *lockWalk) deploys() bool {
	return slices.ContainsFunc(w.stack, func(node any) bool {
		s, ok := node.(*lockScript)
		return ok && deployPath.MatchString(s.ctx.RelPath)
	})
}

// script walks a script from its first line and returns the work done.
func (w *lockWalk) script(s *lockScript, work string) string {
	return w.enter(s, lockState{work: work}, func(st lockState) lockState {
		return w.stmts(s, map[string]lockFunc{}, s.file.Stmts, st)
	}).work
}

// lockEntry is one way to enter a script or a function.
type lockEntry struct {
	node          any
	work          string
	waits, deploy bool
}

// enter walks a script or a function body, once for each way to enter it.
func (w *lockWalk) enter(node any, st lockState, walk func(lockState) lockState) lockState {
	if len(w.stack) > 16 || slices.Contains(w.stack, node) {
		return st
	}
	w.stack = append(w.stack, node)
	defer func() { w.stack = w.stack[:len(w.stack)-1] }()
	key := lockEntry{node: node, work: st.work, waits: w.waits > 0, deploy: w.deploys()}
	if after, ok := w.entries[key]; ok {
		return after
	}
	after := walk(st)
	w.entries[key] = after
	return after
}

func (w *lockWalk) stmts(s *lockScript, funcs map[string]lockFunc, list []*syntax.Stmt, st lockState) lockState {
	for _, stmt := range list {
		if st.left != "" {
			break
		}
		if _, ok := w.stack[len(w.stack)-1].(*lockScript); ok && s.errexitAt(stmt) {
			w.bareTry(s, stmt, st)
		}
		st = w.stmt(s, funcs, stmt, st)
	}
	return st
}

// errexitAt reports a script that ends when the statement fails: the last
// set before it turned errexit on.
func (s *lockScript) errexitAt(stmt *syntax.Stmt) bool {
	sets := errexitSet.FindAllString(s.text[:stmt.Pos().Offset()], -1)
	return len(sets) > 0 && !strings.Contains(sets[len(sets)-1], "+")
}

// bareTry records flock -n 9 on its own under set -e.
func (w *lockWalk) bareTry(s *lockScript, stmt *syntax.Stmt, st lockState) {
	name, args := stmtWords(stmt)
	if name == "flock" && !stmt.Negated && givesUp(args) && lockDescriptor.MatchString(args[len(args)-1]) {
		w.record(s, int(stmt.Cmd.Pos().Line()), st)
	}
}

// join is the state after one of two paths: the one that goes on, and of
// two such the one that has done less.
func join(a, b lockState) lockState {
	if a.left != "" || b.left == "" && b.work == "" {
		return b
	}
	return a
}

func (w *lockWalk) stmt(s *lockScript, funcs map[string]lockFunc, stmt *syntax.Stmt, st lockState) lockState {
	inner := func(list []*syntax.Stmt) lockState { // a subshell or a loop: its exit is not the script's
		after := w.stmts(s, funcs, list, st)
		after.left = ""
		return after
	}
	switch cmd := stmt.Cmd.(type) {
	case *syntax.FuncDecl:
		funcs[cmd.Name.Value] = lockFunc{script: s, body: cmd.Body}
		return st
	case *syntax.Block:
		return w.stmts(s, funcs, cmd.Stmts, st)
	case *syntax.Subshell:
		w.waits++
		defer func() { w.waits-- }()
		return inner(cmd.Stmts)
	case *syntax.IfClause:
		return w.ifClause(s, funcs, cmd, st)
	case *syntax.WhileClause:
		w.waits++
		st = w.stmts(s, funcs, cmd.Cond, st)
		w.waits--
		return inner(cmd.Do)
	case *syntax.ForClause:
		return inner(cmd.Do)
	case *syntax.CaseClause:
		out := st
		if slices.ContainsFunc(cmd.Items, func(item *syntax.CaseItem) bool { return item.Patterns[0].Lit() == "*" }) {
			out.left = "exit" // one of the branches runs
		}
		for _, item := range cmd.Items {
			out = join(out, w.stmts(s, funcs, item.Stmts, st))
		}
		return out
	case *syntax.TimeClause:
		if cmd.Stmt != nil {
			return w.stmt(s, funcs, cmd.Stmt, st)
		}
		return st
	case *syntax.BinaryCmd:
		if cmd.Op == syntax.OrStmt && !cmd.X.Negated {
			w.refusal(s, funcs, cmd.X, []*syntax.Stmt{cmd.Y}, st)
		}
		left := w.stmt(s, funcs, cmd.X, st)
		if cmd.Op == syntax.Pipe || cmd.Op == syntax.PipeAll {
			left.left = ""
			right := w.stmt(s, funcs, cmd.Y, left)
			right.left = ""
			return right
		}
		if left.left == "" {
			w.stmt(s, funcs, cmd.Y, left)
		}
		return left
	case nil:
		return st
	}
	return w.simple(s, funcs, stmt, st)
}

func (w *lockWalk) ifClause(s *lockScript, funcs map[string]lockFunc, clause *syntax.IfClause, st lockState) lockState {
	if len(clause.Cond) > 0 {
		cond := clause.Cond[len(clause.Cond)-1]
		busy := clause.Then
		if !cond.Negated {
			busy = nil
			if clause.Else != nil {
				busy = clause.Else.Then
			}
		}
		w.refusal(s, funcs, cond, busy, st)
		st = w.stmts(s, funcs, clause.Cond, st)
	}
	then := w.stmts(s, funcs, clause.Then, st)
	if len(clause.Cond) == 0 { // the else branch itself
		return then
	}
	if clause.Else == nil {
		return join(st, then)
	}
	return join(then, w.ifClause(s, funcs, clause.Else, st))
}

var (
	commandName = regexp.MustCompile(`[A-Za-z0-9_.-]+`)
	// workName is a word of a command that may do work or run a script.
	workName = regexp.MustCompile(`^(?:go|graft|npm|pnpm|yarn|bun|npx|bunx|jest|vitest|pytest|tox|ansible-playbook|playwright|next|vite|cargo|make|docker|docker-compose|podman)$|\.(?:sh|bash)$`)
)

// simple reads a command that is no compound one.
func (w *lockWalk) simple(s *lockScript, funcs map[string]lockFunc, stmt *syntax.Stmt, st lockState) lockState {
	name, args := stmtWords(stmt)
	switch name {
	case "exit", "return":
		st.left = name
		return st
	case "trap":
		return st
	case "source", ".":
		if file, ok := shellcmd.SourceFile(args); ok {
			if sourced := w.find(s, strings.Trim(args[file], `"'`)); sourced != nil && !slices.Contains(w.stack, any(sourced)) {
				w.stack = append(w.stack, sourced)
				st = w.stmts(sourced, funcs, sourced.file.Stmts, st)
				w.stack = w.stack[:len(w.stack)-1]
			}
		}
		return st
	}
	calls, ok := s.calls[stmt]
	if !ok {
		text := s.stmtText(stmt)
		if !slices.ContainsFunc(commandName.FindAllString(text, -1), func(name string) bool {
			_, isFunc := funcs[name]
			return isFunc || workName.MatchString(name)
		}) {
			return st // nothing there to follow: reading its calls costs a parse
		}
		calls = shellCalls(text)
		s.calls[stmt] = calls
	}
	for i := range calls {
		call := &calls[i]
		if f, ok := funcs[call.Name]; ok {
			after := w.enter(f.body, st, func(st lockState) lockState { return w.stmt(f.script, funcs, f.body, st) })
			if st.work = after.work; after.left == "exit" {
				st.left = after.left
				return st
			}
			continue
		}
		if script := w.find(s, calledScript(call)); script != nil {
			st.work = w.script(script, st.work)
			continue
		}
		if runsWork(call) || movesImage(call) {
			st.work = s.place(stmt)
		}
	}
	return st
}

// refusal records a lock try that fails into an exit after some work.
func (w *lockWalk) refusal(s *lockScript, funcs map[string]lockFunc, try *syntax.Stmt, busy []*syntax.Stmt, st lockState) {
	if in, line := lockTry(s, funcs, try, 0); in != nil && exits(funcs, busy, 0, "exit") {
		w.record(in, line, st)
	}
}

// record keeps a refusal that ends a deploy after some work.
func (w *lockWalk) record(in *lockScript, line int, st lockState) {
	if st.work == "" || w.waits > 0 || !w.deploys() {
		return
	}
	found := w.rule.refusals[in.ctx.RelPath]
	if found == nil {
		found = make(map[int]string)
		w.rule.refusals[in.ctx.RelPath] = found
	}
	if have, ok := found[line]; !ok || st.work < have { // the same one whatever script comes first
		found[line] = st.work
	}
}

// lockTry returns the place of the flock that a command tries without
// waiting for it to the end, itself or in the function it calls.
func lockTry(s *lockScript, funcs map[string]lockFunc, stmt *syntax.Stmt, depth int) (*lockScript, int) {
	if depth > 4 {
		return nil, 0
	}
	name, args := stmtWords(stmt)
	if name == "flock" && givesUp(args) {
		return s, int(stmt.Cmd.Pos().Line())
	}
	f, ok := funcs[name]
	if !ok {
		return nil, 0
	}
	body, ok := f.body.Cmd.(*syntax.Block)
	if !ok {
		return nil, 0
	}
	for i, inner := range body.Stmts {
		if i == len(body.Stmts)-1 { // the status of the function
			if in, line := lockTry(f.script, funcs, inner, depth+1); in != nil {
				return in, line
			}
		}
		or, ok := inner.Cmd.(*syntax.BinaryCmd)
		if ok && or.Op == syntax.OrStmt && exits(funcs, []*syntax.Stmt{or.Y}, 0, "return") {
			if in, line := lockTry(f.script, funcs, or.X, depth+1); in != nil {
				return in, line
			}
		}
	}
	return nil, 0
}

var (
	errexitSet     = regexp.MustCompile(`(?m)^#!.*sh\s+-[a-z]*e|(?:^|;)[ \t]*set\s+[-+](?:[a-z]*e|o\s+errexit)`)
	lockDescriptor = regexp.MustCompile(`^(?:\d+|"?\$\{?\w*(?:fd|FD)\w*\}?"?)$`)
)

var flockLimit = regexp.MustCompile(`^(?:-[a-zA-Z]*[nw][0-9.]*|--(?:nonblock|nb|wait|timeout)(?:=.*)?)$`)

// givesUp reports flock options that do not wait for the lock to the end.
func givesUp(args []string) bool {
	for i := 0; i < len(args) && strings.HasPrefix(args[i], "-"); i++ {
		if flockLimit.MatchString(args[i]) {
			return true
		}
		if args[i] == "-E" || args[i] == "--conflict-exit-code" {
			i++
		}
	}
	return false
}

// exits reports statements that leave with a status other than 0 by one of
// the commands, themselves or in a function they call.
func exits(funcs map[string]lockFunc, list []*syntax.Stmt, depth int, by ...string) bool {
	found := false
	for _, stmt := range list {
		syntax.Walk(stmt, func(n syntax.Node) bool {
			switch n := n.(type) {
			case *syntax.FuncDecl, *syntax.Subshell, *syntax.CmdSubst:
				return false
			case *syntax.Stmt:
				name, args := stmtWords(n)
				if slices.Contains(by, name) && (len(args) == 0 || strings.Trim(args[0], "0") != "") {
					found = true
				}
				if f, ok := funcs[name]; ok && depth < 4 && exits(funcs, []*syntax.Stmt{f.body}, depth+1, "exit") {
					found = true
				}
			}
			return !found
		})
	}
	return found
}

// stmtWords returns the name of a simple command and the source of its
// arguments, quotes of a plain word dropped.
func stmtWords(stmt *syntax.Stmt) (string, []string) {
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 {
		return "", nil
	}
	words := make([]string, len(call.Args))
	for i, word := range call.Args {
		if words[i] = word.Lit(); words[i] == "" {
			var b strings.Builder
			if syntax.NewPrinter().Print(&b, word) == nil {
				words[i] = b.String()
			}
		}
	}
	return words[0], words[1:]
}

// movesImage reports a transfer of a docker image.
func movesImage(call *shellcmd.Call) bool {
	return (call.Name == "docker" || call.Name == "podman") && len(call.Args) > 0 &&
		slices.Contains([]string{"save", "load", "push"}, call.Args[0])
}

// find returns the script of the root a word names: by its path, next to the
// caller, or the only one of its base name.
func (w *lockWalk) find(from *lockScript, word string) *lockScript {
	if word == "" {
		return nil
	}
	base := path.Base(word)
	if s := w.scripts[path.Join(path.Dir(from.ctx.RelPath), base)]; s != nil && !strings.Contains(path.Clean(word), "/") {
		return s
	}
	same := w.names[base]
	for _, rel := range same {
		if strings.HasSuffix("/"+path.Clean(word), "/"+rel) {
			return w.scripts[rel]
		}
	}
	if len(same) == 1 {
		return w.scripts[same[0]]
	}
	return w.scripts[path.Join(path.Dir(from.ctx.RelPath), base)]
}

// stmtText returns the source of a statement with its heredocs.
func (s *lockScript) stmtText(stmt *syntax.Stmt) string {
	end := stmt.End().Offset()
	for _, redir := range stmt.Redirs {
		if redir.Hdoc != nil {
			// The delimiter closes the heredoc on the line after its body.
			end = max(end, redir.Hdoc.End().Offset()+uint(len(s.text[redir.Word.Pos().Offset():redir.Word.End().Offset()]))+1)
		}
	}
	return s.text[stmt.Pos().Offset():min(end, uint(len(s.text)))]
}

func (s *lockScript) place(stmt *syntax.Stmt) string {
	return s.ctx.RelPath + ":" + strconv.Itoa(int(stmt.Pos().Line()))
}
