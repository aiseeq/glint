package shellrules

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
	"mvdan.cc/sh/v3/syntax"
)

type emptyCaptureUse struct {
	offset int
}
type emptyCaptureKey struct {
	name string
}
type emptyTestWord struct {
	word     *syntax.Word
	pos      int
	neg      bool
	producer string
}
type emptyMapfileCapture struct {
	name     string
	offset   int
	producer string
}
type emptyCaptureReport struct {
	r     *shellRule
	src   *patternkit.ShellSource
	unit  patternkit.ShellLine
	facts *shellFacts
	out   []*core.Violation
	seen  map[int]bool
}

func emptyCapturePipeFindings(r *shellRule, src *patternkit.ShellSource, unit patternkit.ShellLine, facts *shellFacts) []*core.Violation {
	report := emptyCaptureReport{r: r, src: src, unit: unit, facts: facts, seen: make(map[int]bool)}
	tests, loops, rejected := collectEmptyCaptureConsumers(facts.tree)
	uses := reportEmptyTestConsumers(&report, facts, tests, rejected)
	reportEmptyAssignments(&report, facts, uses)
	for _, item := range loops {
		report.add(item.offset, item.producer, "a for-loop word list", nil)
	}
	sort.SliceStable(report.out, func(i, j int) bool {
		if report.out[i].Line == report.out[j].Line {
			return report.out[i].Column < report.out[j].Column
		}
		return report.out[i].Line < report.out[j].Line
	})
	return report.out
}

func (r *emptyCaptureReport) add(offset int, producer, form string, assignment *syntax.Assign) {
	if r.seen[offset] {
		return
	}
	r.seen[offset] = true
	message := "A failed " + producer + " pipeline can leave an empty substitution that passes an emptiness check as success in " + form
	if form == "a for-loop word list" {
		message = "A failed " + producer + " pipeline can leave an empty substitution that makes the for-loop word list empty, so the loop body is skipped"
	}
	hint := "Capture the producer alone and check its status, for example files=$("
	if r.src.Make {
		hint = "Capture the producer alone and check its status, for example files=$$("
	}
	hint += producer + " ...) || exit 1; filter the captured value afterward"
	if assignment != nil && r.facts.hasSpan(r.facts.declarations, int(assignment.Pos().Offset())) {
		if strings.Contains(r.unit.Text[max(0, int(assignment.Pos().Offset())-16):int(assignment.Pos().Offset())], "readonly") {
			hint = assignment.Name.Value + "=$("
			if r.src.Make {
				hint = assignment.Name.Value + "=$$("
			}
			hint += producer + " ...) || exit 1; readonly " + assignment.Name.Value
		} else {
			hint = "Separate declaration and assignment, for example local " + assignment.Name.Value + "; " + assignment.Name.Value + "=$("
			if r.src.Make {
				hint = "Separate declaration and assignment, for example local " + assignment.Name.Value + "; " + assignment.Name.Value + "=$$("
			}
			hint += producer + " ...) || exit 1; filter the captured value afterward"
		}
	} else if form == "an assignment checked for emptiness" {
		hint += "; errexit together with pipefail before the assignment also checks the pipeline"
	}
	r.out = appendReport(r.out, r.src.Report(r.r, r.unit.LineAt(offset), message, hint))
}

type emptyLoopUse struct {
	offset   int
	producer string
}

func collectEmptyCaptureConsumers(tree *syntax.File) ([]emptyTestWord, []emptyLoopUse, []textSpan) {
	var tests []emptyTestWord
	var loops []emptyLoopUse
	var mapfiles []emptyMapfileCapture
	var rejected []textSpan
	var ancestors []syntax.Node
	var negatedStack []bool
	negatedDepth := 0
	exitingHelpers := exitingFunctionNames(tree)
	syntax.Walk(tree, func(node syntax.Node) bool {
		if node == nil {
			if negatedStack[len(negatedStack)-1] {
				negatedDepth--
			}
			negatedStack = negatedStack[:len(negatedStack)-1]
			ancestors = ancestors[:len(ancestors)-1]
			return true
		}
		collectRejectedConsumer(node, exitingHelpers, &rejected)
		collectEmptyTestConsumer(node, negatedDepth > 0, &tests)
		collectMapfileConsumer(node, &mapfiles)
		collectForListConsumer(node, ancestors, &loops)
		isNegated := false
		if stmt, ok := node.(*syntax.Stmt); ok && stmt.Negated {
			isNegated = true
			negatedDepth++
		}
		negatedStack = append(negatedStack, isNegated)
		ancestors = append(ancestors, node)
		return true
	})
	for _, test := range tests {
		if !isLengthTestWord(test.word) {
			continue
		}
		for _, name := range wordVariableNames(test.word) {
			for _, capture := range mapfiles {
				if capture.name == name && test.pos > capture.offset {
					tests = append(tests, emptyTestWord{pos: capture.offset, producer: capture.producer})
				}
			}
		}
	}
	return tests, loops, mergeSpans(rejected)
}

func collectRejectedConsumer(node syntax.Node, helpers map[string]bool, rejected *[]textSpan) {
	switch x := node.(type) {
	case *syntax.IfClause:
		if branchExitsNonzero(x.Then, helpers) {
			for _, cond := range x.Cond {
				*rejected = append(*rejected, textSpan{int(cond.Pos().Offset()), int(cond.End().Offset())})
			}
		}
	case *syntax.BinaryCmd:
		if x.Op == syntax.AndStmt && branchExitsNonzero([]*syntax.Stmt{x.Y}, helpers) {
			*rejected = append(*rejected, textSpan{int(x.X.Pos().Offset()), int(x.X.End().Offset())})
		}
	}
}

func collectEmptyTestConsumer(node syntax.Node, negated bool, tests *[]emptyTestWord) {
	switch node.(type) {
	case *syntax.CallExpr, *syntax.TestClause:
	default:
		return
	}
	pos := int(node.Pos().Offset())
	eachEmptyTestWord(node, func(word *syntax.Word) {
		*tests = append(*tests, emptyTestWord{word: word, pos: pos, neg: negated})
	})
	collectLengthTestWords(node, pos, negated, tests)
}

func collectMapfileConsumer(node syntax.Node, captures *[]emptyMapfileCapture) {
	stmt, ok := node.(*syntax.Stmt)
	if !ok {
		return
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) < 2 {
		return
	}
	name := wordLit(call.Args[0])
	if name != "mapfile" && name != "readarray" {
		return
	}
	arrayName := wordLit(call.Args[len(call.Args)-1])
	if strings.HasPrefix(arrayName, "-") || arrayName == "" {
		arrayName = "MAPFILE"
	}
	for _, redir := range stmt.Redirs {
		if redir.Word == nil {
			continue
		}
		syntax.Walk(redir.Word, func(n syntax.Node) bool {
			proc, ok := n.(*syntax.ProcSubst)
			if ok {
				if producer, found := failedPipelineProducer(proc.Stmts); found {
					*captures = append(*captures, emptyMapfileCapture{name: arrayName, offset: int(stmt.Pos().Offset()), producer: producer})
				}
				return false
			}
			return true
		})
	}
}

func collectLengthTestWords(node syntax.Node, pos int, negated bool, tests *[]emptyTestWord) {
	var words []*syntax.Word
	switch x := node.(type) {
	case *syntax.TestClause:
		if b, ok := x.X.(*syntax.BinaryTest); ok && b.Op == syntax.TsMatch {
			if isZeroWord(b.X) {
				if w, ok := b.Y.(*syntax.Word); ok {
					words = append(words, w)
				}
			}
			if isZeroWord(b.Y) {
				if w, ok := b.X.(*syntax.Word); ok {
					words = append(words, w)
				}
			}
		}
	case *syntax.CallExpr:
		if len(x.Args) >= 4 && (wordLit(x.Args[0]) == "test" || wordLit(x.Args[0]) == "[") {
			for i := 1; i+2 < len(x.Args); i++ {
				if wordLit(x.Args[i+1]) == "-eq" && wordLit(x.Args[i+2]) == "0" && isLengthWord(x.Args[i]) {
					words = append(words, x.Args[i])
				}
				if wordLit(x.Args[i+1]) == "-eq" && wordLit(x.Args[i]) == "0" && isLengthWord(x.Args[i+2]) {
					words = append(words, x.Args[i+2])
				}
			}
		}
	}
	for _, word := range words {
		*tests = append(*tests, emptyTestWord{word: word, pos: pos, neg: negated})
	}
}

func isZeroWord(expr syntax.TestExpr) bool {
	w, ok := expr.(*syntax.Word)
	return ok && wordLit(w) == ""
}

func isLengthWord(word *syntax.Word) bool {
	if word == nil {
		return false
	}
	length := false
	syntax.Walk(word, func(n syntax.Node) bool {
		if p, ok := n.(*syntax.ParamExp); ok && p.Length {
			length = true
		}
		return true
	})
	return length
}

func isLengthTestWord(word *syntax.Word) bool {
	if word == nil {
		return false
	}
	isLength := false
	syntax.Walk(word, func(n syntax.Node) bool {
		if p, ok := n.(*syntax.ParamExp); ok && p.Length {
			isLength = true
		}
		return true
	})
	return isLength
}

func collectForListConsumer(node syntax.Node, ancestors []syntax.Node, loops *[]emptyLoopUse) {
	subst, ok := node.(*syntax.CmdSubst)
	if !ok {
		return
	}
	var clauses []*syntax.ForClause
	for _, ancestor := range ancestors {
		if _, nested := ancestor.(*syntax.CmdSubst); nested {
			return
		}
		if clause, isFor := ancestor.(*syntax.ForClause); isFor {
			clauses = append(clauses, clause)
		}
	}
	if !inForWordList(clauses, subst) {
		return
	}
	if producer, ok := substFailedProducer(subst); ok {
		*loops = append(*loops, emptyLoopUse{int(subst.Pos().Offset()), producer})
	}
}

func reportEmptyTestConsumers(report *emptyCaptureReport, facts *shellFacts, tests []emptyTestWord, rejected []textSpan) map[emptyCaptureKey][]emptyCaptureUse {
	uses := make(map[emptyCaptureKey][]emptyCaptureUse)
	for _, test := range tests {
		if test.neg || facts.hasSpan(rejected, test.pos) {
			continue
		}
		if test.producer != "" {
			report.add(test.pos, test.producer, "an emptiness check", nil)
		}
		if test.word != nil {
			if subst := findCmdSubst(test.word); subst != nil {
				if producer, ok := substFailedProducer(subst); ok {
					report.add(int(subst.Pos().Offset()), producer, "a -z emptiness test", nil)
				}
			}
			addVariableTestUses(uses, report.unit, test)
		}
	}
	return uses
}

func addVariableTestUses(uses map[emptyCaptureKey][]emptyCaptureUse, unit patternkit.ShellLine, test emptyTestWord) {
	_ = unit
	for _, name := range wordVariableNames(test.word) {
		key := emptyCaptureKey{name: name}
		uses[key] = append(uses[key], emptyCaptureUse{offset: test.pos})
	}
}

func reportEmptyAssignments(report *emptyCaptureReport, facts *shellFacts, uses map[emptyCaptureKey][]emptyCaptureUse) {
	reassigned := captureOffsetsByName(facts.captures)
	tested := make(map[string][]int, len(uses))
	for key, list := range uses {
		offsets := make([]int, len(list))
		for i, use := range list {
			offsets[i] = use.offset
		}
		sort.Ints(offsets)
		tested[key.name] = offsets
	}
	for _, a := range facts.captures {
		if a == nil || a.Name == nil || a.Value == nil {
			continue
		}
		subst := findCmdSubst(a.Value)
		if subst == nil {
			continue
		}
		producer, ok := substFailedProducer(subst)
		if !ok || assignmentStatusChecked(report.unit.Text, int(a.End().Offset()), a.Name.Value) || facts.inCondition(int(a.Pos().Offset())) {
			continue
		}
		if assignmentSafeFromErrexit(report, a) || !assignmentHasEmptyTest(tested[a.Name.Value], reassigned[a.Name.Value], a) {
			continue
		}
		report.add(int(a.Pos().Offset()), producer, "an assignment checked for emptiness", a)
	}
}

func assignmentSafeFromErrexit(report *emptyCaptureReport, assignment *syntax.Assign) bool {
	offset := int(assignment.Pos().Offset())
	return !report.facts.hasSpan(report.facts.declarations, offset) && report.facts.options.strictAt(offset)
}

// captureOffsetsByName returns the offsets of the captures of each name in
// order, so a capture finds the next one of its name by a binary search.
func captureOffsetsByName(captures []*syntax.Assign) map[string][]int {
	offsets := map[string][]int{}
	for _, a := range captures {
		if a != nil && a.Name != nil {
			offsets[a.Name.Value] = append(offsets[a.Name.Value], int(a.Pos().Offset()))
		}
	}
	for _, list := range offsets {
		sort.Ints(list)
	}
	return offsets
}

// assignmentHasEmptyTest reports an emptiness test of the assigned name
// after the assignment and before the next capture of the name: tested and
// reassigned are the sorted offsets of the name's tests and captures.
func assignmentHasEmptyTest(tested, reassigned []int, assignment *syntax.Assign) bool {
	start := int(assignment.End().Offset())
	end := int(^uint(0) >> 1)
	if i := sort.SearchInts(reassigned, start+1); i < len(reassigned) {
		end = reassigned[i]
	}
	i := sort.SearchInts(tested, start+1)
	return i < len(tested) && tested[i] < end
}

func exitingFunctionNames(tree *syntax.File) map[string]bool {
	helpers := make(map[string]bool)
	syntax.Walk(tree, func(node syntax.Node) bool {
		decl, ok := node.(*syntax.FuncDecl)
		if ok && decl.Name != nil && stmtExitsNonzero(decl.Body, nil) {
			helpers[decl.Name.Value] = true
		}
		return true
	})
	return helpers
}

func branchExitsNonzero(stmts []*syntax.Stmt, helpers map[string]bool) bool {
	for _, stmt := range stmts {
		if stmtExitsNonzero(stmt, helpers) {
			return true
		}
	}
	return false
}

func stmtExitsNonzero(stmt *syntax.Stmt, helpers map[string]bool) bool {
	if stmt == nil || stmt.Negated || stmt.Background || stmt.Coprocess || stmt.Disown {
		return false
	}
	switch command := stmt.Cmd.(type) {
	case *syntax.CallExpr:
		if callExitsNonzero(command) {
			return true
		}
		return len(command.Args) > 0 && helpers[wordLit(command.Args[0])]
	case *syntax.Block:
		return branchExitsNonzero(command.Stmts, helpers)
	default:
		return false
	}
}

func callExitsNonzero(call *syntax.CallExpr) bool {
	if len(call.Args) == 0 {
		return false
	}
	name := wordLit(call.Args[0])
	if name != "exit" && name != "return" {
		return false
	}
	if len(call.Args) < 2 {
		return false
	}
	code, err := strconv.Atoi(wordLit(call.Args[1]))
	return err == nil && code != 0
}

func inForWordList(ancestors []*syntax.ForClause, subst *syntax.CmdSubst) bool {
	start, end := int(subst.Pos().Offset()), int(subst.End().Offset())
	for _, parent := range ancestors {
		words, ok := parent.Loop.(*syntax.WordIter)
		if !ok {
			continue
		}
		if int(words.Pos().Offset()) <= start && int(words.End().Offset()) >= end {
			return true
		}
	}
	return false
}

func substFailedProducer(subst *syntax.CmdSubst) (string, bool) {
	var producer string
	syntax.Walk(subst, func(n syntax.Node) bool {
		if producer != "" {
			return false
		}
		b, ok := n.(*syntax.BinaryCmd)
		if !ok || (b.Op != syntax.Pipe && b.Op != syntax.PipeAll) {
			return true
		}
		var stages []*syntax.Stmt
		flattenPipeline(&syntax.Stmt{Cmd: b}, &stages)
		for i, stage := range stages {
			if i < len(stages)-1 && pipelineOperatorAt(b, i+1) == syntax.PipeAll {
				continue
			}
			call, ok := stage.Cmd.(*syntax.CallExpr)
			if !ok || len(call.Args) == 0 || commandLookup(call.Args) || producerErrorsDiscarded(stage) {
				continue
			}
			name := wrappedCommand(call.Args)
			if newPipeProducers[name] {
				producer = name
				return false
			}
		}
		return producer == ""
	})
	return producer, producer != ""
}

func flattenPipeline(stmt *syntax.Stmt, stages *[]*syntax.Stmt) {
	if b, ok := stmt.Cmd.(*syntax.BinaryCmd); ok && (b.Op == syntax.Pipe || b.Op == syntax.PipeAll) {
		flattenPipeline(b.X, stages)
		flattenPipeline(b.Y, stages)
		return
	}
	*stages = append(*stages, stmt)
}

func pipelineOperatorAt(stmt *syntax.BinaryCmd, stage int) syntax.BinCmdOperator {
	var ops []syntax.BinCmdOperator
	var walk func(*syntax.Stmt)
	walk = func(s *syntax.Stmt) {
		if b, ok := s.Cmd.(*syntax.BinaryCmd); ok && (b.Op == syntax.Pipe || b.Op == syntax.PipeAll) {
			walk(b.X)
			ops = append(ops, b.Op)
			walk(b.Y)
		}
	}
	walk(&syntax.Stmt{Cmd: stmt})
	if stage <= 0 || stage-1 >= len(ops) {
		return syntax.Pipe
	}
	return ops[stage-1]
}

func failedPipelineProducer(stmts []*syntax.Stmt) (string, bool) {
	for _, stmt := range stmts {
		if b, ok := stmt.Cmd.(*syntax.BinaryCmd); ok && (b.Op == syntax.Pipe || b.Op == syntax.PipeAll) {
			var stages []*syntax.Stmt
			flattenPipeline(stmt, &stages)
			for i, stage := range stages {
				if i < len(stages)-1 && pipelineOperatorAt(b, i+1) == syntax.PipeAll {
					continue
				}
				call, ok := stage.Cmd.(*syntax.CallExpr)
				if !ok || len(call.Args) == 0 || commandLookup(call.Args) || producerErrorsDiscarded(stage) {
					continue
				}
				name := wrappedCommand(call.Args)
				if newPipeProducers[name] {
					return name, true
				}
			}
		}
	}
	return "", false
}

func commandLookup(args []*syntax.Word) bool {
	if len(args) < 2 || wordLit(args[0]) != "command" {
		return false
	}
	return wordLit(args[1]) == "-v" || wordLit(args[1]) == "-V"
}

func wrappedCommand(args []*syntax.Word) string {
	words := make([]string, len(args))
	for i, arg := range args {
		words[i] = wordLit(arg)
		if words[i] == "" {
			words[i] = assignmentPrefix(arg)
		}
	}
	i := 0
	for i < len(words) {
		next, wrapped := skipCommandWrapper(words, i)
		if !wrapped {
			if strings.HasPrefix(words[i], "-") {
				return words[i]
			}
			return commandWord(words[i])
		}
		i = next
	}
	return ""
}

func skipCommandWrapper(words []string, i int) (int, bool) {
	switch words[i] {
	case "command":
		if commandLooksUp(words, i) {
			return i, false
		}
		return skipSimpleWrapper(words, i), true
	case "timeout":
		return skipTimedWrapper(words, i, timeoutOptionTakesValue, true), true
	case "nice":
		return skipTimedWrapper(words, i, niceOptionTakesValue, false), true
	case "sudo":
		next, runs := skipSudoWrapper(words, i)
		if !runs {
			return i, false
		}
		return next, true
	case "env":
		return skipEnvWrapper(words, i), true
	default:
		return i, false
	}
}

func timeoutOptionTakesValue(option string) bool {
	return option == "-k" || option == "--kill-after" || option == "-s" || option == "--signal"
}

func niceOptionTakesValue(option string) bool {
	return option == "-n" || option == "--adjustment"
}

// optionWords tells how many words an option takes with its value: -u root
// and the cluster -nu root take two, -sKILL, --user=root and -n take one.
// A cluster ends at a digit, as in nice -5.
func optionWords(option string, takesValue func(string) bool) int {
	if takesValue(option) {
		return 2
	}
	if strings.HasPrefix(option, "--") {
		return 1
	}
	for k := 1; k < len(option); k++ {
		c := option[k]
		if c >= '0' && c <= '9' {
			return 1
		}
		if takesValue("-" + string(c)) {
			if k == len(option)-1 {
				return 2
			}
			return 1
		}
	}
	return 1
}

// skipTimedWrapper skips the options of timeout or nice and the duration of
// timeout, which follows its options even after --.
func skipTimedWrapper(words []string, i int, takesValue func(string) bool, duration bool) int {
	i++
	for i < len(words) {
		option := words[i]
		if option == "--" {
			i++
			break
		}
		if !strings.HasPrefix(option, "-") {
			break
		}
		if wrapperDuration.MatchString(option) {
			i++ // nice -5
			continue
		}
		i += optionWords(option, takesValue)
	}
	// timeout takes one duration (5, 1.5, 30s, 2m), then the command; a word
	// after nice's options is the command.
	if duration && i < len(words) && wrapperDuration.MatchString(words[i]) {
		i++
	}
	return i
}

// commandLooksUp tells command -v and command -V, which print what a name
// is and run nothing, from command NAME, which runs it.
func commandLooksUp(words []string, i int) bool {
	for _, option := range words[i+1:] {
		if option == "--" || !strings.HasPrefix(option, "-") {
			return false
		}
		if strings.ContainsAny(option, "vV") {
			return true
		}
	}
	return false
}

func skipSimpleWrapper(words []string, i int) int {
	i++
	for i < len(words) && strings.HasPrefix(words[i], "-") && words[i] != "--" {
		i++
	}
	if i < len(words) && words[i] == "--" {
		i++
	}
	return i
}

// skipSudoWrapper skips the options of sudo and the assignments of the
// environment it gives the command. It tells false for -l and -e, with which
// sudo lists or edits and runs no command.
func skipSudoWrapper(words []string, i int) (int, bool) {
	i++
	for i < len(words) {
		option := words[i]
		switch {
		case option == "--":
			return i + 1, true // the command, even FOO=1, follows
		case sudoAssignment(option) && words[i-1] != "--":
			i++ // sudo takes no VAR=value after a word --, even an option value
		case strings.HasPrefix(option, "-"):
			if sudoRunsNothing(option) {
				return i, false
			}
			i += optionWords(option, sudoOptionTakesValue)
		default:
			return i, true
		}
	}
	return i, true
}

// sudoRunsNothing tells -l, -e and their long forms, alone or in a cluster of
// short options before any option with a value.
func sudoRunsNothing(option string) bool {
	if option == "--list" || option == "--edit" {
		return true
	}
	if strings.HasPrefix(option, "--") {
		return false
	}
	for k := 1; k < len(option); k++ {
		c := option[k]
		if c == 'l' || c == 'e' || !strings.ContainsRune(sudoShortOptions, rune(c)) {
			return true // sudo lists, edits or stops at an option it does not know
		}
		if sudoOptionTakesValue("-" + string(c)) {
			return false
		}
	}
	return false
}

// sudoShortOptions are the letters of the short options of sudo 1.9.
const sudoShortOptions = "AbBCDEegHhiKklNnPpRrSsTtUuVv"

var wrapperDuration = regexp.MustCompile(`^[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)[smhd]?$`)

func sudoOptionTakesValue(option string) bool {
	switch option {
	case "-u", "-g", "-h", "-C", "-T", "-p", "-R", "-D", "-r", "-t", "-U",
		"--user", "--group", "--host", "--close-from", "--command-timeout", "--prompt",
		"--chroot", "--chdir", "--role", "--type", "--other-user":
		return true
	default:
		return false
	}
}

// skipEnvWrapper skips the options of env, its --, and the assignments after
// them: the next word is the command, even -- after an assignment.
func skipEnvWrapper(words []string, i int) int {
	i++
	for i < len(words) && strings.HasPrefix(words[i], "-") {
		if words[i] == "--" {
			i++
			break
		}
		i += optionWords(words[i], envOptionTakesValue)
	}
	for i < len(words) && wordIsAssignment(words[i]) {
		i++
	}
	return i
}

func envOptionTakesValue(option string) bool {
	return option == "-u" || option == "--unset" || option == "-C" || option == "--chdir"
}

// wordIsAssignment tells a word that env and sudo take for an assignment of
// the command's environment: any word with = that is not an option, quoted
// ('A=1') or with a name shell would not take (FOO-BAR=1) too.
func wordIsAssignment(word string) bool {
	return !strings.HasPrefix(strings.TrimLeft(word, `"'`), "-") && strings.Contains(word, "=")
}

// sudoAssignment tells a word that sudo takes for an assignment: one with =
// that starts, past its quotes, with neither /, as a command path, nor =.
func sudoAssignment(word string) bool {
	bare := strings.TrimLeft(word, `"'`)
	return wordIsAssignment(word) && !strings.HasPrefix(bare, "/") && !strings.HasPrefix(bare, "=")
}

// assignmentPrefix returns the literal start up to = of an assignment whose
// value is not a literal, as FOO="$X" or "PATH=/opt:$PATH", or "".
func assignmentPrefix(w *syntax.Word) string {
	if len(w.Parts) == 0 {
		return ""
	}
	var text string
	switch p := w.Parts[0].(type) {
	case *syntax.Lit:
		text = p.Value
	case *syntax.SglQuoted:
		text = p.Value
	case *syntax.DblQuoted:
		if len(p.Parts) > 0 {
			if lit, ok := p.Parts[0].(*syntax.Lit); ok {
				text = lit.Value
			}
		}
	}
	if at := strings.IndexByte(text, '='); at > 0 && wordIsAssignment(text) {
		return text[:at+1]
	}
	return ""
}

func producerErrorsDiscarded(stmt *syntax.Stmt) bool {
	stderrToNull := false
	stderrMerged := false
	for _, redir := range stmt.Redirs {
		target := ""
		if redir.Word != nil {
			target = wordLit(redir.Word)
		}
		fd := ""
		if redir.N != nil {
			fd = redir.N.Value
		}
		if (fd == "2" && (redir.Op == syntax.RdrOut || redir.Op == syntax.AppOut || redir.Op == syntax.RdrClob)) ||
			(redir.Op == syntax.RdrAll || redir.Op == syntax.RdrAllClob) {
			stderrToNull = target == "/dev/null"
			stderrMerged = false
		}
		if fd == "2" && redir.Op == syntax.DplOut && target == "1" {
			stderrMerged = true // stderr becomes part of the captured stdout
			stderrToNull = false
		}
	}
	return stderrToNull || stderrMerged
}

func eachEmptyTestWord(node syntax.Node, visit func(*syntax.Word)) {
	if call, ok := node.(*syntax.CallExpr); ok {
		if len(call.Args) < 2 {
			return
		}
		command := wordLit(call.Args[0])
		if command != "test" && command != "[" {
			return
		}
		for i := 1; i+1 < len(call.Args); i++ {
			if wordLit(call.Args[i]) == "-z" && wordLit(call.Args[i-1]) != "!" {
				visit(call.Args[i+1])
			}
			if (wordLit(call.Args[i]) == "=" || wordLit(call.Args[i]) == "==") && literalEmptyWord(call.Args[i+1]) {
				visit(call.Args[i-1])
			}
			if (wordLit(call.Args[i]) == "=" || wordLit(call.Args[i]) == "==") && literalEmptyWord(call.Args[i-1]) {
				visit(call.Args[i+1])
			}
		}
		return
	}
	if test, ok := node.(*syntax.TestClause); ok {
		walkEmptyTestWords(test.X, false, visit)
	}
}

func literalEmptyWord(word *syntax.Word) bool {
	value, ok := wordValue(word)
	return ok && value == ""
}

func walkEmptyTestWords(expr syntax.TestExpr, negated bool, visit func(*syntax.Word)) {
	switch x := expr.(type) {
	case *syntax.UnaryTest:
		if x.Op == syntax.TsNot {
			walkEmptyTestWords(x.X, !negated, visit)
			return
		}
		if x.Op != syntax.TsEmpStr || negated {
			return
		}
		if word, ok := x.X.(*syntax.Word); ok {
			visit(word)
		}
	case *syntax.BinaryTest:
		walkEmptyTestWords(x.X, negated, visit)
		walkEmptyTestWords(x.Y, negated, visit)
	case *syntax.ParenTest:
		walkEmptyTestWords(x.X, negated, visit)
	}
}

func wordVariableNames(word *syntax.Word) []string {
	var names []string
	syntax.Walk(word, func(n syntax.Node) bool {
		if param, ok := n.(*syntax.ParamExp); ok && param.Param != nil && !nonEmptyDefault(param) {
			names = append(names, param.Param.Value)
		}
		return true
	})
	return names
}

func nonEmptyDefault(param *syntax.ParamExp) bool {
	if param.Exp == nil || param.Exp.Op != syntax.DefaultUnset && param.Exp.Op != syntax.DefaultUnsetOrNull || param.Exp.Word == nil {
		return false
	}
	value, ok := wordValue(param.Exp.Word)
	return ok && value != ""
}
