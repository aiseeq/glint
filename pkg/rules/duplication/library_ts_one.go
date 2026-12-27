package duplication

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/aiseeq/glint/pkg/core"
)

// minTSOneReturnTokens keeps one-return bodies that agree by chance, like
// return value.length, out of the comparison.
const minTSOneReturnTokens = 12

// tsPlainTypes are the types of the language, and their punctuators, that
// mean the same in every file; a file may declare a Date of its own
// (tsFileFacts).
var tsPlainTypes = map[string]bool{
	"string": true, "number": true, "boolean": true, "bigint": true, "unknown": true, "any": true, "void": true,
	"null": true, "undefined": true, "Date": true,
	"|": true, "[": true, "]": true,
}

// exportedDateFunction permits unrelated local names while requiring a single
// top-level function declaration and no reassignment of that function.
func (s *tsSource) exportedDateFunction(f tsFunc) bool {
	if !s.dateFunctionResult(f) || !s.fileFacts().top[f.paramsOpen] || s.text(f.paramsOpen-2) != "function" || s.text(f.paramsOpen-3) == "async" {
		return false
	}
	for _, other := range s.funcs {
		if other.name == f.name && other.paramsOpen != f.paramsOpen && s.fileFacts().top[other.paramsOpen] {
			return false
		}
	}
	declarations := 0
	for i := range s.toks {
		if s.text(i) != f.name || s.text(i-1) == "." {
			continue
		}
		if s.text(i-1) == "function" && s.fileFacts().top[i] {
			declarations++
		}
		if s.text(i+1) == "=" || s.text(i+1) == "++" || s.text(i+1) == "--" {
			if s.text(i-1) != "const" && s.text(i-1) != "let" && s.text(i-1) != "var" {
				return false
			}
			if s.fileFacts().top[i] {
				return false
			}
		}
	}
	return declarations == 1
}

func (l *tsLibrary) resolveTSImport(path, module string) *core.FileContext {
	bases := []string{filepath.Join(filepath.Dir(path), module)}
	if !strings.HasPrefix(module, ".") {
		bases = tsConfigImportPaths(filepath.Dir(path), module)
	}
	for _, base := range bases {
		if file := tsModuleFile(l.project, base); file != "" {
			return l.project[file]
		}
	}
	return nil
}

// tsConfigImportPaths names the places, without the extension, where paths of
// the nearest tsconfig.json at dir or above looks for the module.
func tsConfigImportPaths(dir, module string) []string {
	data, err := os.ReadFile(filepath.Join(dir, "tsconfig.json"))
	if err != nil { //nolint:silent-error-handling -- no tsconfig.json here: the nearest one above holds the paths
		if parent := filepath.Dir(dir); parent != dir {
			return tsConfigImportPaths(parent, module)
		}
		return nil
	}
	var config struct {
		CompilerOptions struct {
			BaseURL string              `json:"baseUrl"`
			Paths   map[string][]string `json:"paths"`
		} `json:"compilerOptions"`
	}
	if json.Unmarshal(data, &config) != nil {
		return nil
	}
	targets, rest := tsPathTargets(config.CompilerOptions.Paths, module)
	bases := make([]string, 0, len(targets))
	for _, target := range targets {
		bases = append(bases, filepath.Join(dir, config.CompilerOptions.BaseURL, strings.Replace(target, "*", rest, 1)))
	}
	return bases
}

// tsPathTargets picks the pattern TypeScript picks: the one equal to the
// module, otherwise the one with the longest prefix before its star. rest is
// what the star stands for.
func tsPathTargets(paths map[string][]string, module string) (targets []string, rest string) {
	if exact, ok := paths[module]; ok {
		return exact, ""
	}
	longest := -1
	for pattern, candidate := range paths {
		prefix, ok := strings.CutSuffix(pattern, "*")
		if ok && len(prefix) > longest && strings.HasPrefix(module, prefix) {
			longest, targets, rest = len(prefix), candidate, module[len(prefix):]
		}
	}
	return targets, rest
}

// tsModuleFile names the file of files an import of base reads, or nothing.
func tsModuleFile[V any](files map[string]*V, base string) string {
	for _, suffix := range []string{"", ".ts", ".tsx", "/index.ts", "/index.tsx"} {
		if files[base+suffix] != nil {
			return base + suffix
		}
	}
	return ""
}

// tsExpressionTokens are the keywords and punctuators of an expression that
// reads no name but the parameters, holds no function and assigns nothing.
var tsExpressionTokens = map[string]bool{
	"typeof": true, "in": true, "true": true, "false": true, "null": true, "undefined": true,
	"(": true, ")": true, "[": true, "]": true, ".": true, "?.": true, ",": true, "?": true, ":": true,
	"!": true, "+": true, "-": true, "*": true, "/": true, "%": true, "**": true,
	"===": true, "!==": true, "==": true, "!=": true, "<=": true, ">=": true, "&&": true, "||": true, "??": true,
	"&": true, "|": true, "^": true, "<<": true,
}

// tsFileFacts is what oneReturnKey asks of a file, read once: the tokens no
// bracket holds, whether the file is read without doubt — every bracket has
// its pair, every string its end, every blank is plain —, how many functions
// have a name, how many times a name is assigned or extended, and whether a
// type Date of the file's own may stand for the one of the language.
type tsFileFacts struct {
	top       []bool
	certain   bool
	functions map[string]int
	extended  map[string]int
	ownDate   bool
	// declared are the names of tsBuiltins the file declares or imports. What
	// ownDate doubts, as a cast to Date, is no declaration.
	declared map[string]bool
}

// tsBuiltins are the names of the language a copy may read, unless its file
// has a name like that of its own.
var tsBuiltins = map[string]bool{"String": true, "Number": true, "Date": true}

// ownConversion reports that String or Number is a name of the file's own.
func (f *tsFileFacts) ownConversion() bool {
	return f.declared["String"] || f.declared["Number"]
}

func (s *tsSource) fileFacts() *tsFileFacts {
	if s.facts != nil {
		return s.facts
	}
	facts := &tsFileFacts{top: make([]bool, len(s.toks)), certain: !s.oddSpace, functions: make(map[string]int), extended: make(map[string]int), declared: make(map[string]bool)}
	inside := -1
	for i, tok := range s.toks {
		if i > inside {
			facts.top[i] = true
			inside = s.match[i]
		}
		switch {
		case tok.kind == tsPunct && strings.Contains("()[]{}", tok.text):
			facts.certain = facts.certain && s.match[i] >= 0
		case tok.kind == tsIdent:
			s.nameFacts(facts, i)
		case tok.kind == tsString && strings.HasSuffix(tok.text, "\\"):
			// tsTokens ends a string at its line.
			facts.certain = false
		case strings.Contains(tok.text, "Date") && tok.kind != tsNumber:
			// Text of JSX may hide a declaration in what looks like a string.
			facts.ownDate = facts.ownDate || hasDateDeclaration(tok.text)
		}
	}
	for _, i := range s.decls {
		facts.declare(s.text(i))
	}
	s.facts = facts
	return facts
}

// tsOddSpace reports a line with a CR inside it or a blank that is not ASCII.
func tsOddSpace(line string) bool {
	return strings.Contains(strings.TrimSuffix(line, "\r"), "\r") ||
		strings.ContainsFunc(line, func(r rune) bool { return r >= 0x80 && unicode.IsSpace(r) || r == '\uFEFF' })
}

func (s *tsSource) nameFacts(facts *tsFileFacts, i int) {
	name, prev, next := s.text(i), s.text(i-1), s.text(i+1)
	if prev == "." || prev == "?." {
		return
	}
	if name == "import" {
		for j := i + 1; j < len(s.toks) && s.text(j) != "from" && s.text(j) != ";" && s.text(j) != "("; j++ {
			facts.declare(s.text(j))
		}
	}
	if tsDeclares[prev] {
		facts.declare(name)
	}
	switch {
	case prev == "function":
		facts.functions[name]++
	case next == "=" || next == "." || prev == "namespace" || prev == "module" || prev == "interface":
		facts.extended[name]++
	}
	if name == "Date" && next != "." && next != "(" && !tsTypeUseBefore[prev] {
		facts.ownDate = true
	}
}

// tsDeclares are the tokens before the name they declare.
var tsDeclares = map[string]bool{"function": true, "class": true, "enum": true, "namespace": true, "module": true, "type": true, "interface": true}

func (f *tsFileFacts) declare(name string) {
	if tsBuiltins[name] {
		f.declared[name] = true
	}
}

// tsTypeUseBefore are the tokens after which a name is read as a type or a
// value, not declared or imported.
var tsTypeUseBefore = map[string]bool{
	":": true, "|": true, "&": true, "<": true, "=": true, "=>": true, "(": true, "instanceof": true, "typeof": true, "extends": true, "new": true,
}

func hasDateDeclaration(text string) bool {
	for _, word := range []string{"class ", "type ", "interface ", "enum ", "import "} {
		if strings.Contains(text, word) {
			return true
		}
	}
	return false
}

// oneReturnKey is the text of a top-level function that does nothing but
// return an expression of its parameters: the tokens as written, a parameter
// as its place; "" for any other function. Functions of one key are copies
// whatever their length.
func (s *tsSource) oneReturnKey(f tsFunc) string {
	end := f.bodyClose
	if s.text(end-1) == ";" {
		end--
	}
	first := f.bodyOpen + 1
	if s.text(first) != "return" || end-first < minTSOneReturnTokens || s.toks[first+1].line != s.toks[first].line || !s.plainDeclaration(f) {
		return ""
	}
	places := make(map[string]string)
	parts, ok := s.plainParams(f, places)
	if !ok {
		return ""
	}
	names := make(map[string][]string, len(places))
	for name, place := range places {
		names[name] = []string{place}
	}
	printer := tsExpressionPrinter{src: s, names: names}
	value, ok := printer.print(first+1, end)
	if !ok {
		return ""
	}
	return strings.Join(append(parts, value...), "\x00")
}

// plainDeclaration reports that f is declared at the top level of its file,
// once and for all, as function name(…) or const name = (…) =>, and is not
// async, a generator or generic.
func (s *tsSource) plainDeclaration(f tsFunc) bool {
	open := f.paramsOpen
	if s.text(open) != "(" {
		return false
	}
	assigned := 0
	switch {
	case s.text(open-1) == "=":
		if s.text(open-3) != "const" {
			return false
		}
		assigned = 1
	case s.text(open-2) != "function" || s.text(open-3) == "async":
		return false
	}
	facts := s.fileFacts()
	return facts.certain && facts.top[open] && facts.functions[f.name] <= 1-assigned && facts.extended[f.name] == assigned
}

// plainParams reads the signature of f: the place of every parameter by its
// name and the types as written. It fails unless every parameter is a name
// with a plain type.
func (s *tsSource) plainParams(f tsFunc, places map[string]string) ([]string, bool) {
	var parts []string
	closeParen := s.match[f.paramsOpen]
	for i := f.paramsOpen + 1; i < closeParen; i++ {
		name := s.text(i)
		if !s.isIdent(i) {
			return nil, false
		}
		places[name] = fmt.Sprintf("$%d", len(places))
		i++
		if s.text(i) == "?" {
			parts = append(parts, "?")
			i++
		}
		if s.text(i) != ":" {
			return nil, false
		}
		typeEnd := i + 1
		for typeEnd < closeParen && s.text(typeEnd) != "," {
			typeEnd++
		}
		if !s.plainType(i+1, typeEnd) {
			return nil, false
		}
		parts = append(parts, s.texts(i, typeEnd)...)
		i = typeEnd
	}
	resultEnd := f.bodyOpen
	if s.text(resultEnd-1) == "=>" {
		resultEnd--
	}
	parts = append(parts, "=>")
	parts = append(parts, s.texts(closeParen+1, resultEnd)...)
	return append(parts, "{"), s.plainType(closeParen+2, resultEnd)
}

func (s *tsSource) texts(start, end int) []string {
	var out []string
	for i := start; i < end; i++ {
		out = append(out, s.text(i))
	}
	return out
}

func (s *tsSource) plainType(start, end int) bool {
	for i := start; i < end; i++ {
		if !tsPlainTypes[s.text(i)] || s.text(i) == "Date" && s.fileFacts().ownDate {
			return false
		}
	}
	return true
}

// dateFunctionResult recognizes an explicitly typed Date result, without
// guessing a result from an implementation or a same-named project type.
func (s *tsSource) dateFunctionResult(f tsFunc) bool {
	end := f.bodyOpen
	if s.text(end-1) == "=>" {
		end--
	}
	close := s.match[f.paramsOpen]
	return !s.fileFacts().ownDate && close >= 0 && end == close+3 && s.text(close+1) == ":" && s.text(close+2) == "Date"
}

func (l *tsLibrary) calendarExport() (libraryMatch, bool) {
	var best libraryMatch
	found := false
	for key := range l.inlineOne {
		if !tsCalendarKey(key) {
			continue
		}
		fn := l.inlineOne[key]
		if fn.peer {
			continue
		}
		if !found || libraryMatchLess(fn, best) {
			best, found = fn, true
		}
	}
	return best, found
}

func tsCalendarKey(key string) bool {
	body := []string{"$0", ".", "toISOString", "(", ")", ".", "slice", "(", "0", ",", "10", ")"}
	parts := strings.Split(key, "\x00")
	if len(parts) < len(body)+4 || !slices.Equal(parts[len(parts)-len(body):], body) {
		return false
	}
	prefix := parts[:len(parts)-len(body)]
	return slices.Equal(prefix, []string{":", "Date", "=>", ":", "string", "{"}) || slices.Equal(prefix, []string{":", "Date", "=>", "{"})
}

// inlineCalendarLines reports calls only when their receiver's Date type is
// established from a declaration, construction, or resolved function result.
func (l *tsLibrary) inlineCalendarLines(s *tsSource, path string, covered []tsFunc) []int {
	if !s.hasCalendarExpression() || !s.inlineCalendarUsable() {
		return nil
	}
	s.prepareCalendarScopes()
	decl := s.prepareCalendarBindings()
	s.prepareCalendarEffects(decl)
	coverage := s.calendarCoverage(covered)
	calls := l.calendarCalls(s, path)
	var lines []int
	for i := 1; i+8 < len(s.toks); i++ {
		if coverage[i] == 0 && s.calendarExpression(i) && s.calendarReceiver(i-1, calls) {
			lines = append(lines, s.toks[i].line)
		}
	}
	return lines
}

func (s *tsSource) inlineCalendarUsable() bool {
	if s.fileFacts().ownDate {
		return false
	}
	for i := range s.toks {
		if s.text(i) == "Date" && s.text(i+1) == ":" && (s.text(i-1) == "(" || s.text(i-1) == ",") {
			return false
		}
	}
	return true
}

// calendarEvents names each function's parameter list and body as the same
// scope. An expression-bodied arrow remains in its enclosing function.
func (s *tsSource) calendarEvents() [][][2]int {
	events := make([][][2]int, len(s.toks))
	for i, f := range s.funcs {
		id := i + 1
		if f.paramsOpen >= 0 && f.paramsOpen < len(s.toks) {
			end := f.paramsOpen
			if s.text(f.paramsOpen) == "(" && s.match[f.paramsOpen] >= f.paramsOpen {
				end = s.match[f.paramsOpen]
			}
			events[f.paramsOpen] = append(events[f.paramsOpen], [2]int{id, end})
		}
		if f.bodyOpen >= 0 && f.bodyOpen < len(s.toks) && f.bodyClose >= f.bodyOpen {
			events[f.bodyOpen] = append(events[f.bodyOpen], [2]int{id, f.bodyClose})
		}
	}
	return events
}

func (s *tsSource) prepareCalendarScopes() {
	events := s.calendarEvents()
	s.calendarParents = make([]int, len(s.funcs)+1)
	for i := range s.calendarParents {
		s.calendarParents[i] = -1
	}
	s.calendarOwners = make([]int, len(s.toks))
	s.calendarBraces = make([]int, len(s.toks))
	stack := [][2]int{{0, len(s.toks)}}
	braceStack := [][2]int{{-1, len(s.toks)}}
	for i := range s.toks {
		for len(stack) > 1 && i > stack[len(stack)-1][1] {
			stack = stack[:len(stack)-1]
		}
		for _, event := range events[i] {
			if s.calendarParents[event[0]] < 0 {
				s.calendarParents[event[0]] = stack[len(stack)-1][0]
			}
			stack = append(stack, event)
		}
		s.calendarOwners[i] = stack[len(stack)-1][0]
		for len(braceStack) > 1 && i > braceStack[len(braceStack)-1][1] {
			braceStack = braceStack[:len(braceStack)-1]
		}
		if s.text(i) == "{" && s.match[i] > i {
			braceStack = append(braceStack, [2]int{i, s.match[i]})
		}
		s.calendarBraces[i] = braceStack[len(braceStack)-1][0]
	}
}

func (s *tsSource) prepareCalendarBindings() map[int]bool {
	s.calendarBindings = make([]map[string]int, len(s.calendarParents))
	s.calendarWrites = make([]map[string]bool, len(s.calendarParents))
	s.calendarUnknown = make([]bool, len(s.calendarParents))
	for i := range s.calendarBindings {
		s.calendarBindings[i], s.calendarWrites[i] = make(map[string]int), make(map[string]bool)
	}
	decl := make(map[int]bool, len(s.decls))
	for _, pos := range s.decls {
		if pos < 0 || pos >= len(s.calendarOwners) {
			continue
		}
		decl[pos] = true
		owner, name := s.calendarOwners[pos], s.text(pos)
		if _, exists := s.calendarBindings[owner][name]; exists {
			s.calendarBindings[owner][name] = -1
		} else {
			s.calendarBindings[owner][name] = pos
		}
	}
	return decl
}

func (s *tsSource) prepareCalendarEffects(decl map[int]bool) {
	s.calendarGuards = make(map[int]map[string]int)
	writeOps := map[string]bool{"=": true, "+=": true, "-=": true, "*=": true, "/=": true, "%=": true, "&&=": true, "||=": true, "??=": true, "++": true, "--": true}
	for i := range s.toks {
		s.calendarUnknownEffect(i)
		s.calendarNamedWrite(i, decl, writeOps)
		s.calendarDestructuringWrite(i)
		s.calendarNullGuard(i)
	}
}

func (s *tsSource) markCalendarUnknown(at int) {
	for owner := s.calendarOwners[at]; owner >= 0; owner = s.calendarParents[owner] {
		s.calendarUnknown[owner] = true
	}
}

func (s *tsSource) calendarUnknownEffect(i int) {
	if s.text(i) == "eval" && s.text(i+1) == "(" && s.text(i-1) != "." && s.text(i-1) != "?." {
		s.markCalendarUnknown(i)
	}
}

func (s *tsSource) calendarNamedWrite(i int, decl map[int]bool, writeOps map[string]bool) {
	loopWrite := (s.text(i+1) == "of" || s.text(i+1) == "in") && s.text(i-1) == "(" && (s.text(i-2) == "for" || s.text(i-2) == "await" && s.text(i-3) == "for")
	if !s.isIdent(i) || decl[i] || s.text(i-1) == "." || s.text(i-1) == "?." {
		return
	}
	if !writeOps[s.text(i+1)] && s.text(i-1) != "++" && s.text(i-1) != "--" && !loopWrite {
		return
	}
	for owner := s.calendarOwners[i]; owner >= 0; owner = s.calendarParents[owner] {
		s.calendarWrites[owner][s.text(i)] = true
	}
}

func (s *tsSource) calendarDestructuringWrite(i int) {
	if s.text(i) != "=" || (s.text(i-1) != "}" && s.text(i-1) != "]") || s.match[i-1] < 0 {
		return
	}
	before := s.text(s.match[i-1] - 1)
	if before == "(" || before == "{" || before == ";" {
		s.markCalendarUnknown(i)
	}
}

func (s *tsSource) calendarNullGuard(i int) {
	if s.text(i) != "if" || s.text(i+1) != "(" || !s.isIdent(i+2) || s.text(i+3) != "===" || s.text(i+4) != "null" || s.text(i+5) != ")" || s.text(i+6) != "return" {
		return
	}
	before := s.text(i - 1)
	if before != "{" && before != ";" && before != "}" {
		return
	}
	brace, name := s.calendarBraces[i], s.text(i+2)
	if s.calendarGuards[brace] == nil {
		s.calendarGuards[brace] = make(map[string]int)
	}
	if _, exists := s.calendarGuards[brace][name]; !exists {
		s.calendarGuards[brace][name] = i
	}
}

func (s *tsSource) calendarDateVariable(at int) bool {
	name := s.text(at)
	for owner := s.calendarOwners[at]; owner >= 0; owner = s.calendarParents[owner] {
		if s.calendarWrites[owner][name] || s.calendarUnknown[owner] {
			return false
		}
		pos, exists := s.calendarBindings[owner][name]
		if !exists {
			continue
		}
		if pos < 0 || pos >= at || !s.calendarBlockHolds(pos, at) {
			return false
		}
		return s.calendarBindingIsDate(pos, at, name)
	}
	return false
}

// calendarBlockHolds tells whether the block of the declaration at pos holds
// at too: outside it the name is another one.
func (s *tsSource) calendarBlockHolds(pos, at int) bool {
	brace := s.calendarBraces[pos]
	return brace < 0 || at < s.match[brace]
}

func (s *tsSource) calendarBindingIsDate(pos, at int, name string) bool {
	if s.text(pos+1) != ":" || s.text(pos+2) != "Date" {
		return s.text(pos-1) == "const" && s.text(pos+1) == "=" && s.text(pos+2) == "new" && s.text(pos+3) == "Date" && s.text(pos+4) == "("
	}
	end := pos + 3
	if s.text(end) == "|" {
		guard, ok := s.calendarGuards[s.calendarBraces[at]][name]
		if s.text(end+1) != "null" || !ok || guard <= pos || guard >= at {
			return false
		}
		end += 2
	}
	return s.text(end) == "," || s.text(end) == ")" || s.text(end) == "=" || s.text(end) == ";"
}

func (s *tsSource) calendarCoverage(covered []tsFunc) []int {
	coverage := make([]int, len(s.toks)+1)
	for _, f := range covered {
		if f.bodyOpen >= 0 && f.bodyClose < len(s.toks) && f.bodyClose > f.bodyOpen {
			coverage[f.bodyOpen+1]++
			coverage[f.bodyClose]--
		}
	}
	for i := 1; i < len(coverage); i++ {
		coverage[i] += coverage[i-1]
	}
	return coverage
}

// calendarCalls resolves each callable binding once, not once per expression.
func (l *tsLibrary) calendarCalls(s *tsSource, path string) map[string]bool {
	calls := make(map[string]bool)
	for _, f := range s.funcs {
		if f.name != "" && s.dateFunctionResult(f) && s.plainDeclaration(f) {
			calls[f.name] = true
		}
	}
	importedSources := make(map[string]*tsSource)
	for i := 0; i < len(s.toks); i++ {
		if s.text(i) != "import" || s.text(i+1) != "{" || s.match[i+1] < 0 {
			continue
		}
		close := s.match[i+1]
		if s.text(close+1) != "from" {
			continue
		}
		module := libraryTSString(s.text(close + 2))
		if module == "" {
			continue
		}
		s.namedSpecifiers(i+2, close, func(original, local string) {
			calls[local] = l.calendarImportIsDate(path, module, original, importedSources)
		})
		i = close + 2
	}
	return calls
}

func (l *tsLibrary) calendarImportIsDate(path, module, name string, sources map[string]*tsSource) bool {
	if l.dates[module+"\x00"+name] {
		return true
	}
	other, known := sources[module]
	if !known {
		if file := l.resolveTSImport(path, module); file != nil {
			other = parseTSSource(file.Lines)
		}
		sources[module] = other
	}
	if other == nil {
		return false
	}
	for _, f := range other.funcs {
		if f.exported && f.name == name && other.exportedDateFunction(f) {
			return true
		}
	}
	return false
}

// hasCalendarExpression tells whether the file holds the expression at all:
// a file without one needs no scopes and no imports resolved.
func (s *tsSource) hasCalendarExpression() bool {
	for i := range s.toks {
		if s.calendarExpression(i) {
			return true
		}
	}
	return false
}

func (s *tsSource) calendarExpression(i int) bool {
	if s.text(i) != "." || s.text(i+1) != "toISOString" || s.text(i+2) != "(" || s.text(i+3) != ")" || s.text(i+4) != "." {
		return false
	}
	return s.calendarSlice(i) || s.calendarSplit(i)
}

func (s *tsSource) calendarSlice(i int) bool {
	return s.text(i+5) == "slice" && s.text(i+6) == "(" && s.text(i+7) == "0" && s.text(i+8) == "," && s.text(i+9) == "10" && s.text(i+10) == ")"
}

func (s *tsSource) calendarSplit(i int) bool {
	return s.text(i+5) == "split" && s.text(i+6) == "(" && (s.text(i+7) == "'T'" || s.text(i+7) == `"T"`) && s.text(i+8) == ")" && s.text(i+9) == "[" && s.text(i+10) == "0" && s.text(i+11) == "]"
}

func (s *tsSource) calendarReceiver(receiver int, calls map[string]bool) bool {
	if s.isIdent(receiver) {
		return s.text(receiver-1) != "." && s.text(receiver-1) != "?." && s.calendarDateVariable(receiver)
	}
	if s.text(receiver) != ")" || s.match[receiver] < 0 {
		return false
	}
	open := s.match[receiver]
	if s.text(open-1) == "Date" && s.text(open-2) == "new" {
		return s.calendarKnownState(receiver)
	}
	if !s.isIdent(open-1) || s.text(open-2) == "." || s.text(open-2) == "?." || s.text(open-2) == "new" {
		return false
	}
	name := s.text(open - 1)
	return calls[name] && s.calendarCallableUnshadowed(receiver, name)
}

func (s *tsSource) calendarKnownState(at int) bool {
	for owner := s.calendarOwners[at]; owner >= 0; owner = s.calendarParents[owner] {
		if s.calendarUnknown[owner] {
			return false
		}
	}
	return true
}

func (s *tsSource) calendarCallableUnshadowed(at int, name string) bool {
	for owner := s.calendarOwners[at]; owner >= 0; owner = s.calendarParents[owner] {
		if _, exists := s.calendarBindings[owner][name]; exists || s.calendarWrites[owner][name] || s.calendarUnknown[owner] {
			return false
		}
	}
	return true
}
