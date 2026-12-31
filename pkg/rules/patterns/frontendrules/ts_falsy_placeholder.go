package frontendrules

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() {
	// money-zero-shown-as-other-field reads a money value replaced with another
	// amount; here any number is replaced with a sign of "no data".
	rules.Register(&falsyPlaceholderRule{BaseRule: rules.NewBaseRule("falsy-fallback-hides-zero", "patterns",
		"Detects a number shown as a dash by a truthiness check (total || '—', x ? x.toFixed(2) : '—') — a real 0 reads as missing data",
		core.SeverityMedium)})
}

// falsyPlaceholderRule is no tsRule: those read their own file alone.
type falsyPlaceholderRule struct{ *rules.BaseRule }

// AnalyzeFile checks one production file.
func (r *falsyPlaceholderRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if !productionFrontendFile(ctx) {
		return nil
	}
	return r.placeholders(ctx, patternkit.NewJSFlat(ctx))
}

// ReadsOtherFiles reports that the type of a value may stand in a module the
// file imports.
func (*falsyPlaceholderRule) ReadsOtherFiles() bool { return true }

const (
	jsValuePath   = `([A-Za-z_$][\w$]*(?:\s*\??\.\s*[A-Za-z_$][\w$]*)*)`
	jsPlaceholder = `['"\x60](?:[-–—]{1,3}|[nN]/[aA]|…|\.\.\.)['"\x60]`
	// patternPart is any part of a date pattern: letters of its fields,
	// separators and quoted text.
	patternPart = `(?:[yYMdDHhmsSaAEeQqZXxT.,:/ ()-]|[^\x00-\x7F]|'[^']*'|\[[^\]]*\])*`
)

var (
	falsyOrPlaceholder      = regexp.MustCompile(jsValuePath + `\s*\|\|\s*` + jsPlaceholder)
	falsyTernaryPlaceholder = regexp.MustCompile(jsValuePath + `\s*\?\s*([^?:;]{1,160}?)\s*:\s*` + jsPlaceholder)
	placeholderAlone        = regexp.MustCompile(jsPlaceholder)
	// valueStart is what may stand before a whole value: a comparison or an
	// operator there makes the value a part of another expression.
	valueStart = regexp.MustCompile(`(?:^|[(,{\[:;?]|=>|[^=!<>]=|\breturn|&&|\|\|)\s*$`)
	// neverZero are numbers that have no zero: identifiers, moments, positions.
	neverZero = regexp.MustCompile(`(?:^id|I[dD]|At|Ts|[tT]imestamp|^(?:ts|year|month|day|port|page|line|version|pid|rank|number)|Year|Month|Day|Port|Pid|PID|Rank|Number|[dD]ate|[dD]eadline|[eE]xpires|[eE]xpiry|[sS]een|(?:[sS]tart|[eE]nd|[bB]egin|[fF]inish|[oO]pen|[cC]lose|[cC]reate|[uU]pdate|[eE]vent|[dD]ue|[eE]xpir\w*|[lL]ast\w*)Time|(?:^|[a-z])(?:[sS]tatus|[cC]ode|[pP]hone|[zZ]ip|[uU]id|[cC]hapter|[wW]eek|[sS]eq|[iI]ssue))$`)
	// hasZero ends as one of neverZero does and may be 0: ordersPerDay, exitCode.
	hasZero = regexp.MustCompile(`Per[A-Z]\w*$|(?i:exit|return|result|grpc)_?(?i:code|status)$`)
	// aQuantity is an amount of time or things, whatever function shows it.
	aQuantity = regexp.MustCompile(`(?:(?:^|_)(?i:elapsed|duration|total|latency|uptime|took|spent|remaining|count|size|amount)|` +
		`Elapsed|Duration|Total|Latency|Uptime|Took|Spent|Remaining|Count|Size|Amount|(?i:response|load|run|cpu|wait|build|render)Time)s?(?:[A-Z_0-9]|$)`)
	// showsMoment is what a moment is given to in the shown branch:
	// formatAgo(lastRun), dateFmt.format(lastRun), <TimeAgo date={lastRun} />.
	// noQuantity is what makes a value a moment or a divisor, whatever its name:
	// new Date(total), percent(done, total).
	showsMoment = regexp.MustCompile(`(?i)(?:date|time|ago|moment|dayjs|unix|relative|tonow|fromnow|millis|fromseconds|day|clock|timestamp)\s*\(\s*$|` +
		`(?:datetimeformat\s*\([^()]*\)|dtf|[\w$]*(?:date|time|day)[\w$]*)\s*\.\s*format\w*\s*\(\s*$|` +
		`<[\w$.]*(?-i:Date|Time|Ago|Moment|Clock)(?-i:[A-Z.][\w$.]*)?\s[^<>]*=\s*\{\s*$|\s(?:date|datetime|timestamp)\s*=\s*\{\s*$`)
	// momentPattern and momentBase follow a moment in a call: format(at, 'dd.MM'),
	// formatDistance(at, new Date()).
	momentPattern = regexp.MustCompile(`^\s*,\s*['"\x60](?:L+|[Pp]+|` + patternPart + `(?:yy|YY|MM|dd|DD|HH|hh|mm|LT)` + patternPart + `)['"\x60]`)
	momentBase    = regexp.MustCompile(`^\s*,\s*(?:new\s+Date\b|Date\s*\.\s*now\b|now\b)`)
	noQuantity    = regexp.MustCompile(`(?i)(?:pct|percent\w*|ratio|share|rate|avg|average|mean|divide|div)\s*\([^()]*,\s*$|\bnew\s+date\s*\(\s*$|\bdayjs\s*\(\s*$`)
	declaredType  = regexp.MustCompile(`^\s*\??\s*:\s*(?:readonly\s+)?([A-Za-z_$][\w$.]*(?:<[\w$\s.]*>)?(?:\[\])*(?:\s*\|\s*[A-Za-z_$][\w$.]*)*)`)
	rowTypeName   = regexp.MustCompile(`^[A-Z][\w$]*`)
	// rowParameter follows the element a callback takes, rowArrow any parameter of
	// an arrow function, rowOfLoop the variable of a loop over a list.
	rowParameter = regexp.MustCompile(`^\s*(?:,[^()]*)?\)?\s*=>`)
	rowArrow     = regexp.MustCompile(`^\s*(?:,[^(){}]*)?\)\s*=>|^\s*=>`)
	rowOfLoop    = regexp.MustCompile(`^\s+of\s+([A-Za-z_$][\w$]*)\s*\)`)
	// patternOfProps ends a pattern that takes an object apart, stateOfHook the
	// pair of useState, and listOfType is a list of a named type.
	patternOfProps = regexp.MustCompile(`^[^{}()]*\}\s*(?::\s*([A-Z][\w$]*)\s*[,)=]|\)\s*=>|=[^=>])`)
	stateOfHook    = regexp.MustCompile(`^\s*(?:,[^\]=]*)?\]\s*=\s*(?:React\s*\.\s*)?useState\s*<\s*([A-Z][\w$]*(?:\[\]|\s*<\s*[\w$]+\s*>)?(?:\s*\|\s*(?:null|undefined))*)\s*>`)
	// inArrayPattern ends a pattern that takes a list apart: const [row] = …,
	// ([day, rows]) =>. Its names have no type to be seen, but for a state.
	inArrayPattern = regexp.MustCompile(`^\s*(?:,[^\[\]=()]*)?\]\s*(?:=[^=>]|\)\s*=>|,[^()]*\)\s*=>|of\b)`)
	arrayPattern   = regexp.MustCompile(`(?:\b(?:const|let|var)\s+|\(\s*)\[[^\[\]=()]*$`)
	// sameElements is a method that returns elements of the same list.
	sameElements = regexp.MustCompile(`\.\s*(?:filter|slice|sort|toSorted|reverse|toReversed)\s*$`)
	chainedList  = regexp.MustCompile(`(\))\s*\??\.\s*(?:map|forEach|flatMap|filter)\s*\(\s*\(?\s*$`)
	// listAtEnd is the list a chain starts with, or a copy of it: [...rows].
	listAtEnd     = regexp.MustCompile(`(?:^|[^\w$.])([A-Za-z_$][\w$]*)\s*\??$|\[\s*\.\.\.\s*([A-Za-z_$][\w$]*)\s*\]$`)
	listOfType    = regexp.MustCompile(`^(?:([A-Z][\w$]*)\[\]|(?:Readonly)?Array\s*<\s*([A-Z][\w$]*)\s*>)$`)
	tsPrimitive   = regexp.MustCompile(`^(?:number|string|boolean|bigint|any|unknown|object|never)\b`)
	rowDeclared   = regexp.MustCompile(`\b(?:const|let|var)\s+$`)
	rowOfList     = regexp.MustCompile(`(?:^|[^\w$.])([A-Za-z_$][\w$]*)\s*\??\.\s*(?:map|forEach|flatMap|filter)\s*\(\s*\(?\s*$`)
	jsDecimalType = regexp.MustCompile(`\b(?:Decimal|BigNumber|Big)\b`)
)

// placeholders reports a value known to be a number that a truthiness
// check replaces with a placeholder.
func (r *falsyPlaceholderRule) placeholders(ctx *core.FileContext, f patternkit.JsFlat) []*core.Violation {
	var out []*core.Violation
	numbers := knownNumbers{ctx: ctx, f: f, declared: make(map[string]writtenAs), names: typedNames{f: f, known: make(map[nameInStatement][]typedName)}, members: make(map[memberOfType]bool)}
	before := placesBeforePlaceholders(f.Text)
	for _, re := range []*regexp.Regexp{falsyOrPlaceholder, falsyTernaryPlaceholder} {
		for _, m := range matchesWithin(re, f.Text, before) {
			value := f.Code[m[2]:m[3]]
			if strings.TrimSpace(value) == "" || !valueStart.MatchString(f.Code[max(0, m[0]-12):m[0]]) {
				continue
			}
			name := value[strings.LastIndexByte(value, '.')+1:]
			name = strings.TrimSpace(name)
			shown := ""
			if len(m) > 4 {
				shown = f.Code[m[4]:m[5]]
				moment := !aQuantity.MatchString(name) && givenTo(shown, f.Text[m[4]:m[5]], name, value, showsMoment, momentPattern, momentBase)
				quoted := regexp.QuoteMeta(value)
				if !regexp.MustCompile(`(?:^|[^\w$.])` + quoted + `(?:[^\w$]|$)`).MatchString(shown) {
					continue
				}
				// A share of zero does not exist, and a moment is not a quantity.
				if regexp.MustCompile(`[/%]\s*\(?\s*`+quoted+`(?:[^\w$]|$)`).MatchString(shown) || moment || givenTo(shown, "", name, value, noQuantity) {
					continue
				}
			}
			if neverZero.MatchString(name) && !hasZero.MatchString(name) || !numbers.has(m[0], value, name, shown) || zeroHandled(f, m[0], value) {
				continue
			}
			out = patternkit.JsReport(out, r.BaseRule, ctx, f.Line(m[0]),
				patternkit.JsCompact(value)+" is a number, and the truthiness check shows a real 0 as missing data",
				"Test for a missing value only: "+patternkit.JsCompact(value)+" ?? '—' or == null")
		}
	}
	return out
}

// placeholderReach is more than the longest expression replaced by a
// placeholder: a value, and a shown branch of 160 characters.
const placeholderReach = 600

// placesBeforePlaceholders returns the lines that may hold a value replaced by a
// placeholder: those before a '—' that follows || or a colon. The expressions
// start with any name, and a search for them in a whole file tries every one.
func placesBeforePlaceholders(text string) []patternkit.JsSpanRange {
	var places []patternkit.JsSpanRange
	for _, m := range placeholderAlone.FindAllStringIndex(text, -1) {
		lead := strings.TrimRight(text[max(0, m[0]-placeholderReach):m[0]], " \t\r\n")
		if !strings.HasSuffix(lead, "||") && !strings.HasSuffix(lead, ":") {
			continue
		}
		start := strings.LastIndexByte(text[:max(0, m[0]-placeholderReach)], '\n') + 1
		if last := len(places) - 1; last >= 0 && start <= places[last].End {
			places[last].End = m[1]
			continue
		}
		places = append(places, patternkit.JsSpanRange{Start: start, End: m[1]})
	}
	return places
}

// matchesWithin returns the matches of the expression inside the places, with
// offsets in the text.
func matchesWithin(re *regexp.Regexp, text string, places []patternkit.JsSpanRange) [][]int {
	var matches [][]int
	for _, place := range places {
		for _, m := range re.FindAllStringSubmatchIndex(text[place.Start:place.End], -1) {
			for i := range m {
				m[i] += place.Start
			}
			matches = append(matches, m)
		}
	}
	return matches
}

// givenTo reports a value in the shown branch after the form, or before one of
// the forms that follow it; text is the branch with its strings.
func givenTo(shown, text, name, value string, form *regexp.Regexp, following ...*regexp.Regexp) bool {
	for at := range nameOffsets(shown, name) {
		end := at + len(name)
		before, whole := strings.CutSuffix(shown[:end], value)
		if whole && (form.MatchString(before) || slices.ContainsFunc(following, func(next *regexp.Regexp) bool { return next.MatchString(text[end:]) })) {
			return true
		}
	}
	return false
}

// knownNumbers answers which values of a file are numbers. A name and a type are
// looked up once: a table repeats them in every cell.
type knownNumbers struct {
	ctx      *core.FileContext
	f        patternkit.JsFlat
	declared map[string]writtenAs
	names    typedNames
	members  map[memberOfType]bool
}

// writtenAs is what the types written after a name in the file say of it.
type writtenAs struct{ number, other bool }

// memberOfType is a property of a type under its name in the file.
type memberOfType struct{ typ, property string }

// has reports a value the file, or the module it takes the type of the row
// from, types as a number, or one the shown branch formats with toFixed while
// the file has no decimal type: a decimal object is truthy at zero.
func (n knownNumbers) has(pos int, value, name, shown string) bool {
	written, seen := n.declared[name]
	if !seen {
		written = declaredAs(n.f.Code, name)
		n.declared[name] = written
	}
	if written.other || written.number {
		return !written.other
	}
	value = patternkit.JsCompact(value)
	return n.imported(pos, value) || strings.Contains(patternkit.JsCompact(shown), value+".toFixed(") && !jsDecimalType.MatchString(n.f.Code)
}

// imported reports row.total whose row has a type of another module, where
// total is a number.
func (n knownNumbers) imported(pos int, value string) bool {
	row, property, dotted := strings.Cut(strings.ReplaceAll(value, "?.", "."), ".")
	if strings.Contains(property, ".") {
		return false
	}
	member := memberOfType{property: property}
	if dotted {
		member.typ = n.names.typeOf(row, pos)
	} else {
		member = memberOfType{typ: n.names.givenProperties(row, pos), property: row}
	}
	if member.typ == "" || rowTypeName.FindString(member.typ) != member.typ {
		return false
	}
	number, seen := n.members[member]
	if !seen {
		number = numberInModules(n.ctx, moduleType{file: filepath.ToSlash(n.ctx.RelPath), flat: n.f, name: member.typ}, member.property)
		n.members[member] = number
	}
	return number
}

func declaredAs(code, name string) writtenAs {
	var written writtenAs
	for at := range nameOffsets(code, name) {
		m := declaredType.FindStringSubmatch(code[at+len(name) : min(len(code), at+len(name)+200)])
		if m == nil || at > 0 && code[at-1] == '.' {
			continue
		}
		numeric, other := numberType(m[1])
		if other {
			return writtenAs{other: true}
		}
		written.number = written.number || numeric
	}
	return written
}

// numberType reports a type that is a number, and one that is something else;
// null and undefined are neither.
func numberType(written string) (numeric, other bool) {
	if written == "" {
		return false, false
	}
	for part := range strings.SplitSeq(written, "|") {
		switch part = strings.TrimSpace(part); {
		case part == "number":
			numeric = true
		case part == "null" || part == "undefined":
		case part == "string" || part == "boolean" || part == "any" || part == "unknown" || strings.HasSuffix(part, "[]") || part[0] >= 'A' && part[0] <= 'Z':
			return false, true
		}
	}
	return numeric, false
}

// moduleType is a name a module imports a type under.
type moduleType struct {
	file string
	flat patternkit.JsFlat
	name string
}

// numberInModules looks a type up in the module it is imported from, through
// those that only export it again.
func numberInModules(ctx *core.FileContext, start moduleType, property string) bool {
	seen := map[moduleTypeKey]bool{}
	queue := []moduleType{start}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for _, imported := range current.flat.ProjectImports() {
			name, ok := importedAs(imported.Clause, current.name)
			if !ok {
				continue
			}
			module, ok := patternkit.ImportedModule(ctx, current.file, imported.Module)
			if !ok || seen[moduleTypeKey{module.RelPath, name}] {
				continue
			}
			seen[moduleTypeKey{module.RelPath, name}] = true
			next := moduleType{file: filepath.ToSlash(module.RelPath), flat: patternkit.NewJSFlat(module), name: name}
			if number, declared := numberProperty(next.flat, name, property); declared {
				return number
			}
			queue = append(queue, next)
		}
	}
	return false
}

type moduleTypeKey struct{ file, name string }

// typedNames looks up the types of the names of a file, each within a statement
// of the top level: a component or a function.
type typedNames struct {
	f     patternkit.JsFlat
	known map[nameInStatement][]typedName
}

type nameInStatement struct {
	statement int
	name      string
}

// typedName is a declaration of a name: the type it is written with, empty when
// that is not to be seen.
type typedName struct {
	typ   string
	props string // the type of the object it is taken from: ({ total }: CellProps)
	arrow bool   // a parameter of an arrow function without a type
}

// declarations returns those of the name in the statement that holds pos. One
// that depends on itself, rows.map((rows) => ...), gets no type.
func (t typedNames) declarations(name string, pos int) []typedName {
	statement := t.f.TopLevelStatement(pos)
	key := nameInStatement{statement: statement.Start, name: name}
	if known, seen := t.known[key]; seen {
		return known
	}
	t.known[key] = []typedName{{}}
	var found []typedName
	for at := range nameOffsets(t.f.Code[statement.Start:statement.End], name) {
		if declared, ok := t.declaredAt(statement.Start+at, name, statement); ok {
			found = append(found, declared)
		}
	}
	t.known[key] = found
	return found
}

// typeOf returns the type every declaration of the name in the statement that
// holds pos gives it: row: Row, an element of rows: Row[], a property of the
// Props of the component. Empty when they differ or one has no type to be seen.
func (t typedNames) typeOf(name string, pos int) string {
	return agreed(t.declarations(name, pos), func(declared typedName) string { return declared.typ })
}

// elementOf returns the type of the elements of a list. A parameter named like
// the list, setRows((rows) => ...), is the same list in its next state.
func (t typedNames) elementOf(list string, pos int) string {
	declared := slices.DeleteFunc(slices.Clone(t.declarations(list, pos)), func(declared typedName) bool { return declared.arrow })
	return elementType(agreed(declared, func(declared typedName) string { return declared.typ }))
}

// givenProperties returns the type of the parameter whose properties the name
// is among: ({ total }: CellProps) =>. Empty when it is also something else.
func (t typedNames) givenProperties(name string, pos int) string {
	written := func(declared typedName) bool { return declared.typ != "" && declared.props == "" } // a property of another object
	return agreed(slices.DeleteFunc(slices.Clone(t.declarations(name, pos)), written), func(declared typedName) string { return declared.props })
}

func agreed(declarations []typedName, of func(typedName) string) string {
	found := ""
	for _, declared := range declarations {
		typ := of(declared)
		if typ == "" || found != "" && found != typ {
			return ""
		}
		found = typ
	}
	return found
}

// declaredAt returns the declaration of the name at pos; false for a use of it.
func (t typedNames) declaredAt(pos int, name string, statement patternkit.JsSpanRange) (typedName, bool) {
	end := pos + len(name)
	before, after := t.f.Code[max(statement.Start, pos-120):pos], t.f.Code[end:min(statement.End, end+400)]
	if strings.HasSuffix(before, ".") && !strings.HasSuffix(before, "...") {
		return typedName{}, false
	}
	if m := declaredType.FindStringSubmatch(after); m != nil {
		written := withoutMissing(m[1])
		if written == "" {
			return typedName{}, false // ready ? rows : null
		}
		known := written[0] >= 'A' && written[0] <= 'Z' || tsPrimitive.MatchString(written)
		return typedName{typ: written}, known // { row: data } is a property of another object
	}
	if props, taken := takenApart(before, after); taken {
		written, _ := propertyType(t.f, props, name)
		return typedName{typ: withoutMissing(written), props: props}, true
	}
	if m := rowOfList.FindStringSubmatchIndex(before); m != nil && rowParameter.MatchString(after) {
		return typedName{typ: t.elementOf(before[m[2]:m[3]], pos)}, true
	}
	if m := stateOfHook.FindStringSubmatch(after); m != nil && strings.HasSuffix(strings.TrimRight(before, " \t\r\n"), "[") {
		return typedName{typ: withoutMissing(m[1])}, true
	}
	if inArrayPattern.MatchString(after) && arrayPattern.MatchString(before) {
		return typedName{}, true
	}
	if list := chainedFrom(t.f.Code[statement.Start:pos]); list != "" && rowParameter.MatchString(after) {
		return typedName{typ: t.elementOf(list, pos)}, true
	}
	if !rowDeclared.MatchString(before) {
		return typedName{arrow: true}, rowArrow.MatchString(after)
	}
	if m := rowOfLoop.FindStringSubmatchIndex(after); m != nil {
		return typedName{typ: t.elementOf(after[m[2]:m[3]], pos)}, true
	}
	return typedName{}, true // a value whose type is not written
}

// withoutMissing returns a type without null and undefined: Row of Row | null.
func withoutMissing(written string) string {
	parts := strings.Split(written, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return strings.Join(slices.DeleteFunc(parts, func(part string) bool { return part == "null" || part == "undefined" }), " | ")
}

// listReach is room for the name of a list and the call that goes over it,
// methodReach for the name of a method.
const (
	listReach   = 120
	methodReach = 40
)

// chainedFrom returns the list whose elements a callback at the end of the code
// takes after the list is filtered or sorted: rows of
// rows.filter((row) => row.open).map((.
func chainedFrom(code string) string {
	m := chainedList.FindStringSubmatchIndex(code[max(0, len(code)-listReach):])
	if m == nil {
		return ""
	}
	code = code[:max(0, len(code)-listReach)+m[3]]
	for strings.HasSuffix(code, ")") {
		open := matchingParenOpen(code, len(code)-1)
		if open < 0 {
			return ""
		}
		method := sameElements.FindStringIndex(code[max(0, open-methodReach):open])
		if method == nil {
			return ""
		}
		code = strings.TrimRight(code[:max(0, open-methodReach)+method[0]], " \t\r\n?")
	}
	list := listAtEnd.FindStringSubmatch(code[max(0, len(code)-listReach):])
	return strings.Join(list[min(len(list), 1):], "")
}

// takenApart reports a name among those a pattern takes from an object, and the
// name of the object's type: ({ total }: CellProps), const { total } = useCell().
// A type written in place, ({ row }: { row: Row }), declares the name itself.
func takenApart(before, after string) (typ string, taken bool) {
	before = strings.TrimRight(before, " \t\r\n")
	if !strings.HasSuffix(before, "{") && !strings.HasSuffix(before, ",") {
		return "", false
	}
	m := patternOfProps.FindStringSubmatch(after)
	return strings.Join(m[min(len(m), 1):], ""), m != nil
}

// elementType returns the type of the elements of a list, Row of Row[].
func elementType(list string) string {
	m := listOfType.FindStringSubmatch(list)
	return strings.Join(m[min(len(m), 1):], "")
}

// importedAs returns the name a type has in the module it comes from.
func importedAs(clause, name string) (string, bool) {
	if strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(clause), "type ")) == "*" {
		return name, true // export * from
	}
	_, clause, ok := strings.Cut(clause, "{")
	if !ok {
		return "", false
	}
	for spec := range strings.SplitSeq(strings.TrimSuffix(strings.TrimSpace(clause), "}"), ",") {
		words := strings.Fields(spec)
		if len(words) > 1 && words[0] == "type" {
			words = words[1:]
		}
		if len(words) > 0 && words[len(words)-1] == name {
			return words[0], true
		}
	}
	return "", false
}

// numberProperty reports a property of an interface or an object type of the
// file that is a number; declared is false when the file has no such type.
func numberProperty(f patternkit.JsFlat, typ, property string) (number, declared bool) {
	written, declared := propertyType(f, typ, property)
	number, _ = numberType(written)
	return number, declared
}

// propertyType returns the type a property of an interface or an object type of
// the file is written with; declared is false when the file has no such type.
func propertyType(f patternkit.JsFlat, typ, property string) (written string, declared bool) {
	if typ == "" {
		return "", false
	}
	head := regexp.MustCompile(`\b(?:interface\s+` + regexp.QuoteMeta(typ) + `\b[^{};=]*|type\s+` + regexp.QuoteMeta(typ) + `\s*=\s*)\{`).FindStringIndex(f.Code)
	if head == nil {
		return "", regexp.MustCompile(`\btype\s+` + regexp.QuoteMeta(typ) + `\s*=`).MatchString(f.Code)
	}
	open := head[1] - 1
	end, ok := f.Closing(open)
	if !ok {
		return "", true
	}
	for at := range nameOffsets(f.Code[open:end], property) {
		if f.EnclosingBrace(open+at) != open {
			continue
		}
		if m := declaredType.FindStringSubmatch(f.Code[open+at+len(property) : end+1]); m != nil {
			return m[1], true
		}
	}
	return "", true
}

// zeroHandled reports a value the function compared with zero, or left on,
// before it is shown.
func zeroHandled(f patternkit.JsFlat, pos int, value string) bool {
	start := max(0, pos-400)
	if fn, ok := f.EnclosingFunction(pos); ok {
		start = fn.Start
	}
	quoted := regexp.QuoteMeta(value)
	return regexp.MustCompile(`(?:^|[^\w$.])` + quoted + `\s*(?:[=!]==?|<=?|>)\s*0\b|\bif\s*\((?:[^&{};\n]*\|\|)?\s*!\s*` + quoted + `\s*(?:\)|\|\|[^&{};\n]*\))`).MatchString(f.Code[start:pos])
}
