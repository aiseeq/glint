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
	rules.Register(falsyPlaceholderRule{newTSRule("falsy-fallback-hides-zero",
		"Detects a number shown as a dash by a truthiness check (total || '—', x ? x.toFixed(2) : '—') — a real 0 reads as missing data",
		checkFalsyPlaceholder)})
}

type falsyPlaceholderRule struct{ *tsRule }

// ReadsOtherFiles reports that the type of a value may stand in a module the
// file imports.
func (falsyPlaceholderRule) ReadsOtherFiles() bool { return true }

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
	declaredType  = regexp.MustCompile(`^\s*\??\s*:\s*([A-Za-z_$][\w$.]*(?:\[\])*(?:\s*\|\s*[A-Za-z_$][\w$.]*)*)`)
	rowTypeName   = regexp.MustCompile(`^[A-Z][\w$]*`)
	// rowParameter follows the element a callback takes, rowArrow any parameter of
	// an arrow function, rowOfLoop the variable of a loop over a list.
	rowParameter  = regexp.MustCompile(`^\s*(?:,[^()]*)?\)?\s*=>`)
	rowArrow      = regexp.MustCompile(`^\s*(?:,[^(){}]*)?\)\s*=>|^\s*=>`)
	rowOfLoop     = regexp.MustCompile(`^\s+of\s+([A-Za-z_$][\w$]*)\s*\)`)
	rowDeclared   = regexp.MustCompile(`\b(?:const|let|var)\s+$`)
	rowOfList     = regexp.MustCompile(`(?:^|[^\w$.])([A-Za-z_$][\w$]*)\s*\??\.\s*(?:map|forEach|flatMap|filter)\s*\(\s*\(?\s*$`)
	jsDecimalType = regexp.MustCompile(`\b(?:Decimal|BigNumber|Big)\b`)
)

// checkFalsyPlaceholder reports a value known to be a number that a truthiness
// check replaces with a placeholder.
func checkFalsyPlaceholder(r *tsRule, ctx *core.FileContext, f patternkit.JsFlat) []*core.Violation {
	var out []*core.Violation
	for _, re := range []*regexp.Regexp{falsyOrPlaceholder, falsyTernaryPlaceholder} {
		for _, m := range re.FindAllStringSubmatchIndex(f.Text, -1) {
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
			if neverZero.MatchString(name) && !hasZero.MatchString(name) || !numberValue(ctx, f, m[0], value, name, shown) || zeroHandled(f, m[0], value) {
				continue
			}
			out = patternkit.JsReport(out, r.BaseRule, ctx, f.Line(m[0]),
				patternkit.JsCompact(value)+" is a number, and the truthiness check shows a real 0 as missing data",
				"Test for a missing value only: "+patternkit.JsCompact(value)+" ?? '—' or == null")
		}
	}
	return out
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

// numberValue reports a value the file, or the module it takes the type of the
// row from, types as a number, or one the shown branch formats with toFixed while the file has no decimal type: a decimal
// object is truthy at zero.
func numberValue(ctx *core.FileContext, f patternkit.JsFlat, pos int, value, name, shown string) bool {
	number := false
	for at := range nameOffsets(f.Code, name) {
		m := declaredType.FindStringSubmatch(f.Code[at+len(name) : min(len(f.Code), at+len(name)+200)])
		if m == nil || at > 0 && f.Code[at-1] == '.' {
			continue
		}
		numeric, other := numberType(m[1])
		if other {
			return false
		}
		number = number || numeric
	}
	return number || importedNumber(ctx, f, pos, value) || strings.Contains(patternkit.JsCompact(shown), patternkit.JsCompact(value)+".toFixed(") && !jsDecimalType.MatchString(f.Code)
}

// numberType reports a type that is a number, and one that is something else;
// null and undefined are neither.
func numberType(written string) (numeric, other bool) {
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

// importedNumber reports row.total whose row has a type of another module,
// where total is a number.
func importedNumber(ctx *core.FileContext, f patternkit.JsFlat, pos int, value string) bool {
	row, property, dotted := strings.Cut(strings.ReplaceAll(patternkit.JsCompact(value), "?.", "."), ".")
	if strings.Contains(property, ".") {
		return false
	}
	statement := f.TopLevelStatement(pos)
	typ := ""
	if dotted {
		typ = rowType(f.Code[statement.Start:statement.End], row)
	} else {
		property = row
		typ = givenProperties(f.Code[statement.Start:pos], row)
	}
	return typ != "" && numberInModules(ctx, moduleType{file: filepath.ToSlash(ctx.RelPath), flat: f, name: typ}, property)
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

// givenProperties returns the type of the parameter whose properties the name
// is among: ({ total }: CellProps) =>.
func givenProperties(code, name string) string {
	found := ""
	for _, m := range regexp.MustCompile(`\{[^{}:=]*\b`+regexp.QuoteMeta(name)+`\b[^{}:=]*\}\s*:\s*([A-Z][\w$]*)\s*[,)]`).FindAllStringSubmatch(code, -1) {
		if found != "" && found != m[1] {
			return ""
		}
		found = m[1]
	}
	return found
}

// rowType returns the type every declaration of the name in a statement gives
// it: row: Row, or an element of rows: Row[]. Empty when they differ or one has
// no type to be seen.
func rowType(code, row string) string {
	found := ""
	agree := func(typ string) bool {
		same := typ != "" && (found == "" || found == typ)
		found = typ
		return same
	}
	for at := range nameOffsets(code, row) {
		before, after := code[:at], code[at+len(row):]
		if m := declaredType.FindStringSubmatch(after[:min(len(after), 200)]); m != nil {
			if rowTypeName.FindString(m[1]) != m[1] || !agree(m[1]) {
				return ""
			}
			continue
		}
		list := rowOfList.FindStringSubmatch(before[max(0, at-120):])
		if list != nil && rowParameter.MatchString(after) {
			if !agree(listType(code, list[1])) {
				return ""
			}
			continue
		}
		if m := rowOfLoop.FindStringSubmatch(after); m != nil && rowDeclared.MatchString(before) {
			if !agree(listType(code, m[1])) {
				return ""
			}
			continue
		}
		if rowDeclared.MatchString(before) || rowArrow.MatchString(after) && !strings.HasSuffix(strings.TrimSpace(before), ".") {
			return "" // a value whose type is not written
		}
	}
	return found
}

// listType returns the type of the elements of a list: rows: Row[], or
// const [rows, setRows] = useState<Row[]>([]).
func listType(code, list string) string {
	quoted := regexp.QuoteMeta(list)
	found := ""
	for _, m := range regexp.MustCompile(`(?:^|[^\w$.])`+quoted+`\s*\??\s*:\s*(?:readonly\s+)?([A-Z][\w$]*)(\[\])?|\[\s*`+quoted+`\b[^\]=]*\]\s*=\s*(?:React\s*\.\s*)?useState\s*<\s*([A-Z][\w$]*)\[\]|\b(?:const|let|var)\s+`+quoted+`\s*=()`).FindAllStringSubmatch(code, -1) {
		typ := m[3]
		if m[2] != "" {
			typ = m[1]
		}
		if typ == "" || found != "" && found != typ {
			return ""
		}
		found = typ
	}
	return found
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
	head := regexp.MustCompile(`\b(?:interface\s+` + regexp.QuoteMeta(typ) + `\b[^{};=]*|type\s+` + regexp.QuoteMeta(typ) + `\s*=\s*)\{`).FindStringIndex(f.Code)
	if head == nil {
		return false, regexp.MustCompile(`\btype\s+` + regexp.QuoteMeta(typ) + `\s*=`).MatchString(f.Code)
	}
	open := head[1] - 1
	end, ok := f.Closing(open)
	if !ok {
		return false, true
	}
	for at := range nameOffsets(f.Code[open:end], property) {
		if f.EnclosingBrace(open+at) != open {
			continue
		}
		if m := declaredType.FindStringSubmatch(f.Code[open+at+len(property) : end+1]); m != nil {
			numeric, _ := numberType(m[1])
			return numeric, true
		}
	}
	return false, true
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
