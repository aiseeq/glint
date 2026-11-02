package frontendrules

import (
	"go/ast"
	"regexp"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() {
	rules.Register(newTSRule("ts-response-field-defaults-to-empty",
		"Detects a response field answered with [] or 0 when it is not an array or a number (Array.isArray(r.items) ? r.items : []) — a malformed response shows as no data",
		checkResponseFieldDefault))
	rules.Register(newTSRule("ts-coerced-number-fallback-dead",
		"Detects Number(x).toFixed(...) || '-' and Number(x) ?? y — the coerced value is never falsy or nullish, and the fallback never shows",
		checkCoercedNumberFallback))
	rules.Register(newTSRule("ts-partial-body-sent-with-put",
		"Detects a Partial<T> parameter sent as the body of a PUT — PUT replaces the record, and every field the caller left out is emptied",
		checkPartialPut))
	rules.Register(newTSRule("ts-form-number-unchecked-in-payload",
		"Detects parseFloat/Number of a value put into a request payload with no NaN check in the function — text in a number field is sent as null",
		checkFormNumberPayload))
	rules.Register(newTSRule("ts-url-filter-enum-unvalidated",
		"Detects a status, direction or other enum filter taken as is from a link or saved state while a sibling filter of the same object is checked against its allowed values",
		checkURLFilterEnum))
}

// tsRule is a rule over one TS/JS file read as jsFlat: a production
// frontend file, or a test file for the rules about tests.
type tsRule struct {
	*rules.BaseRule
	accept func(ctx *core.FileContext) bool
	check  func(r *tsRule, ctx *core.FileContext, f patternkit.JsFlat) []*core.Violation
}

func newTSRule(name, description string, check func(*tsRule, *core.FileContext, patternkit.JsFlat) []*core.Violation) *tsRule {
	return &tsRule{BaseRule: rules.NewBaseRule(name, "patterns", description, core.SeverityMedium), accept: productionFrontendFile, check: check}
}

// newTSTestRule makes a rule over the TS/JS test and e2e files and the test
// runner configs.
func newTSTestRule(name, description string, check func(*tsRule, *core.FileContext, patternkit.JsFlat) []*core.Violation) *tsRule {
	return &tsRule{BaseRule: rules.NewBaseRule(name, "patterns", description, core.SeverityMedium), accept: frontendTestFile, check: check}
}

// AnalyzeFile reads a TS/JS file the rule accepts and checks it.
func (r *tsRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if !r.accept(ctx) {
		return nil
	}
	return r.check(r, ctx, patternkit.NewJSFlat(ctx))
}

const jsMemberPath = `[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)+`

var (
	responseArrayDefault  = regexp.MustCompile(`Array\.isArray\(\s*(` + jsMemberPath + `)\s*\)\s*\?\s*(` + jsMemberPath + `)(?:\s+as\s+[\w$<>\[\]., |]+?)?\s*:\s*\[\s*\]`)
	responseNumberDefault = regexp.MustCompile(`typeof\s+(` + jsMemberPath + `)\s*===?\s*['"]number['"]\s*\?\s*(` + jsMemberPath + `)(?:\s+as\s+number)?\s*:\s*0\b`)
)

// checkResponseFieldDefault reports a field of an object answered with an
// empty array or zero when its type is wrong.
func checkResponseFieldDefault(r *tsRule, ctx *core.FileContext, f patternkit.JsFlat) []*core.Violation {
	var out []*core.Violation
	for _, re := range []*regexp.Regexp{responseArrayDefault, responseNumberDefault} {
		for _, m := range re.FindAllStringSubmatchIndex(f.Text, -1) {
			tested, used := f.Text[m[2]:m[3]], f.Text[m[4]:m[5]]
			if tested != used {
				continue
			}
			out = patternkit.JsReport(out, r.BaseRule, ctx, f.Line(m[0]),
				tested+" is replaced by an empty value when it has the wrong type — a malformed response shows as no data",
				"Throw on a response of the wrong shape, and let the caller show the error")
		}
	}
	return out
}

var (
	numberCoercion   = regexp.MustCompile(`\b(?:Number|parseFloat|parseInt)\s*\(`)
	numberMethodTail = regexp.MustCompile(`^(?:\s*\.\s*(?:toFixed|toLocaleString|toPrecision|toString)\s*\()`)
	fallbackOperator = regexp.MustCompile(`^\s*(\|\||\?\?)`)
)

// checkCoercedNumberFallback reports a fallback after a coerced number that
// can never be taken: a formatted number is a non-empty string even for NaN,
// and a number is never nullish.
func checkCoercedNumberFallback(r *tsRule, ctx *core.FileContext, f patternkit.JsFlat) []*core.Violation {
	var out []*core.Violation
	for _, m := range numberCoercion.FindAllStringIndex(f.Code, -1) {
		if m[0] > 0 && f.Code[m[0]-1] == '.' {
			continue // Number.isFinite(...) and the like
		}
		end, ok := f.Closing(m[1] - 1)
		if !ok {
			continue
		}
		formatted := false
		for {
			tail := numberMethodTail.FindStringIndex(f.Code[end+1:])
			if tail == nil {
				break
			}
			if end, ok = f.Closing(end + tail[1]); !ok {
				break
			}
			formatted = true
		}
		if !ok {
			continue
		}
		op := fallbackOperator.FindStringSubmatch(f.Code[end+1:])
		if op == nil || (op[1] == "||" && !formatted) {
			continue // Number(x) || 0 does catch NaN and 0
		}
		out = patternkit.JsReport(out, r.BaseRule, ctx, f.Line(m[0]),
			"The value before "+op[1]+" is a coerced number that is never falsy or nullish — the fallback never shows, and NaN reaches the screen",
			"Check Number.isFinite on the number and choose the fallback before formatting it")
	}
	return out
}

var (
	partialParam = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*\??\s*:\s*Partial\s*<`)
	putMethod    = regexp.MustCompile(`['"]PUT['"]`)
)

// checkPartialPut reports a Partial<T> parameter of a function whose body
// sends it with PUT.
func checkPartialPut(r *tsRule, ctx *core.FileContext, f patternkit.JsFlat) []*core.Violation {
	var out []*core.Violation
	for _, m := range partialParam.FindAllStringSubmatchIndex(f.Code, -1) {
		name := f.Code[m[2]:m[3]]
		body, ok := paramFunctionBody(f, m[0])
		if !ok {
			continue
		}
		text := f.Text[body.Start:body.End]
		uses := regexp.MustCompile(`(?:^|[^\w$.])` + regexp.QuoteMeta(name) + `\b`)
		if !putMethod.MatchString(text) || !uses.MatchString(f.Code[body.Start:body.End]) {
			continue
		}
		out = patternkit.JsReport(out, r.BaseRule, ctx, f.Line(m[0]),
			name+" is a Partial and goes out as the body of a PUT — the server replaces the record, and every field left out is emptied",
			"Send the full object (the record as read, with the edit applied), or use PATCH where the server merges the fields")
	}
	return out
}

// paramFunctionBody returns the body of the function whose parameter list
// holds the offset.
func paramFunctionBody(f patternkit.JsFlat, pos int) (patternkit.JsSpanRange, bool) {
	depth := 0
	open := -1
	for i := pos - 1; i >= 0 && open < 0; i-- {
		switch f.Code[i] {
		case ')', ']', '}':
			depth++
		case '(', '[', '{':
			if depth == 0 {
				if f.Code[i] != '(' {
					return patternkit.JsSpanRange{}, false
				}
				open = i
			}
			depth--
		}
	}
	if open < 0 {
		return patternkit.JsSpanRange{}, false
	}
	closeParen, ok := f.Closing(open)
	if !ok {
		return patternkit.JsSpanRange{}, false
	}
	// The body opens at the first '{' after the list and an optional return
	// type that holds no braces of its own.
	brace := strings.IndexAny(f.Code[closeParen:], "{;")
	if brace < 0 || f.Code[closeParen+brace] != '{' {
		return patternkit.JsSpanRange{}, false
	}
	start := closeParen + brace
	end, ok := f.Closing(start)
	return patternkit.JsSpanRange{Start: start, End: end}, ok
}

var (
	payloadNumberProperty = regexp.MustCompile(`^\s*[A-Za-z_$][\w$]*\s*:\s*(?:[^?:]+\?\s*)?(?:parseFloat|Number|parseInt)\s*\([^()]*(?:\([^()]*\)[^()]*)*\)\s*(?::\s*(?:undefined|null)\s*)?$`)
	payloadNumberAssign   = regexp.MustCompile(`(?m)^[ \t]*([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)\s*=\s*(?:parseFloat|Number|parseInt)\s*\(`)
	nanCheck              = regexp.MustCompile(`\b(?:isNaN|isFinite)\s*\(`)
)

// checkFormNumberPayload reports a parsed number put into an object passed
// to an awaited call (a request), or assigned to a field of a local object,
// in a function that never checks a parsed number for NaN.
func checkFormNumberPayload(r *tsRule, ctx *core.FileContext, f patternkit.JsFlat) []*core.Violation {
	var out []*core.Violation
	report := func(pos int) {
		if fn, ok := f.EnclosingFunction(pos); ok {
			if end, ok := f.Closing(fn.Brace); ok && nanCheck.MatchString(f.Code[fn.Brace:end]) {
				return
			}
		}
		out = patternkit.JsReport(out, r.BaseRule, ctx, f.Line(pos),
			"A parsed number goes into the payload unchecked — text in the field is NaN, which JSON sends as null, and the server clears the value",
			"Check Number.isFinite on the parsed value and show the field error before sending")
	}
	for _, object := range payloadObjects(f.Code) {
		if !object.awaitedCall || object.close < 0 {
			continue
		}
		for _, item := range object.items {
			text := f.Code[item.Start:item.End]
			if payloadNumberProperty.MatchString(text) && !hasFallback(f, item) {
				report(item.Start + len(text) - len(strings.TrimLeft(text, " \t\n")))
			}
		}
	}
	for _, m := range payloadNumberAssign.FindAllStringSubmatchIndex(f.Code, -1) {
		name := f.Code[m[2]:m[3]]
		fn, ok := f.EnclosingFunction(m[0])
		if !ok {
			continue
		}
		declared := regexp.MustCompile(`\b(?:const|let)\s+` + regexp.QuoteMeta(name) + `\b[^=]*=\s*\{`)
		if declared.MatchString(f.Code[fn.Brace:m[0]]) {
			report(m[2])
		}
	}
	return out
}

type payloadObject struct {
	close       int
	awaitedCall bool
	items       []patternkit.JsSpanRange
}

type payloadDelimiter struct {
	object    int
	itemStart int
}

type payloadParen struct {
	awaitedCall bool
	barrier     bool
}

// payloadObjects finds brace pairs and whether an object is a direct argument
// of an awaited call in one pass. Repeated EnclosingParen and Closing scans
// make a minified line quadratic in the number of object literals.
func payloadObjects(code string) []payloadObject {
	objects := make([]payloadObject, 0)
	stack := make([]payloadDelimiter, 0)
	parens := make([]payloadParen, 0)
	for i := 0; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			objectIndex := -1
			if code[i] == '{' {
				objectIndex = len(objects)
				objects = append(objects, payloadObject{
					close:       -1,
					awaitedCall: len(parens) > 0 && directCallArgument(code, i, parens[len(parens)-1]),
				})
			}
			itemStart := -1
			if objectIndex >= 0 {
				itemStart = i + 1
			}
			stack = append(stack, payloadDelimiter{object: objectIndex, itemStart: itemStart})
			if code[i] == '(' {
				parens = append(parens, payloadParen{awaitedCall: awaitedCalleeBefore(code, i)})
			}
		case ')', ']', '}':
			if len(stack) > 0 {
				last := len(stack) - 1
				delimiter := stack[last]
				stack = stack[:last]
				if delimiter.object >= 0 {
					objects[delimiter.object].close = i
					if strings.TrimSpace(code[delimiter.itemStart:i]) != "" {
						objects[delimiter.object].items = append(objects[delimiter.object].items, patternkit.JsSpanRange{Start: delimiter.itemStart, End: i})
					}
				}
			}
			if code[i] == ')' && len(parens) > 0 {
				parens = parens[:len(parens)-1]
			} else if code[i] == '}' && len(parens) > 0 {
				parens[len(parens)-1].barrier = true
			}
		case ',':
			if len(stack) > 0 {
				last := len(stack) - 1
				delimiter := &stack[last]
				if delimiter.object >= 0 {
					objects[delimiter.object].items = append(objects[delimiter.object].items, patternkit.JsSpanRange{Start: delimiter.itemStart, End: i})
					delimiter.itemStart = i + 1
				}
			}
		}
	}
	return objects
}

func directCallArgument(code string, open int, paren payloadParen) bool {
	previous := open - 1
	for previous >= 0 && (code[previous] == ' ' || code[previous] == '\t' || code[previous] == '\n') {
		previous--
	}
	if previous < 0 || code[previous] != '(' && code[previous] != ',' {
		return false
	}
	return paren.awaitedCall && !paren.barrier
}

func awaitedCalleeBefore(code string, paren int) bool {
	i := paren
	for i > 0 && (code[i-1] == ' ' || code[i-1] == '\t' || code[i-1] == '\n') {
		i--
	}
	calleeEnd := i
	for i > 0 {
		c := code[i-1]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$' || c == '.' || c == '?' {
			i--
			continue
		}
		break
	}
	if i == calleeEnd {
		return false
	}
	for i > 0 && (code[i-1] == ' ' || code[i-1] == '\t' || code[i-1] == '\n') {
		i--
	}
	return i >= len("await") && code[i-len("await"):i] == "await" && (i == len("await") || !helpers.IsIdentifierChar(code[i-len("await")-1]))
}

// hasFallback reports a property value ending in || or ?? fallback.
func hasFallback(f patternkit.JsFlat, item patternkit.JsSpanRange) bool {
	text := f.Code[item.Start:item.End]
	return strings.Contains(text, "||") || strings.Contains(text, "??")
}

var (
	enumFilterKey          = regexp.MustCompile(`^(?:status|state|direction|type|kind|side|mode|category|level|stage|phase)$`)
	filterPropertyKey      = regexp.MustCompile(`^\s*([A-Za-z_$][\w$]*)\s*:\s*`)
	rawFilterValue         = regexp.MustCompile(`(?s)^(?:typeof\s+[\w$.]+\s*===?\s*['"]string['"]\s*\?\s*[\w$.]+\s*:\s*['"]{2}|[\w$]+\.get\(\s*['"][\w-]+['"]\s*\)(?:\s*(?:\?\?|\|\|)\s*['"]{2})?|[\w$]+\.[\w$]+(?:\s*(?:\?\?|\|\|)\s*['"]{2})?)$`)
	validatorCall          = regexp.MustCompile(`^([A-Za-z_$][\w$]*)\s*\(`)
	allowedValueDefinition = regexp.MustCompile(`\b(?:const|let|function)\s+([A-Za-z_$][\w$]*)\b`)
	allowedValuesCheck     = regexp.MustCompile(`\.(?:has|includes)\s*\(`)
)

// checkURLFilterEnum reports raw enum filters of an object literal in which
// another filter goes through a function that checks the allowed values.
func checkURLFilterEnum(r *tsRule, ctx *core.FileContext, f patternkit.JsFlat) []*core.Violation {
	var out []*core.Violation
	validators := allowedValueValidators(f)
	for _, object := range payloadObjects(f.Code) {
		if object.close >= 0 {
			out = append(out, rawEnumFilters(r, ctx, f, object.items, validators)...)
		}
	}
	return out
}

func rawEnumFilters(r *tsRule, ctx *core.FileContext, f patternkit.JsFlat, items []patternkit.JsSpanRange, validators map[string]bool) []*core.Violation {
	var raw []patternkit.JsSpanRange
	checked := false
	for _, item := range items {
		text := f.Text[item.Start:item.End]
		key := filterPropertyKey.FindStringSubmatchIndex(text)
		if key == nil {
			continue
		}
		name := text[key[2]:key[3]]
		value := strings.Trim(text[key[1]:], " \t\n\f\r")
		if call := validatorCall.FindStringSubmatch(value); call != nil && checksAllowedValues(f, call[1], validators) {
			checked = true
			continue
		}
		if enumFilterKey.MatchString(name) && rawFilterValue.MatchString(value) {
			raw = append(raw, item)
		}
	}
	if !checked {
		return nil
	}
	var out []*core.Violation
	for _, item := range raw {
		text := f.Text[item.Start:item.End]
		pos := item.Start + len(text) - len(strings.TrimLeft(text, " \t\n"))
		out = patternkit.JsReport(out, r.BaseRule, ctx, f.Line(pos),
			"The filter is taken as is while its sibling is checked against its allowed values — a value from an old link or saved state goes to the API and empties the list",
			"Check the value against the allowed set (in its canonical case) and show the rejected one")
	}
	return out
}

// allowedValueValidators indexes functions that check their input against a
// set or list of allowed values in a single pass over the file.
func allowedValueValidators(f patternkit.JsFlat) map[string]bool {
	validators := make(map[string]bool)
	for _, def := range allowedValueDefinition.FindAllStringSubmatchIndex(f.Code, -1) {
		name := f.Code[def[2]:def[3]]
		end := min(def[1]+400, len(f.Code))
		checked := allowedValuesCheck.MatchString(f.Code[def[1]:end])
		for start := 0; start <= len(name); {
			stop := strings.IndexByte(name[start:], '$')
			if stop < 0 {
				stop = len(name)
			} else {
				stop += start
			}
			if stop > start {
				part := name[start:stop]
				if _, seen := validators[part]; !seen {
					validators[part] = checked
				}
			}
			if stop == len(name) {
				break
			}
			start = stop + 1
		}
	}
	return validators
}

// checksAllowedValues reports whether name has a definition that checks its
// input against a set or list of allowed values.
func checksAllowedValues(_ patternkit.JsFlat, name string, cache map[string]bool) bool {
	return cache[name]
}

// TSNumberFieldForDecimalJSONRule detects a TypeScript response field typed
// number whose Go counterpart is a decimal:
//
//	type NAVSnapshot struct { UnitPrice SafeAmountDecimal `json:"unitPrice"` }
//	export interface NAVSnapshot { unitPrice: number }
//
// A decimal marshals as a JSON string (shopspring's default, kept by the
// wrappers around it), so the field holds "1.2345" while the compiler
// believes it is a number: unitPrice.toFixed(4) throws, and a + b
// concatenates. An interface matches a Go struct of the same name, a field
// the struct's json name; a project that sets
// decimal.MarshalJSONWithoutQuotes = true sends numbers and is left alone.
type TSNumberFieldForDecimalJSONRule struct {
	*rules.BaseRule
	// decimals maps a struct name to the json names of its decimal fields.
	decimals map[string]map[string]bool
}

// NewTSNumberFieldForDecimalJSONRule creates the rule
func NewTSNumberFieldForDecimalJSONRule() *TSNumberFieldForDecimalJSONRule {
	r := &TSNumberFieldForDecimalJSONRule{BaseRule: rules.NewBaseRule(
		"ts-number-field-for-decimal-json",
		"patterns",
		"Detects a TypeScript interface field typed number whose Go struct of the same name holds a decimal there — the JSON carries a string, and number methods throw on it",
		core.SeverityMedium,
	)}
	r.ResetState()
	return r
}

func init() { rules.Register(NewTSNumberFieldForDecimalJSONRule()) }

// ResetState drops the root's structs.
func (r *TSNumberFieldForDecimalJSONRule) ResetState() {
	r.decimals = make(map[string]map[string]bool)
}

var decimalTypeName = regexp.MustCompile(`Decimal$`)

// UseProjectFiles collects the decimal json fields of the Go structs.
func (r *TSNumberFieldForDecimalJSONRule) UseProjectFiles(files []*core.FileContext) {
	r.decimals = decimalJSONStructFields(files)
}

// decimalJSONStructFields collects decimal and non-decimal JSON field names
// from production Go structs, then removes fields with conflicting types.
func decimalJSONStructFields(files []*core.FileContext) map[string]map[string]bool {
	decimals := make(map[string]map[string]bool)
	conflicts := make(map[string]map[string]bool)
	for _, ctx := range files {
		if !patternkit.ProductionGoFile(ctx) {
			continue
		}
		if strings.Contains(string(ctx.Content), "MarshalJSONWithoutQuotes = true") {
			return make(map[string]map[string]bool)
		}
		ast.Inspect(ctx.GoAST, func(n ast.Node) bool {
			spec, ok := n.(*ast.TypeSpec)
			if !ok {
				return true
			}
			st, ok := spec.Type.(*ast.StructType)
			if !ok {
				return true
			}
			for _, field := range st.Fields.List {
				name, ok := patternkit.JsonFieldName(field, false)
				if !ok || len(field.Names) != 1 || name == "" || name == "-" {
					continue
				}
				set := decimals
				if !decimalTypeName.MatchString(typeIdentName(field.Type)) {
					set = conflicts
				}
				if set[spec.Name.Name] == nil {
					set[spec.Name.Name] = make(map[string]bool)
				}
				set[spec.Name.Name][name] = true
			}
			return true
		})
	}
	for structName, fields := range conflicts {
		for name := range fields {
			delete(decimals[structName], name)
		}
	}
	return decimals
}

// typeIdentName returns the last identifier of a field type: SafeAmountDecimal
// for models.SafeAmountDecimal, *SafeAmountDecimal and []SafeAmountDecimal stay out.
func typeIdentName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.SelectorExpr:
		return t.Sel.Name
	case *ast.StarExpr:
		return typeIdentName(t.X)
	}
	return ""
}

var (
	tsTypeStart   = regexp.MustCompile(`\b(?:interface\s+([A-Z][\w$]*)\b[^{]*|type\s+([A-Z][\w$]*)\s*=\s*)\{`)
	tsNumberField = regexp.MustCompile(`^\s*([A-Za-z_$][\w$]*)\s*\??\s*:\s*number(?:\s*\|\s*(?:null|undefined))*\s*[;,]?\s*$`)
)

// AnalyzeFile reports the number fields of the file's interfaces that their
// Go structs hold as decimals.
func (r *TSNumberFieldForDecimalJSONRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if len(r.decimals) == 0 || !productionFrontendFile(ctx) {
		return nil
	}
	f := patternkit.NewJSFlat(ctx)
	var out []*core.Violation
	for _, m := range tsTypeStart.FindAllStringSubmatchIndex(f.Code, -1) {
		name := ""
		for _, g := range []int{2, 4} {
			if m[g] >= 0 {
				name = f.Code[m[g]:m[g+1]]
			}
		}
		fields := r.decimals[name]
		if len(fields) == 0 {
			continue
		}
		end, ok := f.Closing(m[1] - 1)
		if !ok {
			continue
		}
		for line := range strings.SplitSeq(f.Code[m[1]:end], "\n") {
			fm := tsNumberField.FindStringSubmatch(line)
			if fm == nil || !fields[fm[1]] {
				continue
			}
			pos := m[1] + strings.Index(f.Code[m[1]:end], line)
			out = patternkit.JsReport(out, r.BaseRule, ctx, f.Line(pos),
				name+"."+fm[1]+" is typed number, and the Go struct "+name+" holds a decimal there, which arrives as a JSON string — number methods throw on it",
				"Type the field string (or number | string) and convert it where a number is needed")
		}
	}
	return out
}
