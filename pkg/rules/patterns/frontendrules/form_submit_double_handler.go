package frontendrules

import (
	"regexp"
	"slices"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() {
	rules.Register(NewFormSubmitDoubleHandlerRule())
}

// FormSubmitDoubleHandlerRule detects a form whose onSubmit and whose submit
// button's onClick start the same action:
//
//	<form onSubmit={(e) => { e.preventDefault(); void save(values) }}>
//		<button type="submit" onClick={() => void save(values)}>Save</button>
//	</form>
//
// One press runs the click handler and then submits the form: two requests.
// Enter in a field presses the same button. A click handler that prevents the
// default does not submit, and one that does something else is fine, also
// through the same function: dispatch({ type: 'touch' }).
//
// The other owner may be the browser: an onSubmit that starts a request and
// does not call preventDefault() leaves the native submission in place, and the
// page reloads under the request. Reported when the handler is seen here whole.
type FormSubmitDoubleHandlerRule struct {
	*rules.BaseRule
}

// NewFormSubmitDoubleHandlerRule creates the rule
func NewFormSubmitDoubleHandlerRule() *FormSubmitDoubleHandlerRule {
	return &FormSubmitDoubleHandlerRule{BaseRule: rules.NewBaseRule(
		"form-submit-double-handler",
		"patterns",
		"Detects a form submitted twice by one press: its onSubmit and its submit button's onClick call the same function, or its onSubmit leaves out preventDefault() and the browser submits the form too",
		core.SeverityHigh,
	)}
}

var (
	jsxFormStart   = regexp.MustCompile(`<form\b`)
	jsxButtonStart = regexp.MustCompile(`<(?:button|\w*Button)\b`)
	// jsxFormTarget is a form meant for the browser to submit, or one whose
	// attributes are not all seen.
	jsxFormTarget   = regexp.MustCompile(`\s(?:action|method|target)\s*=|\{\s*\.\.\.`)
	jsxFormSubmit   = regexp.MustCompile(`\bonSubmit\s*=\s*\{`)
	jsxButtonClick  = regexp.MustCompile(`\bonClick\s*=\s*\{`)
	jsxButtonName   = regexp.MustCompile(`^<(button|\w*Button)\b`)
	jsxOtherForm    = regexp.MustCompile(`\sform\s*=`)
	jsxButtonType   = regexp.MustCompile(`\btype\s*=\s*\{?\s*['"](\w+)['"]`)
	jsCalledName    = regexp.MustCompile(`(?:^|[^\w$.])((?:[A-Za-z_$][\w$]*\s*\??\.\s*)*[A-Za-z_$][\w$]*)\s*(?:\?\.\s*)?\(`)
	jsHandlerEvent  = regexp.MustCompile(`^(?:async\b\s*)?\(?\s*([A-Za-z_$][\w$]*)[^()]*\)?\s*=>`)
	jsLiteralValue  = regexp.MustCompile("'[^'\n]*'|\"[^\"\n]*\"|`[^`]*`" + `|\b(?:\d[\w.]*|true|false|null)\b`)
	jsStateSetter   = regexp.MustCompile(`^set[A-Z]`)
	jsNotAnAction   = []string{"if", "for", "while", "switch", "catch", "return", "function", "async", "void", "await", "Number", "String", "Boolean", "parseInt", "parseFloat"}
	jsHandlerIsName = regexp.MustCompile(`^[A-Za-z_$][\w$.]*$`)
)

// AnalyzeFile reports the submit buttons that repeat the action of their form.
func (r *FormSubmitDoubleHandlerRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if !productionFrontendFile(ctx) || ctx.IsGenerated() {
		return nil
	}
	f := patternkit.NewJSFlat(ctx)
	var violations []*core.Violation
	for _, m := range jsxFormStart.FindAllStringIndex(f.Code, -1) {
		start, end, ok := f.JsxElement(m[0])
		if !ok {
			continue
		}
		submit := jsxFormSubmit.FindStringIndex(f.Code[start:end])
		length := strings.Index(f.Code[end:], "</form")
		if submit == nil || length < 0 {
			continue
		}
		if !jsxFormTarget.MatchString(f.Code[start:end]) && submitsNatively(f, start+submit[1]-1) {
			violations = patternkit.JsReport(violations, r.BaseRule, ctx, f.Line(start+submit[0]),
				"onSubmit does not call preventDefault() — the browser submits the form as well, and the page reloads under the request",
				"Take the event and call event.preventDefault() first")
		}
		submitted := handlerActions(f, start+submit[1]-1)
		for _, button := range jsxButtonStart.FindAllStringIndex(f.Code[end:end+length], -1) {
			from, to, ok := f.JsxElement(end + button[0])
			if !ok || !submitsForm(f.Text[from:to]) {
				continue
			}
			click := jsxButtonClick.FindStringIndex(f.Code[from:to])
			if click == nil {
				continue
			}
			brace := from + click[1] - 1
			for _, action := range handlerActions(f, brace) {
				if !slices.ContainsFunc(submitted, action.same) || preventsDefault(f, brace, action) {
					continue
				}
				violations = patternkit.JsReport(violations, r.BaseRule, ctx, f.Line(from+click[0]),
					"The button submits the form, whose onSubmit calls "+action.name+" too — one press runs it twice",
					"Leave the action to onSubmit of the form and drop onClick")
				break
			}
		}
	}
	return violations
}

// submitsForm reports a button of the submit type: a plain button has it by
// default, a component has to say so.
func submitsForm(tag string) bool {
	name := jsxButtonName.FindStringSubmatch(tag)
	if name == nil || jsxOtherForm.MatchString(tag) {
		return false
	}
	kind := jsxButtonType.FindStringSubmatch(tag)
	if kind == nil {
		return name[1] == "button" && !regexp.MustCompile(`\btype\s*=|\{\s*\.\.\.`).MatchString(tag)
	}
	return kind[1] == "submit"
}

// handlerAction is a call an event handler makes.
type handlerAction struct {
	name string
	// literals are the constants among the arguments: they tell apart the
	// actions of one function.
	literals string
	event    bool // the function gets the event
}

func (a handlerAction) same(b handlerAction) bool {
	return a.name == b.name && a.literals == b.literals
}

// handlerActions returns the functions a handler attribute calls, or the one it
// names. State setters are not actions: setting a state twice changes nothing.
// A handler that a call returns, onSubmit={form.wrap(save)}, is not read: it gets
// the event and may prevent the default, as those of form libraries do.
func handlerActions(f patternkit.JsFlat, brace int) []handlerAction {
	end, ok := f.Closing(brace)
	if !ok {
		return nil
	}
	code := strings.TrimSpace(f.Code[brace+1 : end])
	if jsHandlerIsName.MatchString(code) {
		return []handlerAction{{name: code, event: true}}
	}
	if !strings.Contains(code, "=>") && !strings.HasPrefix(code, "function") {
		return nil
	}
	var event *regexp.Regexp
	if m := jsHandlerEvent.FindStringSubmatch(code); m != nil && m[1] != "async" {
		event = regexp.MustCompile(`(?:^|[^\w$.])` + regexp.QuoteMeta(m[1]) + `(?:[^\w$]|$)`)
	}
	var actions []handlerAction
	for _, m := range jsCalledName.FindAllStringSubmatchIndex(f.Code[brace+1:end], -1) {
		name := strings.ReplaceAll(patternkit.JsCompact(f.Code[brace+1+m[2]:brace+1+m[3]]), "?.", ".")
		last := name[strings.LastIndexByte(name, '.')+1:]
		if notAnAction(name, last) {
			continue
		}
		open := brace + m[1]
		closing, ok := f.Closing(open)
		if !ok {
			continue
		}
		actions = append(actions, handlerAction{
			name:     name,
			literals: strings.Join(jsLiteralValue.FindAllString(f.Text[open+1:closing], -1), ","),
			event:    event != nil && event.MatchString(f.Code[open+1:closing]),
		})
	}
	return actions
}

// notAnAction reports a call that starts nothing: a conversion, a state setter,
// a log line; last is the last part of the name.
func notAnAction(name, last string) bool {
	return slices.Contains(jsNotAnAction, last) || last == "preventDefault" || last == "stopPropagation" || jsStateSetter.MatchString(last) || strings.HasPrefix(name, "console.")
}

// preventsDefault reports a click that does not submit the form: its handler
// says so, or the function both handlers call does, or that function is not
// seen here and gets the event.
func preventsDefault(f patternkit.JsFlat, brace int, action handlerAction) bool {
	end, ok := f.Closing(brace)
	if !ok || strings.Contains(f.Code[brace:end], "preventDefault") {
		return true
	}
	for _, other := range handlerActions(f, brace) { // stop(e); save()
		if definition, _ := functionTextAt(f, other.name, brace); other.event && strings.Contains(definition, "preventDefault") {
			return true
		}
	}
	definition, known := functionTextAt(f, action.name, brace)
	return strings.Contains(definition, "preventDefault") || !known && action.event
}

// functionText returns the code of the first function of that name in the file.
func functionText(f patternkit.JsFlat, name string) (string, bool) {
	return functionTextAt(f, name, -1)
}

// functionTextAt returns the code of the function a name stands for at pos.
func functionTextAt(f patternkit.JsFlat, name string, pos int) (string, bool) {
	span, ok := functionSpanAt(f, name, pos)
	return f.Code[span.Start:span.End], ok
}

func functionSpan(f patternkit.JsFlat, name string) (patternkit.JsSpanRange, bool) {
	return functionSpanAt(f, name, -1)
}

// functionSpanAt returns the code of the function a name stands for at pos;
// false when the name is not defined here as one: a property, or what a call
// gives, useSave(). A negative pos takes the first function of that name.
func functionSpanAt(f patternkit.JsFlat, name string, pos int) (patternkit.JsSpanRange, bool) {
	at, function := functionDeclaration(f, name, pos)
	if at < 0 {
		return patternkit.JsSpanRange{}, false
	}
	if function {
		return jsParametersBody(f, at+strings.IndexByte(f.Code[at:], '('))
	}
	start, ok := jsAssignedValue(f.Code, at+len(name))
	if !ok {
		return patternkit.JsSpanRange{}, false
	}
	span := patternkit.JsSpanRange{Start: start, End: f.ExpressionEnd(start, len(f.Code))}
	value := f.Code[span.Start:span.End]
	return span, strings.Contains(value, "=>") || strings.Contains(value, "function")
}

// functionDeclaration returns where the name that is seen at pos is declared:
// as a function, or as a variable with a value. Of several the innermost block
// wins; -1 when there is none, or it is a property taken from an object.
func functionDeclaration(f patternkit.JsFlat, name string, pos int) (at int, function bool) {
	at, block := -1, -2
	statement := f.TopLevelStatement(max(pos, 0))
	// hidden reports a place inside another function: only what stands outside
	// every block is seen from a statement to the next.
	hidden := func(place int) bool {
		return pos >= 0 && (place < statement.Start || place >= statement.End) && strings.Contains(f.Code[f.TopLevelStatement(place).Start:place], "{")
	}
	consider := func(place, brace int, isFunction bool) {
		if brace >= 0 {
			if end, ok := f.Closing(brace); !ok || brace > pos || end < pos {
				return // of another function
			}
		}
		if brace > block {
			at, function, block = place, isFunction, brace
		}
	}
	for place := range nameOffsets(f.Code, name) {
		if hidden(place) {
			continue
		}
		if strings.IndexByte(f.Code[place:], '(') >= 0 && strings.HasSuffix(strings.TrimRight(f.Code[max(0, place-20):place], " \t\r\n"), "function") {
			if pos < 0 {
				return place, true
			}
			consider(place, f.EnclosingBrace(place), true)
		} else if scope, ok := patternScope(f, place, name); ok && pos >= 0 {
			consider(-1, scope, false)
		}
	}
	for place := range variableOffsets(f.Code, name) {
		if _, ok := jsAssignedValue(f.Code, place+len(name)); ok && !hidden(place) {
			if pos < 0 {
				return place, false
			}
			consider(place, f.EnclosingBrace(place), false)
		}
	}
	return at, function
}

var (
	jsPatternEnd      = regexp.MustCompile(`^[^{}()]*\}\s*(?:=[^=>]|:|\))`)
	jsAfterParameters = regexp.MustCompile(`^\s*(?::\s*[\w$.<>\[\]| ]+)?(?:=>|\{)`)
)

// patternScope returns the block where a name taken from an object is seen:
// const { submit } = useEditor(), ({ submit }: Props) => {.
func patternScope(f patternkit.JsFlat, place int, name string) (int, bool) {
	end := place + len(name)
	before := strings.TrimRight(f.Code[max(0, place-declaringWord):place], " \t\r\n")
	if !strings.HasSuffix(before, "{") && !strings.HasSuffix(before, ",") || !jsPatternEnd.MatchString(f.Code[end:min(len(f.Code), end+400)]) {
		return 0, false
	}
	open := f.EnclosingBrace(place)
	if open < 0 {
		return 0, false
	}
	head := strings.TrimRight(f.Code[:open], " \t\r\n")
	if rowDeclared.MatchString(head + " ") {
		return f.EnclosingBrace(open), true
	}
	if !strings.HasSuffix(head, "(") {
		return 0, false
	}
	if end, ok := f.Closing(len(head) - 1); !ok || !jsAfterParameters.MatchString(f.Code[end+1:min(len(f.Code), end+200)]) {
		return 0, false // a call: useHotkeys({ submit })
	}
	body, ok := jsParametersBody(f, len(head)-1)
	return body.Start, ok && f.Code[body.Start] == '{'
}

// jsAssignedValue returns where the value of a declaration starts, past the
// name that ends at pos and its type; false for one without a value.
func jsAssignedValue(code string, pos int) (int, bool) {
	size := strings.IndexAny(code[pos:], "=;\n")
	if size < 0 || code[pos+size] != '=' {
		return 0, false
	}
	start := pos + size + 1
	return start + len(code[start:]) - len(strings.TrimLeft(code[start:], " \t\r\n")), true
}
