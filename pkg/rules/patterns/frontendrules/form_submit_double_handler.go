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
// default does not submit, and one that does something else is fine.
type FormSubmitDoubleHandlerRule struct {
	*rules.BaseRule
}

// NewFormSubmitDoubleHandlerRule creates the rule
func NewFormSubmitDoubleHandlerRule() *FormSubmitDoubleHandlerRule {
	return &FormSubmitDoubleHandlerRule{BaseRule: rules.NewBaseRule(
		"form-submit-double-handler",
		"patterns",
		"Detects a form whose onSubmit and submit button's onClick call the same function — one press sends the action twice",
		core.SeverityHigh,
	)}
}

var (
	jsxFormStart    = regexp.MustCompile(`<form\b`)
	jsxButtonStart  = regexp.MustCompile(`<(?:button|\w*Button)\b`)
	jsxFormSubmit   = regexp.MustCompile(`\bonSubmit\s*=\s*\{`)
	jsxButtonClick  = regexp.MustCompile(`\bonClick\s*=\s*\{`)
	jsxButtonName   = regexp.MustCompile(`^<(button|\w*Button)\b`)
	jsxButtonType   = regexp.MustCompile(`\btype\s*=\s*\{?\s*['"](\w+)['"]`)
	jsCalledName    = regexp.MustCompile(`(?:^|[^\w$.])((?:[A-Za-z_$][\w$]*\s*\??\.\s*)*[A-Za-z_$][\w$]*)\s*(?:\?\.\s*)?\(`)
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
				if !slices.Contains(submitted, action) || preventsDefault(f, brace, action) {
					continue
				}
				violations = patternkit.JsReport(violations, r.BaseRule, ctx, f.Line(from+click[0]),
					"The button submits the form, whose onSubmit calls "+action+" too — one press runs it twice",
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
	if name == nil {
		return false
	}
	kind := jsxButtonType.FindStringSubmatch(tag)
	if kind == nil {
		return name[1] == "button" && !regexp.MustCompile(`\btype\s*=|\{\s*\.\.\.`).MatchString(tag)
	}
	return kind[1] == "submit"
}

// handlerActions returns the functions a handler attribute calls, or the one it
// names. State setters are not actions: setting a state twice changes nothing.
func handlerActions(f patternkit.JsFlat, brace int) []string {
	end, ok := f.Closing(brace)
	if !ok {
		return nil
	}
	code := strings.TrimSpace(f.Code[brace+1 : end])
	if jsHandlerIsName.MatchString(code) {
		return []string{code}
	}
	var actions []string
	for _, m := range jsCalledName.FindAllStringSubmatch(code, -1) {
		name := strings.ReplaceAll(patternkit.JsCompact(m[1]), "?.", ".")
		last := name[strings.LastIndexByte(name, '.')+1:]
		if slices.Contains(jsNotAnAction, last) || last == "preventDefault" || last == "stopPropagation" || jsStateSetter.MatchString(last) || strings.HasPrefix(name, "console.") {
			continue
		}
		actions = append(actions, name)
	}
	return actions
}

// preventsDefault reports a click that does not submit the form: its handler
// says so, or the function both handlers name does, or that function is defined
// elsewhere and gets the event.
func preventsDefault(f patternkit.JsFlat, brace int, action string) bool {
	end, ok := f.Closing(brace)
	if !ok {
		return true
	}
	handler := strings.TrimSpace(f.Code[brace+1 : end])
	if strings.Contains(handler, "preventDefault") {
		return true
	}
	definition := regexp.MustCompile(`(?:\bfunction\s+|\b(?:const|let|var)\s+)` + regexp.QuoteMeta(action) + `\b`).FindStringIndex(f.Code)
	if definition == nil {
		return jsHandlerIsName.MatchString(handler)
	}
	open := strings.IndexByte(f.Code[definition[1]:], '{')
	if open < 0 {
		return false
	}
	bodyEnd, ok := f.Closing(definition[1] + open)
	return ok && strings.Contains(f.Code[definition[1]:bodyEnd], "preventDefault")
}
