package frontendrules

import (
	"regexp"
	"strings"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

var (
	// jsWholeFunction is a value that is a function itself, or one useCallback
	// keeps; wrapSubmit(async (data) => ...) is what a library makes of it.
	jsWholeFunction = regexp.MustCompile(`^(?:(?:React\s*\.\s*)?useCallback\s*(?:<[^()]*>)?\(\s*)?(?:async\b\s*)?(?:function\b|\([^()]*\)\s*(?::[^=;]*)?=>|[A-Za-z_$][\w$]*\s*=>)`)
	jsFirstParam    = regexp.MustCompile(`^[^(=]*(?:\(\s*([A-Za-z_$][\w$]*)?|\b([A-Za-z_$][\w$]*)\s*=>)`)
)

// submitsNatively reports a submit handler that starts an action and leaves the
// native submission in place. The handler and every function that gets the event
// have to be seen: any of them may prevent the default.
func submitsNatively(f patternkit.JsFlat, brace int) bool {
	end, ok := f.Closing(brace)
	if !ok {
		return false
	}
	handler := strings.TrimSpace(f.Code[brace+1 : end])
	if jsHandlerIsName.MatchString(handler) {
		if handler, ok = declaredFunction(f, handler); !ok {
			return false
		}
	}
	if !jsWholeFunction.MatchString(handler) || strings.Contains(handler, "preventDefault") {
		return false
	}
	event := "event" // the global one, when the handler takes none
	if m := jsFirstParam.FindStringSubmatch(handler); m != nil && m[1]+m[2] != "" {
		event = m[1] + m[2]
	} else if m != nil && strings.HasPrefix(strings.TrimSpace(handler[len(m[0]):]), "{") {
		return false // ({ preventDefault }) =>
	}
	uses := 0
	for at := range nameOffsets(handler, event) {
		if uses++; uses > 1 || event == "event" && !strings.HasPrefix(strings.TrimSpace(handler[at+len(event):]), ":") {
			if next := strings.TrimLeft(handler[at+len(event):], " \t\r\n?"); !strings.HasPrefix(next, ".") {
				return false // goes to a function or a variable
			}
		}
	}
	acts := false
	for _, m := range jsCalledName.FindAllStringSubmatch(handler, -1) {
		name := patternkit.JsCompact(m[1])
		last := name[strings.LastIndexByte(name, '.')+1:]
		if text, known := functionText(f, name); known && strings.Contains(text, "preventDefault") {
			return false
		}
		acts = acts || !notAnAction(name, last) && last != "useCallback"
	}
	return acts
}

// declaredFunction returns the code of a function of the file with its
// parameters; false when the name stands for something else.
func declaredFunction(f patternkit.JsFlat, name string) (string, bool) {
	for at := range nameOffsets(f.Code, name) {
		head := strings.TrimRight(f.Code[max(0, at-20):at], " \t\r\n")
		if open := strings.IndexByte(f.Code[at:], '('); open >= 0 && strings.HasSuffix(head, "function") {
			body, ok := jsParametersBody(f, at+open)
			return "function " + f.Code[at:max(at, body.End)], ok
		}
	}
	span, ok := functionSpan(f, name)
	return f.Code[span.Start:span.End], ok
}
