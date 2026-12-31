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
	jsStopsSubmit   = regexp.MustCompile(`preventDefault|\breturnValue\b`)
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
		if handler, ok = declaredFunction(f, handler, brace); !ok {
			return false
		}
	}
	if !jsWholeFunction.MatchString(handler) || jsStopsSubmit.MatchString(handler) {
		return false
	}
	if passesEvent(handler) {
		return false
	}
	acts := false
	for _, m := range jsCalledName.FindAllStringSubmatch(handler, -1) {
		name := patternkit.JsCompact(m[1])
		last := name[strings.LastIndexByte(name, '.')+1:]
		if text, known := functionTextAt(f, name, brace); known && strings.Contains(text, "preventDefault") {
			return false
		}
		acts = acts || !notAnAction(name, last) && last != "useCallback"
	}
	return acts
}

// passesEvent reports a handler that gives its event away, to a function or a
// variable that may prevent the default, or takes it apart.
func passesEvent(handler string) bool {
	event := "event" // the global one, when the handler takes none
	parameter := 0
	if m := jsFirstParam.FindStringSubmatch(handler); m != nil {
		if m[1]+m[2] != "" {
			event, parameter = m[1]+m[2], 1
		} else if rest := strings.TrimSpace(handler[len(m[0]):]); strings.HasPrefix(rest, "{") || strings.HasPrefix(rest, "...") {
			return true // ({ preventDefault }) =>, (...args) =>
		}
	}
	for at := range nameOffsets(handler, event) {
		if parameter > 0 {
			parameter-- // its own place in the parameters
			continue
		}
		if !strings.HasPrefix(strings.TrimLeft(handler[at+len(event):], " \t\r\n?"), ".") {
			return true
		}
	}
	return false
}

// declaredFunction returns the code of the function a name stands for at pos,
// with its parameters; false when it stands for something else.
func declaredFunction(f patternkit.JsFlat, name string, pos int) (string, bool) {
	at, function := functionDeclaration(f, name, pos)
	span, ok := functionSpanAt(f, name, pos)
	if function && ok {
		return "function " + f.Code[at:span.End], true
	}
	return f.Code[span.Start:span.End], ok
}
