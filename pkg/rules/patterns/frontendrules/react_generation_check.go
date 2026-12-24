package frontendrules

import (
	"regexp"
	"strings"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

// effectLoad is a function an effect loads through and its dependency list
// (the function itself when it has none).
type effectLoad struct{ fn, deps patternkit.JsSpanRange }

// generationCheck is a function a custom hook returned, which tells whether
// the selection the load began with is still the current one:
//
//	const isCurrent = useGeneration(selectedId)
//	...
//	const rows = await api.list(selectedId)
//	if (!isCurrent()) return
//	setRows(rows)
//
// The hook's own effect retires the old generation, so the load needs no
// cleanup of its own.
type generationCheck struct {
	// leaves matches the condition of if (!isCurrent()) return, also written as
	// a comparison.
	leaves *regexp.Regexp
	// call is the plain call of the check; affirmed matches one compared with
	// true or not with false, which means the same.
	call     string
	affirmed *regexp.Regexp
	// holds matches a condition that calls the check, negated one that calls
	// it negated or compares it with anything else.
	holds, negated *regexp.Regexp
}

var (
	jsHookResult = regexp.MustCompile(`\bconst\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]*)?=\s*(use[A-Z][\w$]*)\s*(?:<[^()]*>\s*)?\(`)
	jsNextLoad   = regexp.MustCompile(`\bawait\b|\.then\s*\(`)
	// reactOwnHooks return nothing that tells one selection from the next.
	reactOwnHooks = map[string]bool{
		"useCallback": true, "useMemo": true, "useState": true, "useReducer": true, "useRef": true, "useContext": true,
		"useDeferredValue": true, "useTransition": true, "useId": true, "useSyncExternalStore": true, "useEffectEvent": true,
	}
)

// generationChecks returns the hook results of the component among the
// dependencies of a load.
func generationChecks(f patternkit.JsFlat, scope int, deps patternkit.JsSpanRange) []*generationCheck {
	listed := make(map[string]bool)
	for _, dep := range f.ArrayIdents(deps) {
		listed[dep.Name] = true
	}
	if len(listed) == 0 {
		return nil
	}
	var checks []*generationCheck
	for _, m := range jsHookResult.FindAllStringSubmatchIndex(f.Code, -1) {
		name := f.Code[m[2]:m[3]]
		if !listed[name] || reactOwnHooks[f.Code[m[4]:m[5]]] || f.EnclosingBrace(m[0]) != scope {
			continue
		}
		call := regexp.QuoteMeta(name) + `\s*\(\s*\)`
		checks = append(checks, &generationCheck{
			leaves:   regexp.MustCompile(`^\s*(?:!\s*` + call + `|` + call + `\s*(?:===?\s*false|!==?\s*true)\b|(?:false\s*===?|true\s*!==?)\s*` + call + `)\s*(?:\|\||$)`),
			holds:    regexp.MustCompile(`(?:^|[^\w$.])` + call),
			negated:  regexp.MustCompile(`!\s*` + call + `|` + call + `\s*[=!]=|[=!]=\s*` + call),
			call:     name + "()",
			affirmed: regexp.MustCompile(call + `\s*(?:===?\s*true|!==?\s*false)\b|\b(?:true\s*===?|false\s*!==?)\s*` + call),
		})
	}
	return checks
}

// checkedBefore reports a state write at pos, in the load that starts at
// start, reached only while one of the checks holds, with no further await
// between the check and the write; pos is the parenthesis of the setter's call.
func checkedBefore(f patternkit.JsFlat, start, pos int, checks []*generationCheck) bool {
	if len(checks) == 0 {
		return false
	}
	if end, ok := f.Closing(pos); !ok || jsNextLoad.MatchString(f.Code[pos:end]) {
		return false // setRows(await api.details(rows))
	}
	for _, check := range checks {
		// if (isCurrent()) setLoading(false)
		statement := f.EnclosingBrace(pos)
		if cond, ok := lastCondition(f, max(statement+1, start), pos); ok && check.asserts(cond) {
			return true
		}
		for block := statement; block >= start; block = f.EnclosingBrace(block) {
			if check.leftBefore(f, block, pos) {
				return true
			}
			if cond, ok := f.IfCondition(block); ok && check.asserts(f.Code[cond.Start:cond.End]) && !jsNextLoad.MatchString(f.Code[block:pos]) {
				return true
			}
		}
	}
	return false
}

// leftBefore reports a statement of the block that leaves it unless the check
// holds, with no await between the statement and pos.
func (c *generationCheck) leftBefore(f patternkit.JsFlat, block, pos int) bool {
	for _, m := range jsIf.FindAllStringIndex(f.Code[block:pos], -1) {
		open := block + m[1] - 1
		end, ok := f.Closing(open)
		if !ok || end >= pos || !c.leaves.MatchString(f.Code[open+1:end]) || f.EnclosingBrace(open) != block {
			continue
		}
		if left := jsReturn.FindStringIndex(f.Code[end+1 : pos]); left != nil && !jsNextLoad.MatchString(f.Code[end+1+left[1]:pos]) {
			return true
		}
	}
	return false
}

// asserts reports a condition true only while the check holds.
func (c *generationCheck) asserts(cond string) bool {
	cond = c.withoutOtherGroups(c.affirmed.ReplaceAllLiteralString(cond, c.call))
	return c.holds.MatchString(cond) && !c.negated.MatchString(cond) && !jsAlternative.MatchString(cond)
}

// withoutOtherGroups empties the parentheses that do not hold the check: what
// is negated or alternative within them says nothing about it.
func (c *generationCheck) withoutOtherGroups(cond string) string {
	var out strings.Builder
	for i := 0; i < len(cond); i++ {
		out.WriteByte(cond[i])
		if cond[i] != '(' {
			continue
		}
		depth, end := 1, i+1
		for ; end < len(cond) && depth > 0; end++ {
			switch cond[end] {
			case '(':
				depth++
			case ')':
				depth--
			}
		}
		if depth == 0 && !c.holds.MatchString(cond[i:end]) {
			i = end - 1
			out.WriteByte(')')
		}
	}
	return out.String()
}

var (
	// jsAlternative matches || and ?, and a negated group that holds something.
	jsAlternative = regexp.MustCompile(`\|\||\?|!\s*[\w$.]*\s*\(\s*[^)\s]`)
	jsReturn      = regexp.MustCompile(`^\s*\{?\s*return\b`)
	jsIf          = regexp.MustCompile(`\bif\s*\(`)
	jsCalleeTail  = regexp.MustCompile(`[A-Za-z_$][\w$]*\s*$`)
)

// lastCondition returns the condition of an if right before the call at pos:
// if (isCurrent()) setLoading(false).
func lastCondition(f patternkit.JsFlat, from, pos int) (string, bool) {
	before := callee(f.Code[from:pos])
	for _, m := range jsIf.FindAllStringIndex(before, -1) {
		open := from + m[1] - 1
		if end, ok := f.Closing(open); ok && end < from+len(before) && strings.TrimSpace(f.Code[end+1:from+len(before)]) == "" {
			return f.Code[open+1 : end], true
		}
	}
	return "", false
}

// callee cuts the name of the called function off the end of the text before
// its parenthesis.
func callee(text string) string { return jsCalleeTail.ReplaceAllString(text, "") }
