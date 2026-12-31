package frontendrules

import (
	"regexp"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() {
	// money-zero-shown-as-other-field reads a money value replaced with another
	// amount; here any number is replaced with a sign of "no data".
	rules.Register(newTSRule("falsy-fallback-hides-zero",
		"Detects a number shown as a dash by a truthiness check (total || '—', x ? x.toFixed(2) : '—') — a real 0 reads as missing data",
		checkFalsyPlaceholder))
}

const (
	jsValuePath   = `([A-Za-z_$][\w$]*(?:\s*\??\.\s*[A-Za-z_$][\w$]*)*)`
	jsPlaceholder = `['"\x60](?:[-–—]{1,3}|[nN]/[aA]|…|\.\.\.)['"\x60]`
)

var (
	falsyOrPlaceholder      = regexp.MustCompile(jsValuePath + `\s*\|\|\s*` + jsPlaceholder)
	falsyTernaryPlaceholder = regexp.MustCompile(jsValuePath + `\s*\?\s*([^?:;]{1,160}?)\s*:\s*` + jsPlaceholder)
	// valueStart is what may stand before a whole value: a comparison or an
	// operator there makes the value a part of another expression.
	valueStart = regexp.MustCompile(`(?:^|[(,{\[:;?]|=>|[^=!<>]=|\breturn|&&|\|\|)\s*$`)
	// neverZero are numbers that have no zero: identifiers, moments, positions.
	neverZero     = regexp.MustCompile(`(?:^id|I[dD]|At|Ts|[tT]imestamp|^(?:ts|year|month|day|port|page|line|version|pid|rank|number)|Year|Month|Day|Port|Pid|PID|Rank|Number|[dD]ate|[dD]eadline|[eE]xpires|[eE]xpiry|[sS]een|(?:[sS]tart|[eE]nd|[bB]egin|[fF]inish|[oO]pen|[cC]lose|[cC]reate|[uU]pdate|[eE]vent|[dD]ue|[eE]xpir\w*|[lL]ast\w*)Time)$`)
	declaredType  = regexp.MustCompile(`^\s*\??\s*:\s*([A-Za-z_$][\w$.]*(?:\[\])*(?:\s*\|\s*[A-Za-z_$][\w$.]*)*)`)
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
				quoted := regexp.QuoteMeta(value)
				if !regexp.MustCompile(`(?:^|[^\w$.])` + quoted + `(?:[^\w$]|$)`).MatchString(shown) {
					continue
				}
				// A share of zero does not exist, and a moment is not a quantity.
				if regexp.MustCompile(`[/%]\s*\(?\s*` + quoted + `(?:[^\w$]|$)|\bDate\s*\(\s*` + quoted + `(?:[^\w$]|$)`).MatchString(shown) {
					continue
				}
			}
			if neverZero.MatchString(name) || !numberValue(f, value, name, shown) || zeroHandled(f, m[0], value) {
				continue
			}
			out = patternkit.JsReport(out, r.BaseRule, ctx, f.Line(m[0]),
				patternkit.JsCompact(value)+" is a number, and the truthiness check shows a real 0 as missing data",
				"Test for a missing value only: "+patternkit.JsCompact(value)+" ?? '—' or == null")
		}
	}
	return out
}

// numberValue reports a value the file types as a number, or one the shown
// branch formats with toFixed while the file has no decimal type: a decimal
// object is truthy at zero.
func numberValue(f patternkit.JsFlat, value, name, shown string) bool {
	number := false
	for at := range nameOffsets(f.Code, name) {
		m := declaredType.FindStringSubmatch(f.Code[at+len(name) : min(len(f.Code), at+len(name)+200)])
		if m == nil || at > 0 && f.Code[at-1] == '.' {
			continue
		}
		numeric := false
		for part := range strings.SplitSeq(m[1], "|") {
			switch part = strings.TrimSpace(part); {
			case part == "number":
				numeric = true
			case part == "null" || part == "undefined":
			case part == "string" || part == "boolean" || part == "any" || part == "unknown" || strings.HasSuffix(part, "[]") || part[0] >= 'A' && part[0] <= 'Z':
				return false
			}
		}
		number = number || numeric
	}
	return number || strings.Contains(patternkit.JsCompact(shown), patternkit.JsCompact(value)+".toFixed(") && !jsDecimalType.MatchString(f.Code)
}

// zeroHandled reports a value the function compared with zero, or left on,
// before it is shown.
func zeroHandled(f patternkit.JsFlat, pos int, value string) bool {
	start := max(0, pos-400)
	if fn, ok := f.EnclosingFunction(pos); ok {
		start = fn.Start
	}
	quoted := regexp.QuoteMeta(value)
	return regexp.MustCompile(`(?:^|[^\w$.])` + quoted + `\s*(?:[=!]==?|<=?|>)\s*0\b|\bif\s*\(\s*!\s*` + quoted + `\s*\)`).MatchString(f.Code[start:pos])
}
