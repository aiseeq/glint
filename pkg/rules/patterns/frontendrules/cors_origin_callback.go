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
	rules.Register(NewCORSOriginCallbackThrowsRule())
}

// CORSOriginCallbackThrowsRule detects the origin callback of a CORS setup that
// answers a foreign origin with an error:
//
//	origin: (origin, cb) => {
//		if (allowed.has(origin)) return cb(null, true)
//		cb(new Error('origin not allowed'))
//	}
//
// The framework turns the error into a 500 for every such request, preflight
// included, and the monitoring counts it as a failure of the server. A refusal
// in CORS is an ordinary answer without Access-Control-Allow-Origin:
// cb(null, false). @fastify/cors takes nothing but false for a refusal, so there
// cb(null, origin && allowed.has(origin)) answers a request without an Origin
// header, a same-origin one or curl, with a 500 as well.
type CORSOriginCallbackThrowsRule struct {
	*rules.BaseRule
}

// NewCORSOriginCallbackThrowsRule creates the rule
func NewCORSOriginCallbackThrowsRule() *CORSOriginCallbackThrowsRule {
	return &CORSOriginCallbackThrowsRule{BaseRule: rules.NewBaseRule(
		"cors-origin-callback-throws",
		"patterns",
		"Detects a CORS origin callback that refuses a foreign origin with an error — the framework answers 500 instead of a response without the CORS header",
		core.SeverityMedium,
	)}
}

var jsAboutCORS = regexp.MustCompile(`(?i)cors`)

var jsOriginParameters = regexp.MustCompile(`\(\s*(?:origin|requestOrigin|reqOrigin)\s*(?::[^,)]*)?,\s*([A-Za-z_$][\w$]*)`)

// AnalyzeFile reports the errors of a file's origin callbacks.
func (r *CORSOriginCallbackThrowsRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if !ctx.IsTypeScriptFile() && !ctx.IsJavaScriptFile() || ctx.IsTestFile() || ctx.IsGenerated() {
		return nil
	}
	f := patternkit.NewJSFlat(ctx)
	var violations []*core.Violation
	for _, m := range jsOriginParameters.FindAllStringSubmatchIndex(f.Code, -1) {
		body, ok := jsParametersBody(f, m[0])
		if !ok {
			continue
		}
		callback := regexp.QuoteMeta(f.Code[m[2]:m[3]])
		code := f.Code[body.Start:body.End]
		if !regexp.MustCompile(`(?:^|[^\w$.])` + callback + `\s*\(`).MatchString(code) {
			continue // the second parameter is not a callback
		}
		if !jsAboutCORS.Match(ctx.Content) && !regexp.MustCompile(`(?:^|[^\w$.])`+callback+`\s*\(\s*null\s*,\s*(?:true|false)\b`).MatchString(code) {
			continue // an origin of something else
		}
		refusals := regexp.MustCompile(`(?:^|[^\w$.])`+callback+`\s*\(\s*(?:new\s+)?[\w$.]*(?:Error|Exception)\s*\(`).FindAllStringIndex(code, -1)
		for _, refusal := range append(refusals, jsThrow.FindAllStringIndex(code, -1)...) {
			violations = patternkit.JsReport(violations, r.BaseRule, ctx, f.Line(body.Start+refusal[1]-1),
				"The CORS callback refuses an origin with an error — the client gets a 500 instead of an answer without Access-Control-Allow-Origin",
				"Refuse with "+f.Code[m[2]:m[3]]+"(null, false), and allow a request without an Origin header")
		}
		if fastifyCORS.Match(ctx.Content) {
			violations = r.missingOrigin(ctx, f, corsCallback{origin: corsParameter.FindStringSubmatch(f.Code[m[0]:])[1], name: f.Code[m[2]:m[3]], body: body}, violations)
		}
	}
	return violations
}

// corsCallback is an origin callback: the names of its parameters and its body.
type corsCallback struct {
	origin, name string
	body         patternkit.JsSpanRange
}

// missingOrigin reports the answers that are undefined for a request without an
// Origin header, or for an origin a search does not find.
func (r *CORSOriginCallbackThrowsRule) missingOrigin(ctx *core.FileContext, f patternkit.JsFlat, callback corsCallback, violations []*core.Violation) []*core.Violation {
	code := f.Code[callback.body.Start:callback.body.End]
	origin := regexp.QuoteMeta(callback.origin)
	ofOrigin := regexp.MustCompile(`^\s*` + origin + `\s*(?:&&[^|?]*|\?\.[^|?&=<>]*)$`)
	asked := regexp.MustCompile(`!\s*` + origin + `\b\s*[)|&]|\b` + origin + `\s*===?\s*(?:undefined|null)\b|\btypeof\s+` + origin + `\b`)
	given := regexp.MustCompile(`\bif\s*\(\s*` + origin + `\s*\)\s*(?:return\s*)?`)
	for _, answer := range regexp.MustCompile(`(?:^|[^\w$.])`+regexp.QuoteMeta(callback.name)+`\s*(\()\s*null\s*,`).FindAllStringSubmatchIndex(code, -1) {
		arguments := f.CallArgs(callback.body.Start + answer[2])
		if len(arguments) != 2 {
			continue
		}
		value := f.Code[arguments[1].Start:arguments[1].End]
		mayBeMissing := ofOrigin.MatchString(value) && !asked.MatchString(code[:answer[2]]) && !answersInside(code, given, answer[2])
		if !mayBeMissing && !endsInSearch(value) {
			continue
		}
		violations = patternkit.JsReport(violations, r.BaseRule, ctx, f.Line(callback.body.Start+answer[2]),
			"The CORS callback may answer undefined, which @fastify/cors takes for an invalid option — such a request gets a 500",
			"Answer true or false: "+callback.name+"(null, !"+callback.origin+" || allowed.has("+callback.origin+"))")
	}
	return violations
}

// answersInside reports an answer at pos that a condition the expression finds
// runs: if (origin) { cb(null, …) } or if (origin) return cb(null, …).
func answersInside(code string, condition *regexp.Regexp, pos int) bool {
	return slices.ContainsFunc(condition.FindAllStringIndex(code[:pos], -1), func(m []int) bool {
		if code[m[1]] != '{' {
			return !strings.ContainsAny(code[m[1]:pos], ";\n({")
		}
		end, ok := (patternkit.JsFlat{Code: code}).Closing(m[1])
		return ok && pos < end
	})
}

// endsInSearch reports list.find(...) with nothing after it.
func endsInSearch(value string) bool {
	call := corsSearch.FindStringIndex(value)
	if call == nil {
		return false
	}
	end, ok := (patternkit.JsFlat{Code: value}).Closing(call[1] - 1)
	return ok && strings.TrimSpace(value[end+1:]) == ""
}

var (
	fastifyCORS   = regexp.MustCompile(`['"](?:@fastify/cors|fastify-cors)['"]`)
	corsSearch    = regexp.MustCompile(`^\s*[\w$.]+\s*\.\s*find\s*\(`)
	corsParameter = regexp.MustCompile(`^\(\s*([A-Za-z_$][\w$]*)`)
)

// jsParametersBody returns the body of the function whose parameter list opens
// at open: the braces, or the expression of an arrow function.
func jsParametersBody(f patternkit.JsFlat, open int) (patternkit.JsSpanRange, bool) {
	end, ok := f.Closing(open)
	if !ok {
		return patternkit.JsSpanRange{}, false
	}
	rest := f.Code[end+1:]
	arrow, brace := strings.Index(rest, "=>"), strings.IndexByte(rest, '{')
	start := end + 1
	switch {
	case arrow >= 0 && (brace < 0 || arrow < brace) && !strings.ContainsAny(rest[:arrow], ";,()"):
		start += arrow + len("=>")
	case brace >= 0 && !strings.ContainsAny(rest[:brace], ";,()"):
		start += brace
	default:
		return patternkit.JsSpanRange{}, false // a call, not a function
	}
	start += len(f.Code[start:]) - len(strings.TrimLeft(f.Code[start:], " \t\r\n"))
	if start >= len(f.Code) {
		return patternkit.JsSpanRange{}, false
	}
	if f.Code[start] == '{' {
		end, ok := f.Closing(start)
		return patternkit.JsSpanRange{Start: start, End: end}, ok
	}
	depth := 0
	for i := start; i < len(f.Code); i++ {
		switch f.Code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth < 0 {
				return patternkit.JsSpanRange{Start: start, End: i}, true
			}
		case ',', ';':
			if depth == 0 {
				return patternkit.JsSpanRange{Start: start, End: i}, true
			}
		}
	}
	return patternkit.JsSpanRange{Start: start, End: len(f.Code)}, true
}
