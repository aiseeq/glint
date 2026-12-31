package timerules

import (
	"regexp"
	"slices"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

// ReadsNonGoFiles lets the check flow give the rule TypeScript and JavaScript.
func (r *ClockBypassRule) ReadsNonGoFiles() {}

// ReportsOn reports the files the rule names: Go, TypeScript and JavaScript.
func (r *ClockBypassRule) ReportsOn(ctx *core.FileContext) bool {
	return ctx.IsGoFile() || ctx.IsTypeScriptFile() || ctx.IsJavaScriptFile()
}

// AnalyzeFile reports the methods of a TypeScript or JavaScript class that read
// the standard clock past the one its constructor takes:
//
//	class Store {
//		constructor(private readonly now: () => Date) {}
//		record(turn: Turn) { turn.at = new Date() }
//	}
func (r *ClockBypassRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if !ctx.IsTypeScriptFile() && !ctx.IsJavaScriptFile() || patternkit.SkipFrontendPath(ctx) || ctx.IsGenerated() {
		return nil
	}
	if !jsClockRead.Match(ctx.Content) || !jsClassHead.Match(ctx.Content) {
		return nil
	}
	f := patternkit.NewJSFlat(ctx)
	var violations []*core.Violation
	for _, head := range jsClassHead.FindAllStringIndex(f.Code, -1) {
		class := head[1] - 1
		end, ok := f.Closing(class)
		if !ok {
			continue
		}
		clock := classClock(f, class, end)
		if clock == "" {
			continue
		}
		readings := clockReadings(f.Code[class:end], clock)
		for _, read := range jsClockRead.FindAllStringIndex(f.Code[class:end], -1) {
			at := class + read[0]
			body, ok := classMethod(f, class, at)
			if !ok || readings.measures(patternkit.JsSpanRange{Start: body.Start - class, End: body.End - class}, read[0], read[1]) || asksForClock(f.Code[body.Start:body.End], clock) {
				continue
			}
			violations = patternkit.JsReport(violations, r.BaseRule, ctx, f.Line(at),
				"The class takes its clock in "+clock+"; this standard clock read goes past it, and a test that sets the clock does not control this moment",
				"Take the moment from this."+clock)
		}
	}
	return violations
}

var (
	jsClassHead = regexp.MustCompile(`\bclass\b[^{}();]*\{`)
	jsClockRead = regexp.MustCompile(`\bnew\s+Date\s*(?:\(\s*\)|[^\s(\w$])|\bDate\s*\.\s*now\s*\(\s*\)`)
	// jsMomentType is the type of a parameter that holds a moment, not a clock.
	jsMomentType = regexp.MustCompile(`^\s*\??\s*:\s*(?:Date|number|string)\b`)
	// jsLessDuration is a length of time taken from a moment: - this.ttlMs.
	jsLessDuration = regexp.MustCompile(`^-\s*(?:[\w$#]+\s*\.\s*)*(?i:[\w$#]*(?:ttl|max_?age|retention|timeout|window|interval|period|duration|lifetime)(?:_?(?:in)?_?(?:ms|millis|sec|secs|seconds|minutes|hours|days))?)(?:[^\w$]|$)`)
	jsCutoffKept   = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*(?::[^=;\n]*)?=\s*(?:new\s+Date)?$`)
	jsClockName    = regexp.MustCompile(`(?:^|[^\w$.])([A-Za-z_$][\w$]*)`)
	// jsClockKept is a field given a clock that a parameter holds.
	jsClockKept = regexp.MustCompile(`\bthis\s*\.\s*[_#]?[A-Za-z][\w$]*\s*=\s*[\w$]+\s*\.\s*([A-Za-z_$][\w$]*)`)
	// jsClockUsed is a call of a clock in a field: this.now(), this.clock.now(),
	// this.deps.now(). Other methods belong to other things: getDelta(), remove().
	jsClockUsed = regexp.MustCompile(`\bthis\s*\.\s*([_#]?[A-Za-z$][\w$]*(?:\s*\.\s*[_#]?(?:now|getNow|clock)\b)?)\s*(?:\?\.\s*|\??\.\s*(?:now\w*|today|date|current\w*|getTime|utcNow|timestamp|instant|millis|unix)\s*)?\(`)
	jsReadInto  = regexp.MustCompile(`(?:\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]*)?|\b(this\s*\.\s*[_#]?[A-Za-z$][\w$]*)\s*)=\s*$`)
	jsAsNumber  = regexp.MustCompile(`^\s*\.\s*(?:getTime|valueOf)\s*\(\s*\)`)
	jsCompared  = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*[<>]=?\s*$`)
	jsComparing = regexp.MustCompile(`^\s*[<>]=?\s*([A-Za-z_$][\w$]*)`)
)

// classClock returns the field that keeps the clock the constructor of a class
// takes, when its methods call it: now of this.now(), clock of this.clock.now(),
// _now of this._now = now, deps.now of a parameter that holds several.
func classClock(f patternkit.JsFlat, class, end int) string {
	constructor := regexp.MustCompile(`\bconstructor\s*\(`).FindStringIndex(f.Code[class:end])
	if constructor == nil || f.EnclosingBrace(class+constructor[0]) != class {
		return ""
	}
	open := class + constructor[1] - 1
	closing, ok := f.Closing(open)
	if !ok {
		return ""
	}
	taken := make(map[string]bool)
	parameters := f.Code[open:closing]
	for _, m := range jsClockName.FindAllStringSubmatchIndex(parameters, -1) {
		name := parameters[m[2]:m[3]]
		taken[name] = isClockName(name) && !jsMomentType.MatchString(parameters[m[3]:])
	}
	for _, m := range jsClockKept.FindAllStringSubmatch(f.Code[closing:end], -1) { // this.clock = deps.clock
		taken[m[1]] = taken[m[1]] || isClockName(m[1])
	}
	for _, m := range jsClockUsed.FindAllStringSubmatch(f.Code[class:end], -1) {
		field := patternkit.JsCompact(m[1])
		if owner, _, held := strings.Cut(field, "."); held && taken[strings.TrimLeft(owner, "_#")] {
			field = owner // the now of this.clock.now()
		}
		name := strings.TrimLeft(field[strings.LastIndexByte(field, '.')+1:], "_#")
		if taken[name] && !regexp.MustCompile(`\bthis\s*\.\s*`+regexp.QuoteMeta(field)+`\s*=\s*(?:async\b\s*)?(?:\(\s*\)\s*=>|function\b)`).MatchString(f.Code[class:end]) {
			return field
		}
	}
	return ""
}

func isClockName(name string) bool { return namesClock(name) && !strings.EqualFold(name, "time") }

// classMethod returns the body of the method of the class that holds pos; false
// in the constructor and in the value of a field.
func classMethod(f patternkit.JsFlat, class, pos int) (patternkit.JsSpanRange, bool) {
	brace := f.EnclosingBrace(pos)
	for brace > class {
		outer := f.EnclosingBrace(brace)
		if outer == class {
			break
		}
		brace = outer
	}
	if brace <= class {
		return patternkit.JsSpanRange{}, false
	}
	method, ok := f.FunctionAtBrace(brace)
	if !ok || method.Name == "constructor" {
		return patternkit.JsSpanRange{}, false
	}
	end, ok := f.Closing(brace)
	return patternkit.JsSpanRange{Start: brace, End: end}, ok
}

// classReadings is the code of a class and what holds a moment of the clock the
// class takes: a call of the clock and the names given its value.
type classReadings struct {
	class string
	call  string // a pattern
	names map[string]bool
}

func clockReadings(class, clock string) classReadings {
	r := classReadings{class: class, call: `\bthis\s*\.\s*` + regexp.QuoteMeta(clock) + `\b[\w$.?]*\s*\(\s*\)`, names: make(map[string]bool)}
	for _, m := range regexp.MustCompile(jsMomentName+`\s*=\s*`+r.call).FindAllStringSubmatch(class, -1) {
		r.names[patternkit.JsCompact(m[1])] = true
	}
	for _, m := range jsStandardKept.FindAllStringSubmatch(class, -1) {
		delete(r.names, patternkit.JsCompact(m[1]))
	}
	return r
}

// own reports a match with a moment of the class's clock: its call, or a name
// that holds one. The groups of the expression are such moments, see moment.
func (r classReadings) own(re, code string) bool {
	return slices.ContainsFunc(regexp.MustCompile(re).FindAllStringSubmatch(code, -1), func(m []string) bool {
		return slices.ContainsFunc(m[1:], func(moment string) bool {
			return strings.HasSuffix(moment, ")") || r.names[patternkit.JsCompact(moment)]
		})
	})
}

// moment is a pattern of a group that holds a call of the clock or any name.
func (r classReadings) moment() string { return `(` + r.call + `|` + jsAnyMoment + `)` }

var jsStandardKept = regexp.MustCompile(jsMomentName + `\s*=\s*(?:` + jsStandardMoment + `)`)

const (
	jsAnyMoment      = `(?:\bthis\s*\.\s*[_#]?)?[A-Za-z$][\w$]*`
	jsMomentName     = `(` + jsAnyMoment + `)`
	jsStandardMoment = `Date\s*\.\s*now\b|new\s+Date\s*(?:\(\s*\)|[^\s(\w$])`
	// jsAsMillis turns a Date into a number.
	jsAsMillis = `(?:\s*\.\s*(?:getTime|valueOf)\s*\(\s*\))?`
	jsAgainst  = `\s*\)?\s*(?:-|[<>]=?)\s*`
)

// measures reports a read that is an end of a measured interval: it stands
// beside a minus, or what it is kept in does, a variable of the method or a field
// of the class. So is a wait: Date.now() < deadline. An interval whose other end
// is a moment of the class's own clock is no measure: the two clocks differ.
func (r classReadings) measures(method patternkit.JsSpanRange, from, to int) bool {
	if m := jsAsNumber.FindStringIndex(r.class[to:]); m != nil {
		to += m[1]
	}
	before := strings.TrimRight(r.class[max(method.Start, from-readAround):from], " \t\r\n(")
	after := strings.TrimLeft(r.class[to:min(method.End, to+readAround)], " \t\r\n)")
	if duration := jsLessDuration.FindString(after); duration != "" && !strings.HasSuffix(before, "-") {
		return comparesCutoff(before, after[len(duration)-1:], r.class[method.Start:method.End])
	}
	if strings.HasSuffix(before, "-") || strings.HasPrefix(after, "-") {
		return !r.own(`(?:^|[^\w$.])`+r.moment()+jsAsMillis+`\s*\)?\s*-$`, before) && !r.own(`^-\s*`+r.moment(), after)
	}
	body := r.class[method.Start:method.End]
	for _, m := range [][]string{jsCompared.FindStringSubmatch(before), jsComparing.FindStringSubmatch(after)} {
		if m != nil && regexp.MustCompile(`(?:^|[^\w$.])`+regexp.QuoteMeta(m[1])+`\s*=\s*(?:Date\s*\.\s*now|new\s+Date)\b`).MatchString(body) {
			return true
		}
	}
	kept := jsReadInto.FindStringSubmatch(r.class[max(method.Start, from-readAround):from])
	if kept == nil {
		return false
	}
	scope := body
	if kept[2] != "" {
		scope = r.class
	}
	name := regexp.QuoteMeta(kept[1] + kept[2])
	if r.own(`(?:^|[^\w$.])`+r.moment()+jsAsMillis+jsAgainst+name+`(?:[^\w$]|$)`, scope) || r.own(`(?:^|[^\w$.])`+name+jsAsMillis+jsAgainst+r.moment(), scope) {
		return false
	}
	return regexp.MustCompile(`(?:-|Date\s*\.\s*now\s*\(\s*\)\s*[<>]=?)\s*` + name + `(?:[^\w$]|$)|(?:^|[^\w$.])` + name + jsAsMillis + `\s*(?:-[^-]|[<>]=?\s*Date\s*\.\s*now\b)`).MatchString(scope)
}

// comparesCutoff reports a moment in the past that another one is compared with,
// at once or through a variable: entry.at < Date.now() - this.ttl measures the
// age of the entry.
func comparesCutoff(before, after, body string) bool {
	if jsEndsInCompare.MatchString(before) || jsStartsCompare.MatchString(after) {
		return true
	}
	kept := jsCutoffKept.FindStringSubmatch(before)
	return kept != nil && regexp.MustCompile(`[<>]=?\s*`+regexp.QuoteMeta(kept[1])+`(?:[^\w$]|$)|(?:^|[^\w$.])`+regexp.QuoteMeta(kept[1])+jsAsMillis+`\s*[<>]`).MatchString(body)
}

var (
	jsEndsInCompare = regexp.MustCompile(`[^=][<>]=?(?:\s*new\s+Date)?$`)
	jsStartsCompare = regexp.MustCompile(`^[\s)]*[<>]`)
)

// readAround is room for the expression a read stands in.
const readAround = 200

// asksForClock reports a method that asks whether the clock is set: the standard
// one is its answer for a clock that is not.
func asksForClock(body, clock string) bool {
	return regexp.MustCompile(`\bthis\s*\.\s*` + regexp.QuoteMeta(clock) + `\s*(?:\)|\?[^.]|\?\.|\|\||&&|[=!]==?)`).MatchString(body)
}
