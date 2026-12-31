package timerules

import (
	"regexp"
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
		for _, read := range jsClockRead.FindAllStringIndex(f.Code[class:end], -1) {
			at := class + read[0]
			body, ok := classMethod(f, class, at)
			if !ok || measuresTime(f.Code[body.Start:body.End], at-body.Start, class+read[1]-body.Start) || asksForClock(f.Code[body.Start:body.End], clock) {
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
	jsClockName = regexp.MustCompile(`(?:^|[^\w$.])([A-Za-z_$][\w$]*)`)
	jsReadInto  = regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]*)?=\s*$`)
)

// classClock returns the clock the constructor of a class takes and keeps under
// the same name, when its methods call it: this.now(), this.clock.now().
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
	for _, m := range jsClockName.FindAllStringSubmatch(f.Code[open:closing], -1) {
		name := m[1]
		if !namesClock(name) || strings.EqualFold(name, "time") {
			continue
		}
		if regexp.MustCompile(`\bthis\s*\.\s*` + regexp.QuoteMeta(name) + `\s*(?:\?\.\s*)?(?:\.\s*[A-Za-z_$][\w$]*\s*)?\(`).MatchString(f.Code[class:end]) {
			return name
		}
	}
	return ""
}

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

// measuresTime reports a read that is an end of a measured interval: it stands
// beside a minus, or the variable it is kept in does.
func measuresTime(body string, from, to int) bool {
	if before := strings.TrimRight(body[:from], " \t\r\n("); strings.HasSuffix(before, "-") {
		return true
	}
	if after := strings.TrimLeft(body[to:], " \t\r\n)"); strings.HasPrefix(after, "-") {
		return true
	}
	kept := jsReadInto.FindStringSubmatch(body[:from])
	if kept == nil {
		return false
	}
	name := regexp.QuoteMeta(kept[1])
	return regexp.MustCompile(`-\s*` + name + `(?:[^\w$]|$)|(?:^|[^\w$.])` + name + `\s*-[^-]`).MatchString(body)
}

// asksForClock reports a method that asks whether the clock is set: the standard
// one is its answer for a clock that is not.
func asksForClock(body, clock string) bool {
	return regexp.MustCompile(`\bthis\s*\.\s*` + regexp.QuoteMeta(clock) + `\s*(?:\)|\?[^.]|\?\.|\|\||&&|[=!]==?)`).MatchString(body)
}
