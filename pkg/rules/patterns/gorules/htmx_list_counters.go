package gorules

import (
	"maps"
	"regexp"
	"slices"
	"strings"
)

// listCounter is an action that shows a total or a page.
var listCounter = regexp.MustCompile(`\{\{[^}]*\$?\.((?:\w+\.)*\w*(?:Total|Page|Pages|Count)\w*)\b[^}]*\}\}`)

// templateCounter is a total or a page the template shows at pos.
type templateCounter struct {
	pos  int
	name string
	path string // the fields from the data of the page
}

// counters returns the totals and pages of the lists of the template. A
// number of one item of a {{range}} belongs to its row.
func (t *htmxTemplate) counters() []templateCounter {
	var counters []templateCounter
	for _, m := range listCounter.FindAllStringSubmatchIndex(t.text, -1) {
		path := templatePath.FindString(t.text[m[0]:m[3]])
		section := t.around(m[0])
		if section.takesItem([]string{path}) || t.ofItem(section.define, nil) {
			continue
		}
		counters = append(counters, templateCounter{pos: m[0], name: t.text[m[2]:m[3]], path: t.pathInPage(m[0], []string{path}, nil)})
	}
	return counters
}

// staleCounter returns the name of a counter that the request of the element
// at pos leaves as it was while it reloads the list from start to end. The
// server raises the events raised with its responses.
//
// A request that the list repeats by itself brings what others have changed,
// so a counter in any block of the page gets old. A click or a filter changes
// what is shown of the list: that concerns the counters rendered with it.
func (t *htmxTemplate) staleCounter(pos int, element, id string, start, end int, counters []templateCounter, raised map[string]bool) string {
	list, ok := t.listIn(start, end, nil)
	if !ok {
		return ""
	}
	trigger, _ := htmxAttributeValue(element, "hx-trigger")
	style, _ := htmxAttributeValue(element, "hx-swap")
	if events := splitTrigger(templateCondition.ReplaceAllString(trigger, ",")); len(events) > 0 &&
		!slices.ContainsFunc(events, func(event string) bool { return event != "load" && event != "none" }) {
		return "" // the first load, in step with the page
	}
	refresh := t.refreshOf(pos, trigger, id, start, end)
	refresh.raised = maps.Clone(raised)
	for _, event := range append(t.reloadEvents(start, nil), splitTrigger(trigger)...) {
		name, _, _ := strings.Cut(event, " ")
		delete(refresh.raised, name)
	}
	repeats := slices.ContainsFunc(splitTrigger(trigger), sharedEvent)
	for _, counter := range counters {
		if !repeats && (addsRows.MatchString(style) && wholeCount.MatchString(counter.name) ||
			!t.shownTogether(start, counter.pos) || !sameData(list, counter.path)) {
			continue
		}
		if !refresh.covers(counter.pos) {
			return counter.name
		}
	}
	return ""
}

// ofItem reports a fragment that the template renders for the items of a
// {{range}} only.
func (t *htmxTemplate) ofItem(fragment string, passed []string) bool {
	if fragment == "" || slices.Contains(passed, fragment) {
		return false
	}
	used := false
	for _, call := range t.calls {
		if call.loads == fragment {
			return false
		}
		if call.fragment != fragment {
			continue
		}
		if !call.ofItem && !t.ofItem(t.sectionAt(call.pos).define, append(passed, fragment)) {
			return false
		}
		used = true
	}
	return used
}

// pathInPage returns the fields from the data of the page to the argument of
// the action at pos.
func (t *htmxTemplate) pathInPage(pos int, arguments, passed []string) string {
	section := t.around(pos)
	path := section.pathOf(arguments)
	if section.define == "" || path == unknownPath {
		return path
	}
	var caller *fragmentCall
	for i, call := range t.calls {
		if call.fragment == section.define {
			if caller != nil {
				return unknownPath
			}
			caller = &t.calls[i]
		}
	}
	if caller == nil {
		return path
	}
	if caller.path == unknownPath || slices.Contains(passed, section.define) {
		return unknownPath
	}
	outer := ""
	if t.around(caller.pos).define != "" {
		outer = t.pathInPage(caller.pos, []string{"$"}, append(passed, section.define))
	}
	if outer == unknownPath {
		return unknownPath
	}
	return outer + caller.path + path
}

// sameData reports a counter that may be of the list: one of them lies in the
// data that holds the other. .Orders.Rows and .Orders.Total or .Total do,
// .Orders.Rows and .Clients.Total do not.
func sameData(list, counter string) bool {
	if list == unknownPath || counter == unknownPath {
		return true
	}
	list, counter = list[:strings.LastIndex(list, ".")+1], counter[:strings.LastIndex(counter, ".")+1]
	return strings.HasPrefix(list, counter) || strings.HasPrefix(counter, list)
}

// listIn returns the path of the first list in a part of the template: a
// {{range}}, its own or of a fragment in it. A fragment of another file may
// have one, unless it gets no data.
func (t *htmxTemplate) listIn(start, end int, passed []string) (string, bool) {
	if m := listStart.FindStringSubmatchIndex(t.text[start:end]); m != nil {
		pipeline := t.text[start+m[2] : start+m[3]]
		if _, value, ok := strings.Cut(pipeline, ":="); ok {
			pipeline = value
		}
		return t.pathInPage(start+m[0], templateArgument.FindAllString(pipeline, -1), nil), true
	}
	for _, call := range t.calls {
		if call.pos < start || end <= call.pos {
			continue
		}
		if !call.bare {
			if path, ok := t.listOf(call.fragment, passed); ok {
				return path, true
			}
		}
		if t.fragments[call.loads] != nil {
			if path, ok := t.listOf(call.loads, passed); ok {
				return path, true
			}
		}
	}
	return "", false
}

var listStart = regexp.MustCompile(`\{\{-?\s*range\b([^}]*)`)

func (t *htmxTemplate) listOf(fragment string, passed []string) (string, bool) {
	if slices.Contains(passed, fragment) {
		return "", false
	}
	bodies, known := t.fragments[fragment]
	if !known {
		return unknownPath, true
	}
	for _, body := range bodies {
		if path, ok := t.listIn(body[0], body[1], append(passed, fragment)); ok {
			return path, true
		}
	}
	return "", false
}

// shownTogether reports two places that one response renders: the page, or
// the same fragment that no {{template}} of the file calls.
func (t *htmxTemplate) shownTogether(a, b int) bool {
	roots := t.rootsOf(t.sectionAt(a).define, nil)
	return slices.ContainsFunc(t.rootsOf(t.sectionAt(b).define, nil), func(root string) bool { return slices.Contains(roots, root) })
}

func (t *htmxTemplate) rootsOf(fragment string, passed []string) []string {
	if fragment == "" {
		return []string{""}
	}
	if slices.Contains(passed, fragment) {
		return nil
	}
	called := false
	var roots []string
	for _, call := range t.calls {
		if call.fragment == fragment {
			called = true
			roots = append(roots, t.rootsOf(t.sectionAt(call.pos).define, append(passed, fragment))...)
		}
	}
	if !called {
		return []string{fragment}
	}
	return roots
}

var (
	// addsRows is a swap that keeps the rows and adds the next ones.
	addsRows = regexp.MustCompile(`^\s*(?:beforeend|afterbegin|beforebegin|afterend)\b`)
	// wholeCount is a number of the whole list, whatever part of it is shown.
	wholeCount = regexp.MustCompile(`(?:Total|Count)\w*$`)
	// templatePath is the variable and the fields at the end of a text.
	templatePath = regexp.MustCompile(`[$.\w]+$`)
	// templateCondition is an action between the variants of an attribute.
	templateCondition = regexp.MustCompile(`\{\{-?\s*(?:if|else|end|with)\b[^}]*\}\}`)
)
