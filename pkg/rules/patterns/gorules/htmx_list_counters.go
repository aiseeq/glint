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
		if section.takesItem([]string{path}) || t.ofItem(section.define) {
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
	lists := t.listsIn(start, end)
	if len(lists) == 0 {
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
	reloading := splitTrigger(trigger)
	for _, list := range lists {
		reloading = append(reloading, t.reloadEvents(list.pos, map[string]bool{})...)
	}
	for _, event := range reloading {
		name, _, _ := strings.Cut(event, " ")
		delete(refresh.raised, name)
	}
	repeats := slices.ContainsFunc(splitTrigger(trigger), sharedEvent)
	for _, counter := range counters {
		if !repeats && (addsRows.MatchString(style) && wholeCount.MatchString(counter.name) && !shownCount.MatchString(counter.name) ||
			!t.shownTogether(start, counter.pos) ||
			!slices.ContainsFunc(lists, func(list templateList) bool { return sameData(list.path, counter.path) })) {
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
func (t *htmxTemplate) ofItem(fragment string) bool {
	if fragment == "" {
		return false
	}
	if ofItem, known := t.itemOnly[fragment]; known {
		return ofItem
	}
	t.itemOnly[fragment] = false // a fragment that calls itself proves nothing
	used := false
	for _, call := range t.calls {
		if call.loads == fragment {
			return false
		}
		if call.fragment != fragment {
			continue
		}
		if !call.ofItem && !t.ofItem(t.sectionAt(call.pos).define) {
			return false
		}
		used = true
	}
	t.itemOnly[fragment] = used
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
// .Orders.Rows and .Clients.Total do not. A pager is of the data around it:
// .Orders.Rows and .Pager.Total do.
func sameData(list, counter string) bool {
	if list == unknownPath || counter == unknownPath {
		return true
	}
	list, counter = list[:strings.LastIndex(list, ".")+1], counter[:strings.LastIndex(counter, ".")+1]
	counter = pagerFields.ReplaceAllString(counter, ".")
	return strings.HasPrefix(list, counter) || strings.HasPrefix(counter, list)
}

// templateList is a list the template shows at pos, with the fields from the
// data of the page to its rows.
type templateList struct {
	pos     int
	path    string
	guessed bool // a fragment of another file, which may have the list
}

// listsIn returns the lists in a part of the template: its {{range}}s and
// those of the fragments in it. A {{range}} over a part of a row or over
// constants counts only when there is no other. A fragment of another file may
// have a list in the data it gets; one with all the data of the page counts
// only when the file has no other list.
func (t *htmxTemplate) listsIn(start, end int) []templateList {
	lists, doubtful := t.collectLists(start, end, map[string]bool{})
	if slices.ContainsFunc(lists, func(list templateList) bool { return !list.guessed }) {
		return lists
	}
	return append(lists, doubtful...)
}

func (t *htmxTemplate) collectLists(start, end int, visited map[string]bool) (lists, doubtful []templateList) {
	for _, m := range listStart.FindAllStringSubmatchIndex(t.text[start:end], -1) {
		pipeline := t.text[start+m[2] : start+m[3]]
		if _, value, ok := strings.Cut(pipeline, ":="); ok {
			pipeline = value
		}
		pos, arguments := start+m[0], templateArgument.FindAllString(pipeline, -1)
		list := templateList{pos: pos, path: t.pathInPage(pos, arguments, nil)}
		section := t.around(pos)
		ofPage := slices.ContainsFunc(arguments, func(argument string) bool { return strings.ContainsRune(".$", rune(argument[0])) }) &&
			!section.takesItem(arguments) && !t.ofItem(section.define)
		if ofPage {
			lists = append(lists, list)
		} else {
			doubtful = append(doubtful, list)
		}
	}
	var given []fragmentCall // the calls of fragments of other files
	for _, call := range t.calls {
		if call.pos < start || end <= call.pos {
			continue
		}
		for _, fragment := range []string{call.fragment, call.loads} {
			if fragment == "" || visited[fragment] {
				continue
			}
			bodies, known := t.fragments[fragment]
			if !known {
				if fragment == call.fragment && !call.bare {
					given = append(given, call)
				}
				continue
			}
			visited[fragment] = true
			for _, body := range bodies {
				inner, doubt := t.collectLists(body[0], body[1], visited)
				lists, doubtful = append(lists, inner...), append(doubtful, doubt...)
			}
		}
	}
	for _, call := range given {
		// The rows are somewhere in the data the fragment gets.
		if data := t.pathInPage(call.pos, call.arguments, nil); data != unknownPath && data != "" {
			lists = append(lists, templateList{pos: call.pos, path: data + ".?", guessed: true})
		} else {
			doubtful = append(doubtful, templateList{pos: call.pos, path: unknownPath})
		}
	}
	return lists, doubtful
}

var listStart = regexp.MustCompile(`\{\{-?\s*range\b([^}]*)`)

// shownTogether reports two places that one response renders: the page, or
// the same fragment that no {{template}} of the file calls.
func (t *htmxTemplate) shownTogether(a, b int) bool {
	roots, others := map[string]bool{}, map[string]bool{}
	t.collectRoots(t.sectionAt(a).define, roots, map[string]bool{})
	t.collectRoots(t.sectionAt(b).define, others, map[string]bool{})
	for root := range others {
		if roots[root] {
			return true
		}
	}
	return false
}

// collectRoots adds the page or the uncalled fragments that render a fragment.
func (t *htmxTemplate) collectRoots(fragment string, roots, visited map[string]bool) {
	if visited[fragment] {
		return
	}
	visited[fragment] = true
	called := false
	for _, call := range t.calls {
		if fragment != "" && call.fragment == fragment {
			called = true
			t.collectRoots(t.sectionAt(call.pos).define, roots, visited)
		}
	}
	if !called {
		roots[fragment] = true
	}
}

var (
	// addsRows is a swap that keeps the rows and adds the next ones.
	addsRows = regexp.MustCompile(`^\s*(?:beforeend|afterbegin|beforebegin|afterend)\b`)
	// wholeCount is a number of the whole list, whatever part of it is shown.
	wholeCount = regexp.MustCompile(`(?:Total|Count)\w*$`)
	// shownCount is a number of the rows on the page, which grows with them.
	shownCount = regexp.MustCompile(`(?:^|\.)(?:shown|loaded|visible|displayed|rendered|fetched)|Shown|Showing|Loaded|Visible|Displayed|Rendered|Fetched`)
	// pagerFields is a struct beside the rows with the numbers of their list.
	pagerFields = regexp.MustCompile(`\.(?:Pager|Pagination|Paging|Meta)\.$`)
	// templatePath is the variable and the fields at the end of a text.
	templatePath = regexp.MustCompile(`[$.\w]+$`)
	// templateCondition is an action between the variants of an attribute.
	templateCondition = regexp.MustCompile(`\{\{-?\s*(?:if|else|end|with)\b[^}]*\}\}`)
)
