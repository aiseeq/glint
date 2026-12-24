package gorules

import (
	"regexp"
	"slices"
	"sort"
	"strings"
)

var (
	templateComment  = regexp.MustCompile(`(?s)<!--.*?-->|\{\{-?\s*/\*.*?\*/\s*-?\}\}`)
	templateControl  = regexp.MustCompile("\\{\\{-?\\s*(define|block|if|range|with|else|end)\\b(?:\\s*[\"`]([^\"`]*)[\"`])?")
	templateCall     = regexp.MustCompile("\\{\\{-?\\s*(?:template|block)\\s+[\"`]([^\"`]+)[\"`]([^}]*)\\}\\}")
	templateArgument = regexp.MustCompile("\"[^\"]*\"|`[^`]*`|[$.\\w]+")
	wholeAction      = regexp.MustCompile(`^\{\{-?\s*([$.\w]+)\s*-?\}\}$`)
	actionOverDot    = regexp.MustCompile(`\{\{[^}]*[.$]`)
	triggerDelay     = regexp.MustCompile(`\s+delay:\S+`)
	triggerSource    = regexp.MustCompile(`\sfrom:\(?([^\s)]+)`)
	retryEvent       = regexp.MustCompile(`^[\w:-]*retry$`)
)

// htmxTemplate is a template file read for the elements that reload
// themselves.
type htmxTemplate struct {
	tags     []htmxHTMLTag
	byID     map[string]int
	sections []templateSection
	loaders  []htmxLoader
	calls    []fragmentCall
}

// templateSection starts at start and lasts to the next one: the text in it
// is in the same {{define}} and the same branch, so the dot is the same.
type templateSection struct {
	start  int
	branch int
	define string
}

// htmxLoader is an element whose own request replaces the text from start to
// end on its events.
type htmxLoader struct {
	pos        int
	start, end int
	events     []string
}

// fragmentCall is a {{template}} action: it renders a fragment in place, or
// passes the name of another fragment and the events that reload it.
type fragmentCall struct {
	pos      int
	fragment string
	loads    string
	events   []string
}

func parseHtmxTemplate(text string) *htmxTemplate {
	text = templateComment.ReplaceAllStringFunc(text, func(comment string) string { return strings.Repeat(" ", len(comment)) })
	t := &htmxTemplate{tags: parseHtmxHTMLTags(text), byID: map[string]int{}, sections: parseTemplateSections(text)}
	for i, tag := range t.tags {
		if id, ok := htmxAttributeValue(tag.attrs, "id"); ok {
			if _, known := t.byID[id]; !known {
				t.byID[id] = i
			}
		}
	}
	for i, tag := range t.tags {
		trigger, ok := htmxAttributeValue(tag.attrs, "hx-trigger")
		if !ok || !hasHtmxAttribute(tag.attrs, "hx-get") {
			continue
		}
		if start, end := t.swappedRange(i); start >= 0 {
			t.loaders = append(t.loaders, htmxLoader{pos: tag.start, start: start, end: end, events: withoutDelay(splitTrigger(trigger))})
		}
	}
	for _, m := range templateCall.FindAllStringSubmatchIndex(text, -1) {
		call := fragmentCall{pos: m[0], fragment: text[m[2]:m[3]]}
		for _, argument := range templateArgument.FindAllString(text[m[4]:m[5]], -1) {
			value := strings.Trim(argument, "\"`")
			switch {
			case value == argument:
				call.events = append(call.events, "{{"+value+"}}")
			case call.loads == "":
				call.loads = value
			default:
				call.events = append(call.events, withoutDelay(splitTrigger(value))...)
			}
		}
		t.calls = append(t.calls, call)
	}
	return t
}

func parseTemplateSections(text string) []templateSection {
	sections := []templateSection{{}}
	var outer []templateSection
	branches := 0
	for _, m := range templateControl.FindAllStringSubmatchIndex(text, -1) {
		next := sections[len(sections)-1]
		switch keyword := text[m[2]:m[3]]; keyword {
		case "end":
			if len(outer) == 0 {
				continue
			}
			next = outer[len(outer)-1]
			outer = outer[:len(outer)-1]
		default:
			if keyword != "else" {
				outer = append(outer, next)
			}
			if keyword == "define" && m[4] >= 0 {
				next.define = text[m[4]:m[5]]
			}
			branches++
			next.branch = branches
		}
		next.start = m[0]
		sections = append(sections, next)
	}
	return sections
}

func (t *htmxTemplate) sectionAt(pos int) templateSection {
	return t.sections[sort.Search(len(t.sections), func(i int) bool { return t.sections[i].start > pos })-1]
}

// swappedRange returns the text that the response to the request of the
// element replaces, -1 when it is unknown.
func (t *htmxTemplate) swappedRange(tag int) (int, int) {
	style := "innerHTML"
	if swap, _ := t.inheritedAttribute(tag, "hx-swap"); swap != "" && !strings.Contains(strings.Fields(swap)[0], ":") {
		style = strings.Fields(swap)[0]
	}
	if style != "innerHTML" && style != "outerHTML" {
		return -1, -1
	}
	target, owner := t.inheritedAttribute(tag, "hx-target")
	swapped := tag
	switch {
	case target == "this":
		swapped = owner
	case target != "":
		id, isID := strings.CutPrefix(target, "#")
		known := false
		if swapped, known = t.byID[id]; !isID || !known {
			return -1, -1
		}
	}
	if !t.closedInBranch(swapped) {
		return -1, -1
	}
	element := t.tags[swapped]
	if style == "outerHTML" {
		return element.start, element.end
	}
	return element.start + len(element.attrs), element.end
}

// closedInBranch reports an element with a known end: its closing tag and
// those of the elements in it are in the branches of their opening tags.
// {{if}}<div>{{else}}<div>{{end}}</div> opens two and closes one, which moves
// the end of every element around it.
func (t *htmxTemplate) closedInBranch(tag int) bool {
	end := t.tags[tag].end
	if end < 0 {
		return false
	}
	for _, element := range t.tags[tag:] {
		if element.start >= end {
			break
		}
		if element.end >= 0 && t.sectionAt(element.start).branch != t.sectionAt(element.end-1).branch {
			return false
		}
	}
	return true
}

// inheritedAttribute returns the value of an attribute htmx inherits and the
// index of the element that carries it.
func (t *htmxTemplate) inheritedAttribute(tag int, name string) (string, int) {
	for i := tag; i >= 0; i = t.tags[i].parent {
		if i != tag && disinheritsHtmx(t.tags[i].attrs, name) {
			break
		}
		if value, ok := htmxAttributeValue(t.tags[i].attrs, name); ok && value != "" {
			if value == "unset" {
				break
			}
			return strings.TrimSpace(value), i
		}
	}
	return "", -1
}

// listRefresh answers which places of a template get fresh on every event
// that reloads its list.
type listRefresh struct {
	*htmxTemplate
	events    []string
	branch    int
	fragments map[string]bool
}

// refreshOf returns the refresh of the list that the element at pos reloads
// on trigger; nil when no other element can follow its events.
func (t *htmxTemplate) refreshOf(pos int, trigger string) *listRefresh {
	events := listEvents(trigger)
	if len(events) == 0 {
		return nil
	}
	return &listRefresh{htmxTemplate: t, events: events, branch: t.sectionAt(pos).branch, fragments: map[string]bool{}}
}

// covers reports a place that a request reloads together with the list: an
// element around it makes that request, or the page has its fragment only in
// such places.
func (r *listRefresh) covers(pos int) bool {
	for _, loader := range r.loaders {
		if loader.start <= pos && pos < loader.end && r.followed(loader.events, r.sectionAt(loader.pos).branch == r.branch) {
			return true
		}
	}
	fragment := r.sectionAt(pos).define
	return fragment != "" && r.coversFragment(fragment)
}

func (r *listRefresh) coversFragment(fragment string) bool {
	if covered, known := r.fragments[fragment]; known {
		return covered
	}
	r.fragments[fragment] = false // a fragment that calls itself proves nothing
	used := false
	for _, call := range r.calls {
		switch fragment {
		case call.fragment:
			if !r.covers(call.pos) {
				return false
			}
			used = true
		case call.loads:
			if !r.reloadedByPlace(call) {
				return false
			}
			used = true
		}
	}
	r.fragments[fragment] = used
	return used
}

// reloadedByPlace reports a call that names a fragment for an element which
// loads it: {{template "place" (placeOf "fragment" events)}}. The element
// follows its own events and, when its trigger is a value of the call, the
// events passed to it.
func (r *listRefresh) reloadedByPlace(call fragmentCall) bool {
	return slices.ContainsFunc(r.loaders, func(loader htmxLoader) bool {
		if r.sectionAt(loader.pos).define != call.fragment {
			return false
		}
		events := loader.events
		if slices.ContainsFunc(events, func(event string) bool { return wholeAction.MatchString(event) && actionOverDot.MatchString(event) }) {
			events = slices.Concat(events, call.events)
		}
		return r.followed(events, false)
	})
}

// followed reports that own has every event of the list. An expression over
// the dot has the same value only where the dot is the same.
func (r *listRefresh) followed(own []string, sameDot bool) bool {
	return !slices.ContainsFunc(r.events, func(event string) bool {
		return !slices.Contains(own, event) || !sameDot && actionOverDot.MatchString(event)
	})
}

// listEvents returns the events of a trigger that another element has to
// follow to stay in step, none when it cannot follow them all. The first load
// renders both; a retry repeats a request whose event the other element has
// already got.
func listEvents(trigger string) []string {
	events := withoutDelay(slices.DeleteFunc(splitTrigger(trigger), func(event string) bool {
		return event == "load" || retryEvent.MatchString(event)
	}))
	if slices.ContainsFunc(events, func(event string) bool { return !sharedEvent(event) }) {
		return nil
	}
	return events
}

// sharedEvent reports an event that means the same on every element: a poll,
// an event caught on a named element, or a template expression with events.
func sharedEvent(event string) bool {
	if strings.HasPrefix(event, "every ") || wholeAction.MatchString(event) {
		return true
	}
	source := triggerSource.FindStringSubmatch(event)
	return source != nil && !slices.Contains([]string{"closest", "find", "next", "previous", "this"}, source[1])
}

// withoutDelay drops the delay of the events: a delayed request still follows
// the last event, while a throttled one may miss it.
func withoutDelay(events []string) []string {
	for i, event := range events {
		events[i] = triggerDelay.ReplaceAllString(event, "")
	}
	return events
}

// splitTrigger returns the events of an hx-trigger value with their modifiers.
func splitTrigger(trigger string) []string {
	var events []string
	depth, start := 0, 0
	add := func(event string) {
		event = strings.Join(strings.Fields(event), " ")
		if m := wholeAction.FindStringSubmatch(event); m != nil {
			event = "{{" + m[1] + "}}"
		}
		if event != "" {
			events = append(events, event)
		}
	}
	for i, c := range trigger {
		switch c {
		case '[', '(', '{':
			depth++
		case ']', ')', '}':
			depth--
		case ',':
			if depth == 0 {
				add(trigger[start:i])
				start = i + 1
			}
		}
	}
	add(trigger[start:])
	return events
}
