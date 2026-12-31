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
	templateWith     = regexp.MustCompile(`\{\{-?\s*with\s([^}]*)\}\}`)
	templateArgument = regexp.MustCompile("\"[^\"]*\"|`[^`]*`|[$.\\w]+")
	wholeAction      = regexp.MustCompile(`^\{\{-?\s*([$.\w]+)\s*-?\}\}$`)
	actionOverDot    = regexp.MustCompile(`\{\{[^}]*[.$]`)
	triggerDelay     = regexp.MustCompile(`\s+delay:\S+`)
	triggerSource    = regexp.MustCompile(`\sfrom:\(?([^\s)]+)`)
	notNewline       = regexp.MustCompile(`[^\n]`)
	templateVariable = regexp.MustCompile(`\$\w+`)
	retryEvent       = regexp.MustCompile(`^[\w:-]*retry$`)
)

// htmxTemplate is a template file read for the elements that reload
// themselves.
type htmxTemplate struct {
	text      string // without its comments
	tags      []htmxHTMLTag
	byID      map[string]int
	sections  []templateSection
	loaders   []htmxLoader
	calls     []fragmentCall
	fragments map[string][][2]int // the bodies of {{define}} and {{block}}
	itemOnly  map[string]bool     // the answers of ofItem
	outOfBand [][2]int            // the elements a response brings beside its target
}

// templateSection starts at start and lasts to the next one: the text in it
// is in the same {{define}} and the same branch, so the dot is the same.
type templateSection struct {
	start  int
	branch int
	define string
	nested int      // how many {{if}}, {{with}} and {{range}} are around it in its {{define}}
	row    bool     // the dot is an item of a {{range}}
	items  []string // the variables of the {{range}}s around it
	dot    string   // the fields from the data of the {{define}} to the dot
}

// htmxLoader is an element whose own request replaces the text from start to
// end on its events.
type htmxLoader struct {
	pos        int
	start, end int
	events     []string
}

// fragmentCall is a {{template}} action: it renders a fragment in place, or
// passes the name of another fragment and the events that reload it. A
// {{with}} passes them to the elements in it and renders no fragment.
type fragmentCall struct {
	pos      int
	fragment string
	bare     bool // has no argument: the fragment gets no data
	ofItem   bool // the argument is an item of a {{range}}
	path     string
	// arguments are those of the call as they are written.
	arguments []string
	loads     string
	events    []string
}

func parseHtmxTemplate(text string) *htmxTemplate {
	text = templateComment.ReplaceAllStringFunc(text, func(comment string) string { return notNewline.ReplaceAllString(comment, " ") })
	t := &htmxTemplate{text: text, tags: parseHtmxHTMLTags(text), byID: map[string]int{}, itemOnly: map[string]bool{}}
	t.sections, t.fragments = parseTemplateSections(text)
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
		arguments := templateArgument.FindAllString(text[m[4]:m[5]], -1)
		around := t.around(m[0])
		call := fragmentCall{pos: m[0], fragment: text[m[2]:m[3]], bare: len(arguments) == 0, ofItem: around.takesItem(arguments), path: around.pathOf(arguments), arguments: arguments}
		call.readPlace(arguments)
		t.calls = append(t.calls, call)
	}
	for _, m := range templateWith.FindAllStringSubmatchIndex(text, -1) {
		call := fragmentCall{pos: m[0], bare: true}
		call.readPlace(templateArgument.FindAllString(text[m[2]:m[3]], -1))
		if t.fragments[call.loads] != nil {
			t.calls = append(t.calls, call)
		}
	}
	t.outOfBand = t.elementsOutOfBand()
	return t
}

// readPlace reads the fragment and the events that the arguments of a call
// give to an element which loads it.
func (c *fragmentCall) readPlace(arguments []string) {
	for _, argument := range arguments {
		value := strings.Trim(argument, "\"`")
		switch {
		case value == argument:
			c.events = append(c.events, "{{"+value+"}}")
		case c.loads == "":
			c.loads = value
		default:
			c.events = append(c.events, withoutDelay(splitTrigger(value))...)
		}
	}
}

// elementsOutOfBand returns the elements that a response replaces by their id
// wherever they are: the file has the id with hx-swap-oob.
func (t *htmxTemplate) elementsOutOfBand() [][2]int {
	swapped := make(map[string]bool)
	for _, tag := range t.tags {
		style, ok := htmxAttributeValue(tag.attrs, "hx-swap-oob")
		style, selector, _ := strings.Cut(style, ":")
		if !ok || !slices.Contains([]string{"true", "outerHTML", "innerHTML"}, style) {
			continue
		}
		id, _ := htmxAttributeValue(tag.attrs, "id")
		if target, isID := strings.CutPrefix(selector, "#"); isID {
			id = target
		}
		swapped[id] = id != ""
	}
	return t.elementsWith(func(id string) bool { return swapped[id] })
}

// elementsWith returns the elements whose id is one of those.
func (t *htmxTemplate) elementsWith(those func(id string) bool) [][2]int {
	var elements [][2]int
	for i, tag := range t.tags {
		if id, ok := htmxAttributeValue(tag.attrs, "id"); ok && those(id) && t.closedInBranch(i) {
			elements = append(elements, [2]int{tag.start, tag.end})
		}
	}
	return elements
}

// parseTemplateSections returns the sections of a template in their order and
// the bodies of the fragments it defines.
func parseTemplateSections(text string) ([]templateSection, map[string][][2]int) {
	type block struct {
		name  string
		body  int
		outer templateSection
	}
	sections := []templateSection{{}}
	fragments := make(map[string][][2]int)
	var open []block
	branches := 0
	for _, m := range templateControl.FindAllStringSubmatchIndex(text, -1) {
		next := sections[len(sections)-1]
		keyword := text[m[2]:m[3]]
		action, _, _ := strings.Cut(text[m[3]:], "}}")
		switch keyword {
		case "end":
			if len(open) == 0 {
				continue
			}
			closed := open[len(open)-1]
			open = open[:len(open)-1]
			next = closed.outer
			if closed.name != "" {
				fragments[closed.name] = append(fragments[closed.name], [2]int{closed.body, m[0]})
			}
		case "else":
			if len(open) > 0 { // {{range}}…{{else}} runs without an item
				around := open[len(open)-1].outer
				next.row, next.items, next.dot = around.row, around.items, around.dot
			}
		default:
			started := block{body: m[3] + len(action) + len("}}"), outer: next}
			if (keyword == "define" || keyword == "block") && m[4] >= 0 {
				started.name = text[m[4]:m[5]]
			}
			open = append(open, started)
			next = next.inside(keyword, started.name, action)
		}
		if keyword != "end" {
			branches++
			next.branch = branches
		}
		next.start = m[0]
		sections = append(sections, next)
	}
	return sections, fragments
}

// inside returns the section that a control action opens in s.
func (s templateSection) inside(keyword, name, action string) templateSection {
	if keyword == "define" {
		return templateSection{define: name}
	}
	s.nested++
	pipeline := action
	if declared, value, ok := strings.Cut(action, ":="); ok {
		pipeline = value
		if keyword == "range" {
			s.items = append(slices.Clip(s.items), templateVariable.FindAllString(declared, -1)...)
		}
	}
	if keyword == "if" {
		return s
	}
	arguments := templateArgument.FindAllString(pipeline, -1)
	s.row = keyword == "range" || s.takesItem(arguments)
	s.dot = s.pathOf(arguments)
	return s
}

// unknownPath is the path of data that is not a field.
const unknownPath = "?"

// pathOf returns the fields from the data of the {{define}} to the only data
// among the arguments of an action in s: .Rows of {{index .Rows 0}} too.
func (s templateSection) pathOf(arguments []string) string {
	data := slices.DeleteFunc(slices.Clone(arguments), func(argument string) bool { return !strings.ContainsRune(".$", rune(argument[0])) })
	if len(data) != 1 {
		return unknownPath
	}
	switch argument := data[0]; {
	case argument == ".":
		return s.dot
	case argument == "$":
		return ""
	case strings.HasPrefix(argument, "$."):
		return argument[1:]
	case strings.HasPrefix(argument, ".") && s.dot != unknownPath:
		return s.dot + argument
	}
	return unknownPath
}

// takesItem reports arguments with the data of a {{range}} item and none of
// the data around the {{range}}.
func (s templateSection) takesItem(arguments []string) bool {
	item := false
	for _, argument := range arguments {
		switch variable, _, _ := strings.Cut(argument, "."); {
		case strings.HasPrefix(argument, "."):
			if !s.row {
				return false
			}
			item = true
		case strings.HasPrefix(argument, "$"):
			if !slices.Contains(s.items, variable) {
				return false
			}
			item = true
		}
	}
	return item
}

// around returns the section an action at pos is evaluated in: a control
// action opens the next one.
func (t *htmxTemplate) around(pos int) templateSection {
	return t.sectionAt(max(0, pos-1))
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

// listRefresh answers which places of a template get fresh on every request
// that reloads its list, the element from start to end.
type listRefresh struct {
	*htmxTemplate
	start, end int
	replaced   [][2]int // the elements the response replaces: the list and those out of band
	events     []string // none when no other element can follow the request
	branch     int
	fresh      map[string]bool
	raised     map[string]bool // the events that come with the responses of the server
}

// refreshOf returns the refresh of the list from start to end that the
// element at pos reloads on trigger. Another fragment may hold the list in
// another state, with the same id.
func (t *htmxTemplate) refreshOf(pos int, trigger, id string, start, end int) *listRefresh {
	same := t.elementsWith(func(other string) bool { return other == id })
	return &listRefresh{htmxTemplate: t, start: start, end: end, replaced: append(same, t.outOfBand...), events: listEvents(trigger), branch: t.sectionAt(pos).branch, fresh: map[string]bool{}}
}

// covers reports a place that a request reloads together with the list: it is
// in the list, the response brings it or loads it, an element around it makes
// a request on the same events, or the page has its fragment only in such
// places.
func (r *listRefresh) covers(pos int) bool {
	if r.start <= pos && pos < r.end {
		return true
	}
	for _, element := range r.replaced {
		if element[0] <= pos && pos < element[1] {
			return true
		}
	}
	for _, loader := range r.loaders {
		if pos < loader.start || loader.end <= pos {
			continue
		}
		if r.followed(loader.events, r.sectionAt(loader.pos).branch == r.branch) ||
			slices.Contains(loader.events, "load") && r.inEveryResponse(loader.pos, map[string]bool{}) {
			return true
		}
	}
	fragment := r.sectionAt(pos).define
	return fragment != "" && r.coversFragment(fragment)
}

// inEveryResponse reports a place of the list that no condition hides: an
// element there is new after each request.
func (r *listRefresh) inEveryResponse(pos int, visited map[string]bool) bool {
	section := r.sectionAt(pos)
	if r.start <= pos && pos < r.end {
		return section.branch == r.sectionAt(r.start).branch
	}
	if section.define == "" || section.nested > 0 || visited[section.define] {
		return false
	}
	visited[section.define] = true
	return slices.ContainsFunc(r.calls, func(call fragmentCall) bool {
		return call.fragment == section.define && r.inEveryResponse(call.pos, visited)
	})
}

func (r *listRefresh) coversFragment(fragment string) bool {
	if covered, known := r.fresh[fragment]; known {
		return covered
	}
	r.fresh[fragment] = false // a fragment that calls itself proves nothing
	used := false
	for _, call := range r.calls {
		switch fragment {
		case call.fragment:
			if !r.covers(call.pos) {
				return false
			}
			used = true
		case call.loads:
			if !r.reloadedByPlace(call) && !r.covers(call.pos) {
				return false
			}
			used = true
		}
	}
	r.fresh[fragment] = used
	return used
}

// reloadedByPlace reports a call that names a fragment for an element which
// loads it: {{template "place" (placeOf "fragment" events)}} or {{with placeOf
// "fragment" events}}<div hx-get="{{.URL}}">. The element
// follows its own events and, when its trigger is a value of the call, the
// events passed to it.
func (r *listRefresh) reloadedByPlace(call fragmentCall) bool {
	return slices.ContainsFunc(r.loaders, func(loader htmxLoader) bool {
		at := r.sectionAt(loader.pos)
		if call.fragment != "" && at.define != call.fragment || call.fragment == "" && at.branch != r.sectionAt(call.pos).branch {
			return false
		}
		events := loader.events
		if slices.ContainsFunc(events, func(event string) bool { return wholeAction.MatchString(event) && actionOverDot.MatchString(event) }) {
			events = slices.Concat(events, call.events)
		}
		return r.followed(events, false)
	})
}

// reloadEvents returns the events that reload the place at pos: those of the
// elements around it and around the calls of its fragment.
func (t *htmxTemplate) reloadEvents(pos int, visited map[string]bool) []string {
	var events []string
	for _, loader := range t.loaders {
		if loader.start <= pos && pos < loader.end {
			events = append(events, loader.events...)
		}
	}
	fragment := t.sectionAt(pos).define
	if fragment == "" || visited[fragment] {
		return events
	}
	visited[fragment] = true
	for _, call := range t.calls {
		switch fragment {
		case call.fragment:
			events = append(events, t.reloadEvents(call.pos, visited)...)
		case call.loads:
			events = append(events, call.events...)
		}
	}
	return events
}

// afterList reports an event the server raises when the list has come. No
// element reloads the list on it: the list would reload itself for ever.
func (r *listRefresh) afterList(event string) bool {
	name, source, _ := strings.Cut(event, " ")
	return r.raised[name] && slices.Contains([]string{"from:body", "from:document", "from:window"}, source)
}

// followed reports that own has every event of the list, or one the server
// raises after it. An expression over
// the dot has the same value only where the dot is the same.
func (r *listRefresh) followed(own []string, sameDot bool) bool {
	return slices.ContainsFunc(own, r.afterList) || len(r.events) > 0 && !slices.ContainsFunc(r.events, func(event string) bool {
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
