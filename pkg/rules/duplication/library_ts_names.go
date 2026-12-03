package duplication

import "strings"

// tsDecl is a name a file declares and the tokens that see it; from is what
// an import takes from a package, package#name, empty for a name declared in
// the file or imported from another file of its own.
type tsDecl struct {
	at     int
	lo, hi int
	from   string
}

// tsNames are the declarations of a file by name, and the bracket around
// every token, -1 for none.
type tsNames struct {
	s      *tsSource
	parent []int
	decls  map[string][]tsDecl
}

func newTSNames(s *tsSource) *tsNames {
	n := &tsNames{s: s, parent: make([]int, len(s.toks)), decls: make(map[string][]tsDecl)}
	open := -1
	for i := range s.toks {
		if s.match[i] >= 0 && s.match[i] < i {
			open = n.parent[s.match[i]]
		}
		n.parent[i] = open
		if s.match[i] > i {
			open = i
		}
	}
	for i := range s.toks {
		n.declare(i)
	}
	return n
}

func (n *tsNames) declare(i int) {
	s := n.s
	switch text := s.text(i); {
	case text == "(":
		if fn, ok := s.functionAt(i); ok {
			n.patterns(i+1, fn.close, i, n.functionEnd(fn.body))
		}
	case !s.isWord(i) || s.text(i-1) == "." || s.text(i-1) == "?.":
	case s.text(i+1) == "=>":
		n.add(i, i, n.functionEnd(i+1))
	case text == "const" || text == "let" || text == "var":
		n.variables(i)
	case text == "function":
		at := i + 1
		if s.text(at) == "*" {
			at++
		}
		n.addIn(at, i)
	case text == "class" || text == "enum" || text == "namespace" || text == "import" && s.text(i+2) == "=":
		n.addIn(i+1, i)
	case text == "import" && n.parent[i] < 0 && s.text(i+1) != "(" && s.text(i+1) != ".":
		n.imports(i)
	}
}

func (n *tsNames) add(at, lo, hi int) {
	if name := n.s.text(at); n.s.isWord(at) && !tsKeywords[name] {
		n.decls[name] = append(n.decls[name], tsDecl{at: at, lo: lo, hi: hi})
	}
}

// addIn declares the name at for the block around i.
func (n *tsNames) addIn(at, i int) {
	lo, hi := n.block(i)
	n.add(at, lo, hi)
}

// block is the span of the innermost block around i, of the loop when i lies
// in the head of one, or of the file. A var counts in its block only: a name
// outside it is not taken for the variable.
func (n *tsNames) block(i int) (int, int) {
	s := n.s
	for p := n.parent[i]; p >= 0; p = n.parent[p] {
		body := s.match[p] + 1
		switch {
		case s.text(p) == "{":
			return p, s.match[p]
		case s.text(p-1) == "for" && s.text(body) == "{":
			return p, s.match[body]
		}
	}
	return 0, len(s.toks)
}

// functionEnd is the last token of the function whose body is at body: the
// brace, or the end of the expression after the arrow.
func (n *tsNames) functionEnd(body int) int {
	s := n.s
	if s.text(body) == "=>" {
		body++
	}
	if s.text(body) == "{" && s.match[body] > body {
		return s.match[body]
	}
	for j := body; j < len(s.toks); j++ {
		switch text := s.text(j); {
		case s.match[j] > j:
			j = s.match[j]
		case text == "," || text == ";" || text == ")" || text == "]" || text == "}":
			return j - 1
		case j > body && s.newStatement(j):
			return j - 1
		}
	}
	return len(s.toks) - 1
}

// newStatement reports whether the line end before the name at i ends a
// statement, which has no semicolon.
func (s *tsSource) newStatement(i int) bool {
	if !s.isWord(i) || s.toks[i].line == s.toks[i-1].line || s.text(i) == "in" || s.text(i) == "instanceof" || s.text(i) == "else" {
		return false
	}
	if s.toks[i-1].kind != tsPunct {
		return true
	}
	switch s.text(i - 1) {
	case "]", "}":
		return true
	case ")":
		open := s.match[i-1]
		return open >= 0 && s.text(open-1) != "if" && s.text(open-1) != "for" && s.text(open-1) != "while"
	}
	return false
}

// variables declares the variables of the declaration at i.
func (n *tsNames) variables(i int) {
	s := n.s
	lo, hi := n.block(i)
	for at := i + 1; ; at++ {
		end := s.parameterEnd(at)
		if end == at {
			return
		}
		switch text := s.text(end); {
		case text == "=" || text == "," || text == ";" || text == "of" || text == "in":
		case end >= len(s.toks) || s.toks[end].line > s.toks[end-1].line:
		default:
			// a comma of type arguments, not of the declaration
			return
		}
		n.pattern(at, end, lo, hi)
		for at = end; s.text(at) != ","; at++ {
			if at >= len(s.toks) || s.text(at) == ";" || s.match[at] >= 0 && s.match[at] < at || s.newStatement(at) {
				return
			}
			at = max(at, s.match[at])
		}
	}
}

// patterns declares the names of a list of parameters, or of the elements of
// an array pattern.
func (n *tsNames) patterns(from, to, lo, hi int) {
	s := n.s
	for at := from; at < to; at = s.elementEnd(at, to) + 1 {
		if end := s.parameterEnd(at); end > at {
			n.pattern(at, end, lo, hi)
		}
	}
}

// pattern declares the names of the pattern from at to end.
func (n *tsNames) pattern(at, end, lo, hi int) {
	s := n.s
	if s.text(at) == "..." {
		at++
	}
	switch s.text(at) {
	case "[":
		n.patterns(at+1, end-1, lo, hi)
	case "{":
		for j := at + 1; j < end-1; j = s.elementEnd(j, end-1) + 1 {
			target := max(j, s.match[j])
			if s.text(target+1) == ":" {
				target += 2
			}
			if stop := s.parameterEnd(target); stop > target {
				n.pattern(target, stop, lo, hi)
			}
		}
	default:
		n.add(end-1, lo, hi)
	}
}

// imports declares the names the import at i takes from a package.
func (n *tsNames) imports(i int) {
	s := n.s
	end := i + 1
	for end < len(s.toks) && s.toks[end].kind != tsString {
		end++
	}
	if end >= len(s.toks) {
		return
	}
	from := strings.Trim(s.text(end), `"'`)
	own := strings.HasPrefix(from, "@/") || from == "" || strings.Contains("./~#$", from[:1])
	for j := i + 1; j < end; j++ {
		next := s.text(j + 1)
		if !s.isIdent(j) || next != "," && next != "}" && next != "from" {
			continue
		}
		imported := "default"
		switch {
		case s.text(j-1) == "as":
			imported = s.text(j - 2)
		case n.parent[j] >= 0:
			imported = s.text(j)
		}
		d := tsDecl{at: j, lo: 0, hi: len(s.toks)}
		if !own {
			d.from = from + "#" + imported
		}
		n.decls[s.text(j)] = append(n.decls[s.text(j)], d)
	}
}

// resolve finds the declaration the name at i means.
func (n *tsNames) resolve(name string, i int) (tsDecl, bool) {
	best, found := tsDecl{}, false
	for _, d := range n.decls[name] {
		if d.lo <= i && i <= d.hi && (!found || d.hi-d.lo < best.hi-best.lo) {
			best, found = d, true
		}
	}
	return best, found
}
