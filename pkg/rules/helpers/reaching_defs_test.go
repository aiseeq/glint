package helpers

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// defsOf type-checks declarations and asks for the writes that reach the
// argument of the call use(...) in the function f, as the text of each.
func defsOf(t *testing.T, decls string) (list []string, got Definitions) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "case.go", "package p\nfunc use(...any) int { return 0 }\nfunc cond() bool { return false }\n"+decls, parser.SkipObjectResolution)
	require.NoError(t, err)
	info := &types.Info{Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{}}
	conf := types.Config{Importer: importer.Default(), Error: func(err error) {
		// A variable set and not read is a soft error; missing() stands for an
		// unknown type.
		if fault, ok := err.(types.Error); ok && !fault.Soft && !strings.Contains(fault.Msg, "undefined: missing") {
			t.Errorf("the case does not compile: %v", err)
		}
	}}
	_, _ = conf.Check("p", fset, []*ast.File{file}, info) // reported above
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "f" {
			continue
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || !IsIdentNamed(call.Fun, "use") {
				return true
			}
			at, ok := call.Args[0].(*ast.Ident)
			require.True(t, ok, "use takes a variable")
			v, ok := info.Uses[at].(*types.Var)
			require.True(t, ok, "use takes a variable")
			got = ReachingDefinitions(info, fn, v, at)
			return false
		})
	}
	list = []string{}
	for _, def := range got.List {
		node := def.Node
		if rng, ok := node.(*ast.RangeStmt); ok {
			node = &ast.RangeStmt{Key: rng.Key, Value: rng.Value, Tok: rng.Tok, X: rng.X, Body: &ast.BlockStmt{}}
		}
		var text bytes.Buffer
		require.NoError(t, format.Node(&text, token.NewFileSet(), node))
		first, _, _ := strings.Cut(text.String(), " {")
		list = append(list, first)
	}
	return list, got
}

type defsCase struct {
	src    string
	list   []string
	entry  bool
	hidden bool // the answer is not complete
}

func checkDefs(t *testing.T, cases map[string]defsCase) {
	t.Helper()
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			list, got := defsOf(t, c.src)
			if c.list == nil {
				c.list = []string{}
			}
			assert.Equal(t, c.list, list)
			assert.Equal(t, c.entry, got.Entry, "entry")
			assert.Equal(t, !c.hidden, got.Complete, "complete")
		})
	}
}

func TestReachingDefinitions_Branches(t *testing.T) {
	checkDefs(t, map[string]defsCase{
		"straight line":           {src: `func f() { x := 0; x = 1; use(x) }`, list: []string{"x = 1"}},
		"branch":                  {src: `func f() { x := 0; if cond() { x = 1 }; use(x) }`, list: []string{"x := 0", "x = 1"}},
		"both branches":           {src: `func f() { x := 0; if cond() { x = 1 } else { x = 2 }; use(x) }`, list: []string{"x = 1", "x = 2"}},
		"the other branch":        {src: `func f() { x := 0; if cond() { x = 1 } else { use(x) } }`, list: []string{"x := 0"}},
		"a branch that returns":   {src: `func f() { x := 0; if cond() { x = 1; return }; use(x) }`, list: []string{"x := 0"}},
		"a return a break passes": {src: `func f() { x := 0; for { x = 1; if cond() { break }; return }; use(x) }`, list: []string{"x = 1"}},
		"init of the if":          {src: `func f() { x := 0; if x = 1; cond() { use(x) } }`, list: []string{"x = 1"}},
		"another case":            {src: `func f(k int) { x := 0; switch k { case 1: x = 1; case 2: use(x) } }`, list: []string{"x := 0"}},
		"a case that falls through": {src: `func f(k int) { x := 0; switch k { case 0: x = 3; case 1: x = 1; fallthrough; case 2: use(x) } }`,
			list: []string{"x := 0", "x = 1"}},
		"after the switch":   {src: `func f(k int) { x := 0; switch k { case 1: x = 1; case 2: x = 2 }; use(x) }`, list: []string{"x := 0", "x = 1", "x = 2"}},
		"receive of a case":  {src: `func f(c chan int) { select { case x := <-c: use(x) } }`, list: []string{"x := <-c"}},
		"type switch":        {src: `func f(v any) { switch x := v.(type) { case int: use(x) } }`, list: []string{"x := v.(type)"}},
		"labeled write":      {src: `func f() { x := 0; L: x = 1; if cond() { goto L }; use(x) }`, list: []string{"x = 1"}},
		"x += y keeps x":     {src: `func f() { x := 0; x += 1; use(x) }`, list: []string{"x := 0", "x += 1"}},
		"x++ keeps x":        {src: `func f() { x := 0; x++; use(x) }`, list: []string{"x := 0", "x++"}},
		"one result of two":  {src: `func two() (int, int) { return 1, 2 }; func f() { a, x := two(); _ = a; use(x) }`, list: []string{"a, x := two()"}},
		"zero value":         {src: `func f() { var x int; use(x) }`, list: []string{"x int"}},
		"inner of same name": {src: `func f() { x := 0; { x := 1; _ = x }; use(x) }`, list: []string{"x := 0"}},
		"outer of same name": {src: `func f() { x := 0; _ = x; { x := 1; use(x) } }`, list: []string{"x := 1"}},
		"goto":               {src: `func f() { x := 0; L: use(x); x = 1; goto L }`, list: []string{"x := 0", "x = 1"}},
	})
}

func TestReachingDefinitions_Loops(t *testing.T) {
	checkDefs(t, map[string]defsCase{
		"below the place":             {src: `func f() { x := 0; for cond() { use(x); x = 1 } }`, list: []string{"x := 0", "x = 1"}},
		"below, in a range":           {src: `func f(l []int) { x := 0; for range l { use(x); x = 1 } }`, list: []string{"x := 0", "x = 1"}},
		"above the place":             {src: `func f() { x := 0; for cond() { x = 1; use(x); x = 2 } }`, list: []string{"x = 1"}},
		"the statement of the place":  {src: `func f() { x := 0; for cond() { x = func(n int) int { return n }(func() int { return 1 }()); x, _ = 2, x }; use(x) }`, list: []string{"x := 0", "x, _ = 2, x"}},
		"declared in the loop":        {src: `func f() { for cond() { x := 0; use(x); x = 1 } }`, list: []string{"x := 0"}},
		"init and post":               {src: `func f() { for x := 0; x < 3; x++ { use(x) } }`, list: []string{"x := 0", "x++"}},
		"init, body and post":         {src: `func f() { for x := 0; x < 3; x++ { use(x); if cond() { x = 7 } } }`, list: []string{"x := 0", "x++", "x = 7"}},
		"after the loop":              {src: `func f() { x := 0; for cond() { x = 1 }; use(x) }`, list: []string{"x := 0", "x = 1"}},
		"element, in the body":        {src: `func f(l []int) { x := 0; for _, x = range l { use(x); x = 1 } }`, list: []string{"for _, x = range l"}},
		"element, declared":           {src: `func f(l []int) { for _, x := range l { use(x) } }`, list: []string{"for _, x := range l"}},
		"key, after the loop":         {src: `func f(l []int) { x := 0; for x = range l { x = 1 }; use(x) }`, list: []string{"x := 0", "x = 1"}},
		"element, in a nested range":  {src: `func f(l []int) { x := 0; if cond() { for _, x = range l {} }; use(x) }`, list: []string{"x := 0", "for _, x = range l"}},
		"address taken further down":  {src: `func f() { x := 0; for cond() { use(x); g(&x) } }; func g(*int) {}`, list: []string{"x := 0"}, hidden: true},
		"address taken after a loop":  {src: `func f() { x := 0; for cond() { use(x) }; g(&x) }; func g(*int) {}`, list: []string{"x := 0"}},
		"write the condition follows": {src: `func f() { x := 0; for func() bool { return true }() { x = 1; if cond() { continue }; return }; use(x) }`, list: []string{"x := 0", "x = 1"}},
	})
}

func TestReachingDefinitions_Closures(t *testing.T) {
	const track = `; func track(*int) func() { return nil }; func g(*int) {}`
	checkDefs(t, map[string]defsCase{
		"made before, never called": {src: `func f() { x := 0; h := func() { x = 1 }; _ = h; use(x) }`, list: []string{"x := 0", "x = 1"}, hidden: true},
		"writes by a range":         {src: `func f(l []int) { x := 0; h := func() { for _, x = range l {} }; _ = h; use(x) }`, list: []string{"x := 0", "for _, x = range l"}, hidden: true},
		"made after":                {src: `func f() { x := 0; use(x); h := func() { x = 1 }; h() }`, list: []string{"x := 0"}},
		"made after, in the loop":   {src: `func f() { x := 0; for cond() { use(x); h := func() { x = 1 }; h() } }`, list: []string{"x := 0", "x = 1"}, hidden: true},
		"place inside":              {src: `func f() { x := 0; x = 1; h := func() { use(x) }; x = 2; h() }`, list: []string{"x = 1", "x = 2"}},
		"place inside, its own write above": {src: `func f() { x := 0; h := func() { x = 1; use(x) }; x = 2; h() }`,
			list: []string{"x = 1"}},
		"place inside, its own write below": {src: `func f() { x := 0; h := func() { use(x); x = 1 }; h(); h() }`,
			list: []string{"x := 0", "x = 1"}},
		"place inside, made in a loop": {src: `func f() { x := 0; for cond() { if cond() { x = 3 }; x = 1; go func() { use(x) }() } }`,
			list: []string{"x = 3", "x = 1"}},
		"place inside, another closure writes": {src: `func f() { x := 0; h := func() { use(x) }; g := func() { x = 1 }; g(); h() }`,
			list: []string{"x := 0", "x = 1"}, hidden: true},
		"place inside, address taken after": {src: `func f() { x := 0; h := func() { use(x) }; g(&x); h() }` + track, list: []string{"x := 0"}, hidden: true},
		"place inside, outer range":         {src: `func f(l []int) { for _, x := range l { func() { use(x) }() } }`, list: []string{"for _, x := range l"}},
		"parameter of the closure":          {src: `func f() { x := 0; _ = x; func(x int) { use(x) }(1) }`, entry: true},
		"parameter of the function, inside": {src: `func f(x int) { func() { use(x) }() }`, entry: true},
		"deferred write":                    {src: `func f() { x := 0; defer func() { x = 1 }(); use(x) }`, list: []string{"x := 0"}},
		"deferred call given the address":   {src: `func f() { x := 0; defer g(&x); use(x) }` + track, list: []string{"x := 0"}},
		"call that makes the deferred one":  {src: `func f() { x := 0; defer track(&x)(); use(x) }` + track, list: []string{"x := 0"}, hidden: true},
		"result a return writes": {src: `func f() (n int, x int) { defer func() { use(x) }(); if cond() { return 1, 2 }; x = 3; return }`,
			list: []string{"return 1, 2", "x = 3"}, entry: true},
		"result, returns of closures": {src: `func f() (x int) { defer func() int { use(x); return 1 }(); func() int { return 2 }(); return 3 }`,
			list: []string{"return 3"}, entry: true},
		"place in the deferred closure":      {src: `func f() { x := 0; defer func() { use(x) }(); x = 1 }`, list: []string{"x := 0", "x = 1"}},
		"place in a closure, deferred write": {src: `func f() { x := 0; defer func() { x = 1 }(); defer func() { use(x) }() }`, list: []string{"x := 0", "x = 1"}, hidden: true},
	})
}

func TestReachingDefinitions_OutOfSight(t *testing.T) {
	const counter = `; type counter struct{ n int }; func (c *counter) inc() {}; func (c counter) get() int { return c.n }`
	checkDefs(t, map[string]defsCase{
		"address before":              {src: `func f() { x := 0; p := &x; *p = 1; use(x) }`, list: []string{"x := 0"}, hidden: true},
		"address after":               {src: `func f() { x := 0; use(x); p := &x; *p = 1 }`, list: []string{"x := 0"}},
		"pointer method":              {src: `func f() { x := counter{}; x.inc(); use(x) }` + counter, list: []string{"x := counter{}"}, hidden: true},
		"value method":                {src: `func f() { x := counter{}; x.get(); use(x) }` + counter, list: []string{"x := counter{}"}},
		"pointer method of a pointer": {src: `func f() { x := &counter{}; x.inc(); use(x) }` + counter, list: []string{"x := &counter{}"}},
		"method of an unknown type":   {src: `func f() { x := missing(); x.inc(); use(x) }`, list: []string{"x := missing()"}, hidden: true},
		"goto to the place":           {src: `func f() { x := 0; goto L; L: use(x) }`, list: []string{"x := 0"}},
		"parameter":                   {src: `func f(x int) { use(x) }`, entry: true},
		"parameter, may be written":   {src: `func f(x int) { if x < 1 { x = 1 }; use(x) }`, list: []string{"x = 1"}, entry: true},
		"parameter, written":          {src: `func f(x int) { x = 1; use(x) }`, list: []string{"x = 1"}},
		"receiver":                    {src: `func (x counter) f() { use(x) }` + counter, entry: true},
		"named result":                {src: `func f() (x int) { use(x); return }`, entry: true},
		"package variable":            {src: `var x int; func f() { if cond() { x = 1 }; use(x) }`, list: []string{"x = 1"}, entry: true, hidden: true},
	})
}

// What runs before the place is told by the control flow, not by what stands
// around the place.
func TestReachingDefinitions_Order(t *testing.T) {
	checkDefs(t, map[string]defsCase{
		"the other branch of the last iteration": {src: `func f() { x := 0; for i := 0; i < 2; i++ { if i == 0 { x = 1 } else { use(x) } } }`,
			list: []string{"x := 0", "x = 1"}},
		"another case, a continue of the outer loop": {src: `func f() { x := 0; L: for i := 0; i < 2; i++ { switch i { case 0: for { x = 1; continue L }; case 1: use(x) } } }`,
			list: []string{"x := 0", "x = 1"}},
		"a variable of the for, written by a closure": {src: `func f() { for x := 0; ; { if x > 0 { use(x) }; func() { x = 1 }() } }`,
			list: []string{"x := 0", "x = 1"}, hidden: true},
		"a variable of the for, its address": {src: `func f() { for x := 0; ; { if x > 0 { use(x) }; p := &x; *p = 1 } }`, list: []string{"x := 0"}, hidden: true},
		"a channel of a select": {src: `func f() { x := 0; select { default: use(x); case <-func() chan int { x = 1; return nil }(): } }`,
			list: []string{"x := 0", "x = 1"}, hidden: true},
		"an address in a channel of a select": {src: `func f() { x := 0; select { default: use(x); case <-c(&x): } }; func c(*int) chan int { return nil }`,
			list: []string{"x := 0"}, hidden: true},
		"what another case receives": {src: `func f(c chan int) { x := 0; select { case x = <-c: default: use(x) } }`, list: []string{"x := 0"}},
		"after a select":             {src: `func f(c chan int) { x := 0; select { case x = <-c: case c <- 1: x = 2 }; use(x) }`, list: []string{"x = <-c", "x = 2"}},
		"fallthrough before an empty statement": {src: `func f(k int) { x := 0; switch k { case 0: x = 1; fallthrough;; case 1: use(x) } }`,
			list: []string{"x := 0", "x = 1"}},
		"a switch with a default":       {src: `func f(k int) { x := 0; switch k { case 1: x = 1; default: x = 2 }; use(x) }`, list: []string{"x = 1", "x = 2"}},
		"a branch that panics":          {src: `func f() { x := 0; if cond() { x = 1; panic("no") }; use(x) }`, list: []string{"x := 0"}},
		"one variable twice in a range": {src: `func f(l []int) { x := 0; for x, x = range l { use(x) } }`, list: []string{"for x, x = range l"}},
		"a closure that calls itself": {src: `func f() { x := 0; var h func(bool); h = func(again bool) { x = 1; if again { h(false); use(x) }; x = 2 }; h(true) }`,
			list: []string{"x = 1", "x = 2"}},
		"a closure called by one it calls": {src: `func f() { x := 0; var g, h func(); g = func() { h() }; h = func() { x = 1; g(); use(x); x = 2 }; h() }`,
			list: []string{"x = 1", "x = 2"}},
		"a closure nothing runs":  {src: `func f() { x := 0; _ = func() { x = 1 }; use(x) }`, list: []string{"x := 0"}},
		"a place that never runs": {src: `func f() { x := 0; return; use(x) }`, hidden: true},
		"dead code before":        {src: `func f() { x := 0; for cond() { break; x = 1 }; use(x) }`, list: []string{"x := 0"}},
		"write after an inner closure": {src: `func f() { x := 0; h := func() { x = 1; g(func() { use(x) }) }; h(); x = 2 }; func g(func()) {}`,
			list: []string{"x = 1", "x = 2"}},
	})
	_, got := defsOf(t, `func f(l []int) { x := 0; for x, x = range l { use(x) } }`)
	require.Len(t, got.List, 1)
	assert.Equal(t, 1, got.List[0].Index, "the element is stored after the key")
}

// A closure stops where it calls or waits: what the others write by then, it
// reads next.
func TestReachingDefinitions_Interrupted(t *testing.T) {
	const calls = `; func call(...any) {}`
	checkDefs(t, map[string]defsCase{
		"a closure called by a second name": {src: `func f() { x := 0; var h, g func(bool); h = func(b bool) { x = 1; if b { g(false); use(x) }; x = 2 }; g = h; h(true) }`,
			list: []string{"x = 1"}, hidden: true},
		"an iterator, the loop writes": {src: `func f() { x := 0; iter := func(yield func(int) bool) { x = 1; yield(0); use(x) }; for range iter { x = 2 } }`,
			list: []string{"x = 1"}, hidden: true},
		"two goroutines in turn": {src: `func f() { x := 0; c := make(chan int); go func() { x = 1; c <- 1; <-c; use(x) }(); <-c; x = 2; c <- 1 }`,
			list: []string{"x = 1"}, hidden: true},
		"a call in the statement of the place": {src: `func f() { x := 0; go func() { x = 1; use(x, func() int { call(); return 1 }(), 2) }(); x = 2 }` + calls,
			list: []string{"x = 1"}, hidden: true},
		"nothing between":                {src: `func f() { x := 0; go func() { x = 1; y := int64(x); _ = y; use(x) }(); x = 2 }`, list: []string{"x = 1"}},
		"no other write":                 {src: `func f() { x := 0; x = 3; go func() { x = 1; call(); use(x) }() }` + calls, list: []string{"x = 1"}},
		"a deferred call runs later":     {src: `func f() { x := 0; go func() { x = 1; defer call(); use(x) }(); x = 2 }` + calls, list: []string{"x = 1"}},
		"a variable of the closure":      {src: `func f() { go func() { x := 0; x = 1; call(); use(x) }() }` + calls, list: []string{"x = 1"}},
		"a call outside of any closure":  {src: `func f() { x := 0; x = 1; call(); use(x); x = 2 }` + calls, list: []string{"x = 1"}},
		"a range over a channel between": {src: `func f(c chan int) { x := 0; go func() { x = 1; for range c {}; use(x) }(); x = 2 }`, list: []string{"x = 1"}, hidden: true},
	})
}

// The left side of a range is evaluated at each turn, that of a case of a
// select after the channels of all the cases.
func TestReachingDefinitions_LeftSide(t *testing.T) {
	checkDefs(t, map[string]defsCase{
		"key of a range":                  {src: `func f(l, m []int) { x := 0; for m[use(x)] = range l { x = 1 } }`, list: []string{"x := 0", "x = 1"}},
		"element of a range":              {src: `func f(l, m []int) { x := 0; for _, m[use(x)] = range l { x = 1 } }`, list: []string{"x := 0", "x = 1"}},
		"before the range stores":         {src: `func f(l, m []int) { x := 0; for x, m[use(x)] = range l { x = 1 } }`, list: []string{"x := 0", "x = 1"}},
		"range of a closure that writes":  {src: `func f(m []int) { x := 0; for m[use(x)] = range func() []int { x = 1; return m }() {} }`, list: []string{"x := 0", "x = 1"}, hidden: true},
		"case of a select":                {src: `func f(c chan int, m []int) { x := 0; select { case m[use(x)] = <-func() chan int { x = 1; return c }(): } }`, list: []string{"x := 0", "x = 1"}, hidden: true},
		"channel of a later case":         {src: `func f(c chan int, m []int) { x := 0; select { case m[use(x)] = <-c: case <-func() chan int { x = 1; return nil }(): } }`, list: []string{"x := 0", "x = 1"}, hidden: true},
		"case of a select, no write":      {src: `func f(c chan int, m []int) { x := 0; select { case m[use(x)] = <-c: x = 1 } }`, list: []string{"x := 0"}},
		"a call further in the statement": {src: `func f(m []int) { x := 0; m[use(x)] = func() int { x = 1; return 1 }() }`, list: []string{"x := 0", "x = 1"}, hidden: true},
		"an argument of the same call":    {src: `func f(m []int) { x := 0; use(x, func() { x = 1 }) }`, list: []string{"x := 0"}},
		"the other side of a condition":   {src: `func f(p *int) { x := 0; _ = use(x) == 0 && func() bool { x = 1; return true }() }`, list: []string{"x := 0"}},
	})
}

// A place nothing runs holds nothing.
func TestReachingDefinitions_NeverRuns(t *testing.T) {
	checkDefs(t, map[string]defsCase{
		"after a return":        {src: `func f() { return; x := 1; use(x) }`, list: []string{"x := 1"}, hidden: true},
		"a closure after one":   {src: `func f() { x := 1; return; func() { x = 2; use(x) }() }`, list: []string{"x = 2"}, hidden: true},
		"a closure thrown away": {src: `func f() { x := 1; _ = func() { use(x) } }`, list: []string{"x := 1"}, hidden: true},
	})
}

func TestReachingDefinitions_Value(t *testing.T) {
	value := func(src string) []string {
		_, got := defsOf(t, src)
		var texts []string
		for _, def := range got.List {
			if v := def.Value(); v != nil {
				texts = append(texts, types.ExprString(v))
			} else {
				texts = append(texts, "-")
			}
		}
		return texts
	}
	assert.Equal(t, []string{"2"}, value(`func f() { a, x := 1, 2; _ = a; use(x) }`))
	assert.Equal(t, []string{"-"}, value(`func two() (int, int) { return 1, 2 }; func f() { a, x := two(); _ = a; use(x) }`))
	assert.Equal(t, []string{"0", "-", "-"}, value(`func f() { x := 0; x++; x += 2; use(x) }`))
	assert.Equal(t, []string{"-"}, value(`func f() { var x int; use(x) }`))
	assert.Equal(t, []string{"-"}, value(`func f(l []int) { for x := range l { use(x) } }`))
}

func TestReachingDefinitions_Sole(t *testing.T) {
	sole := func(src string) string {
		_, got := defsOf(t, src)
		if value := got.Sole(); value != nil {
			return types.ExprString(value)
		}
		return ""
	}
	assert.Equal(t, "1", sole(`func f() { x := 0; x = 1; use(x) }`))
	assert.Empty(t, sole(`func f() { x := 0; if cond() { x = 1 }; use(x) }`))
	assert.Empty(t, sole(`func f(x int) { if cond() { x = 1 }; use(x) }`))
	assert.Empty(t, sole(`func f() { x := 0; p := &x; *p = 1; use(x) }`))
	assert.Empty(t, sole(`func f() { x := 0; for cond() { use(x); x = 1 } }`))
}

// The first result of a call is what a rule follows a value to; a later result,
// an element of a range and what += adds are something else.
func TestReachingDefinitions_Origins(t *testing.T) {
	origins := func(src string) []string {
		_, got := defsOf(t, "func two() (int, int) { return 1, 2 }\n"+src)
		texts := []string{}
		for _, origin := range got.Origins() {
			texts = append(texts, types.ExprString(origin))
		}
		return texts
	}
	assert.Equal(t, []string{"two()"}, origins(`func f() { x, y := two(); _ = y; use(x) }`))
	assert.Empty(t, origins(`func f() { y, x := two(); _ = y; use(x) }`))
	assert.Equal(t, []string{"2"}, origins(`func f() { y, x := 1, 2; _ = y; use(x) }`))
	assert.Equal(t, []string{"1"}, origins(`func f() { x := 1; x += 2; use(x) }`))
	assert.Equal(t, []string{"1", "two()"}, origins(`func f() { x := 1; if cond() { x, _ = two() }; use(x) }`))
	assert.Empty(t, origins(`func f(l []int) { for x := range l { use(x) } }`))
	assert.Empty(t, origins(`func f() { var x int; use(x) }`))
}

// Answers asks once for each place a variable is read, however many branches lead
// to it, and ends where two variables hold each other.
func TestAnswers(t *testing.T) {
	src := "package p\nfunc cond() bool { return false }\nfunc f() int {\n x0 := 1\n"
	const steps = 40
	for i := 1; i <= steps; i++ {
		src += fmt.Sprintf(" x%d := x%d\n if cond() { x%d = x%d }\n", i, i-1, i, i-1)
	}
	src += fmt.Sprintf(" a, b := 1, 2\n for cond() { a, b = b, a }\n return x%d + a\n}\n", steps)
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "case.go", src, parser.SkipObjectResolution)
	require.NoError(t, err)
	info := &types.Info{Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}}
	_, err = new(types.Config).Check("p", fset, []*ast.File{file}, info)
	require.NoError(t, err)
	fn, ok := file.Decls[1].(*ast.FuncDecl)
	require.True(t, ok)

	asked := 0
	var number func(*ast.Ident) bool
	number = Answers(VarsOf{Info: info, Fn: fn}, func(defs Definitions) bool {
		asked++
		return defs.Always(func(def Definition) bool {
			ident, ok := def.Value().(*ast.Ident)
			return !ok || number(ident)
		})
	})
	ret, ok := fn.Body.List[len(fn.Body.List)-1].(*ast.ReturnStmt)
	require.True(t, ok)
	sum, ok := ret.Results[0].(*ast.BinaryExpr)
	require.True(t, ok)
	x, ok := sum.X.(*ast.Ident)
	require.True(t, ok)
	a, ok := sum.Y.(*ast.Ident)
	require.True(t, ok)
	assert.True(t, number(x))
	assert.Equal(t, 2*steps+1, asked)
	assert.False(t, number(a), "each holds the other")
}

func TestReachingDefinitions_Always(t *testing.T) {
	small := func(src string) bool {
		_, got := defsOf(t, src)
		return got.Always(func(def Definition) bool { return def.Value() != nil && len(types.ExprString(def.Value())) == 1 })
	}
	assert.True(t, small(`func f() { x := 10; x = 1; if cond() { x = 2 }; use(x) }`))
	assert.False(t, small(`func f() { x := 1; if cond() { x = 20 }; use(x) }`))
	assert.False(t, small(`func f(x int) { if cond() { x = 1 }; use(x) }`), "the parameter may be anything")
	assert.False(t, small(`func f(x int) { use(x) }`), "nothing written is no proof")
	assert.False(t, small(`func f() { x := 1; p := &x; *p = 20; use(x) }`), "written out of sight")
}

func TestReachingDefinitions_Before(t *testing.T) {
	_, got := defsOf(t, `func f() { x := 0; if cond() { x = 1 }; for cond() { use(x); x = 2 } }`)
	require.Len(t, got.List, 3)
	at := &ast.Ident{NamePos: got.List[2].Node.Pos()}
	assert.Equal(t, []Definition{got.List[1], got.List[0]}, got.Before(at))
}

// VarsOf answers for the variable a name reads, and for no other name.
func TestVarsOf(t *testing.T) {
	src := "package p\nconst c = 1\nfunc f() int { x := 2; return x + c }"
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "case.go", src, parser.SkipObjectResolution)
	require.NoError(t, err)
	info := &types.Info{Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}}
	_, err = new(types.Config).Check("p", fset, []*ast.File{file}, info)
	require.NoError(t, err)
	fn := file.Decls[1].(*ast.FuncDecl)
	sum := fn.Body.List[1].(*ast.ReturnStmt).Results[0].(*ast.BinaryExpr)
	x, c := sum.X.(*ast.Ident), sum.Y.(*ast.Ident)

	assert.Equal(t, "2", types.ExprString(VarsOf{Info: info, Fn: fn}.Of(x).Sole()))
	assert.Equal(t, Definitions{}, VarsOf{Info: info, Fn: fn}.Of(c), "a constant is no variable")
	assert.Equal(t, Definitions{}, VarsOf{Fn: fn}.Of(x), "no types")
}

// A rule that has only the body of a function gets what is written there.
func TestReachingDefinitions_Body(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "case.go", `package p
func f(a int) (c int) {
	b := 1
	c = 2
	defer use(a, b, c)
	return 3
}
func use(...int) int { return 0 }`, 0)
	require.NoError(t, err)
	info := &types.Info{Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}}
	_, err = new(types.Config).Check("p", fset, []*ast.File{file}, info)
	require.NoError(t, err)
	fn, ok := file.Decls[0].(*ast.FuncDecl)
	require.True(t, ok)
	stmt, ok := fn.Body.List[2].(*ast.DeferStmt)
	require.True(t, ok)
	call := stmt.Call
	ask := func(arg int) Definitions {
		ident, ok := call.Args[arg].(*ast.Ident)
		require.True(t, ok)
		return ReachingDefinitionsOf(info, fn.Body, ident)
	}
	param := ask(0)
	assert.True(t, param.Entry)
	assert.False(t, param.Complete)
	assert.Empty(t, param.List)
	assert.NotNil(t, ask(1).Sole())
	result := ask(2)
	assert.Len(t, result.List, 1)
	assert.False(t, result.Complete, "declared outside of the body")
}

// The walk is linear in the size of the function.
func TestReachingDefinitions_LongFunction(t *testing.T) {
	const n = 20000
	for name, src := range map[string]string{
		"straight": `func f() { x := 0; ` + strings.Repeat("x = 1; ", n) + `use(x) }`,
		"branches": `func f() { x := 0; ` + strings.Repeat("if cond() { x = 1 }; ", n) + `use(x) }`,
		"closures": `func f() { x := 0; ` + strings.Repeat("func() { x = 1 }(); ", n) + `use(x) }`,
		"defers":   `func f() { x := 0; ` + strings.Repeat("defer func() { x = 1 }(); ", n) + `use(x) }`,
		"inside":   `func f() { x := 0; h := func() { use(x) }; ` + strings.Repeat("x = 1; ", n) + `h() }`,
	} {
		start := time.Now()
		_, got := defsOf(t, src)
		assert.NotEmpty(t, got.List, name)
		assert.Less(t, time.Since(start), 10*time.Second, name)
	}
}
