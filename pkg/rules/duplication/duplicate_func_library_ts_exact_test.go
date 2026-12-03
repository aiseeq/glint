package duplication

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tsCopyCase is a library function and a function of a project: copy is set
// when the second is a copy of the first.
type tsCopyCase struct {
	lib, own string
	copy     bool
}

func runTSCopyCases(t *testing.T, message string, cases map[string]tsCopyCase) {
	t.Helper()
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			violations := tsLibraryFilesFindings(t, map[string]string{"index.ts": tc.lib, "package.json": `{"name":"@owner/lib"}`}, "frontend/payprov.ts", "backend", tc.own)
			if tc.copy {
				require.NotEmpty(t, violations)
				assert.Contains(t, violations[0].Message, message)
				return
			}
			assert.Empty(t, violations)
		})
	}
}

// tsCallbackCase holds the two callbacks in functions that agree otherwise.
func tsCallbackCase(lib, own string, isCopy bool) tsCopyCase {
	function := func(head, callback string) string {
		return head + "(list: Row[], c: Conf) {\n  const r = " + callback + "\n  return list.map(r).filter(Boolean).slice(0, c.max)\n}\n"
	}
	return tsCopyCase{function("export function projectRows", lib), function("function payprovRows", own), isCopy}
}

// The annotation of a parameter ends before its default value, which a copy
// keeps.
func TestDuplicateFuncOfLibraryTypeScriptTypedDefaults(t *testing.T) {
	runTSCopyCases(t, " duplicates function ", map[string]tsCopyCase{
		"number":              tsCallbackCase("(x, n: number = 10) => x.at(n)", "(x, n: number = 20) => x.at(n)", false),
		"call":                tsCallbackCase("(x, n: number = now()) => x.at(n)", "(x, n: number = later()) => x.at(n)", false),
		"none in the library": tsCallbackCase("(x, n: number) => x.at(n)", "(x, n: number = 20) => x.at(n)", false),
		"none in the copy":    tsCallbackCase("(x, n: number = 20) => x.at(n)", "(x, n: number) => x.at(n)", false),
		"string":              tsCallbackCase("(x, n: string = 'asc') => x.at(n)", "(x, n: string = 'desc') => x.at(n)", false),
		"object":              tsCallbackCase("(x, n: Opt = { deep: true }) => x.at(n)", "(x, n: Opt = { deep: false }) => x.at(n)", false),
		"name":                tsCallbackCase("(x, f: (a: T) => U = keep) => f(x)", "(x, f: (a: T) => U = drop) => f(x)", false),
		"pattern":             tsCallbackCase("({ a }: Opt = { a: 1 }) => a", "({ a }: Opt = { a: 2 }) => a", false),
		"array pattern":       tsCallbackCase("([a, b]: Pair = [1, 2]) => a", "([a, b]: Pair = [1, 3]) => a", false),
		"conditional":         tsCallbackCase("(a: N = c.on ? 1 : 2) => a", "(a: N = c.on ? 1 : 3) => a", false),
		"after a comparison":  tsCallbackCase("(a = c.n() < 1, b: T = 5) => a", "(a = c.n() < 1, b: T = 6) => a", false),
		"arrow":               tsCallbackCase("(f: F = (z: T) => z.a()) => f", "(f: F = (z: T) => z.b()) => f", false),
		"property":            tsCallbackCase("(x, n: N = c.low) => x.at(n)", "(x, n: N = c.high) => x.at(n)", false),
		"same":                tsCallbackCase("(x, n: number = 10) => x.at(n)", "(v, m: number = 10) => v.at(m)", true),
		"same, not annotated": tsCallbackCase("(x, n = 10) => x.at(n)", "(x, n: number = 10) => x.at(n)", true),
		"after a generic":     tsCallbackCase("(x, n: Map<string, number> = low) => x.at(n)", "(x, n: Map<string, number> = high) => x.at(n)", false),
		"function body": {
			"export function projectSend(list: L, c: C) {\n  const go = (x: T, retries: number = 3): void => { c.send(x, retries) }\n  list.forEach(go)\n  return list.length\n}\n",
			"function payprovSend(list: L, c: C) {\n  const go = (x: T, retries: number = 5): void => { c.send(x, retries) }\n  list.forEach(go)\n  return list.length\n}\n", false,
		},
		"method": {
			"export function projectSend(list: L, c: C) {\n  const o = { go(x: T, retries: number = first) { c.send(x, retries) } }\n  list.forEach(o.go)\n  return list.length\n}\n",
			"function payprovSend(list: L, c: C) {\n  const o = { go(x: T, retries: number = second) { c.send(x, retries) } }\n  list.forEach(o.go)\n  return list.length\n}\n", false,
		},
	})
}

// What an annotation may say, which the code without it does not.
func TestDuplicateFuncOfLibraryTypeScriptAnnotations(t *testing.T) {
	cases := make(map[string]tsCopyCase)
	for _, callback := range []string{
		"(x: T): string => x.name()",
		"(x: A | B | null): string | undefined => x.name()",
		"(x: | A & B): T => x.name()",
		"(x: (a: number, b: string) => void): (() => string) => x.name()",
		"(x: (a?: number) => void): T => x.name()",
		"(x: ({ a }: O) => void): T => x.name()",
		"(x: (...a: T[]) => void): T => x.name()",
		"(x: (a) => void): T => x.name()",
		"(x: (a, b) => void): T => x.name()",
		"(x: <U>(a: U) => U): T => x.name()",
		"(x: new (a: T) => U): T => x.name()",
		"(x: { a: number, b: string }): { c: string } => x.name()",
		"(x: Map<string, number>): Map<string, Array<string>> => x.name()",
		"(x: Map<string, Map<string, Set<T>>>): T => x.name()",
		"<T,>(x: T): x is U => x.name()",
		"<T extends Array<U>, const K = string>(x: T): asserts x is U => x.name()",
		"(x: T): asserts x => x.name()",
		"(x: readonly T[]): [C, D] => x.name()",
		"(x: keyof T & { a: U }): void => x.name()",
		"(x: abstract new () => T): void => x.name()",
		"(x: A extends (infer U)[] ? U : D): E => x.name()",
		"(x: A extends B ? C : D): E => x.name()",
		"(x: keyof typeof c): T['a'] => x.name()",
		"(x: ns.Type<T> | `a${string}`): T => x.name()",
		"(x: -1 | 2 | 'a' | true): void => x.name()",
		"(x: import('a').T): unique symbol => x.name()",
		"(x?: T) => x.name()",
		"(x: {\n    a: number\n  }) => x.name()",
	} {
		cases[callback] = tsCallbackCase("(x) => x.name()", callback, true)
	}
	withStatements := func(head, first string) string {
		return head + "(a: string) {\n  " + first + "\n  m.set(a, 'x')\n  m.set('b', a)\n  return m.get(a)\n}\n"
	}
	for _, first := range []string{
		"const m: Map<string, string> = new Map()",
		"const m: {\n    a: string\n  } = new Map()",
		"const m:\n    Store<{ a: string, b: T }> = new Map()",
	} {
		cases[first] = tsCopyCase{withStatements("export function projectPut", "const m = new Map()"), withStatements("function payprovPut", first), true}
	}
	for _, first := range []string{"let m: T;", "let m!: T[];"} {
		cases[first] = tsCopyCase{withStatements("export function projectPut", "let m;"), withStatements("function payprovPut", first), true}
	}
	loop := func(head, catch, each string) string {
		return head + "(list: L, log: Log) {\n  try {\n    for (" + each + " of list) log.put(x.name(), 1)\n  } catch (" + catch + ") {\n    log.fail(e, 'list', 2)\n  }\n  return log.done()\n}\n"
	}
	cases["catch"] = tsCopyCase{loop("export function projectLog", "e", "const x"), loop("function payprovLog", "e: unknown", "const x"), true}
	method := func(head, signature string) string {
		return head + "(list: L, log: Log) {\n  const o = { " + signature + " { return log.put(x, 1).trim() } }\n  return list.map(o.put).slice(0, 3)\n}\n"
	}
	for _, signature := range []string{"put(x: T): U", "put<K, V>(x: K): Map<K, V>", "put(x: T): { a: U }", "put(x?: T): asserts x is U"} {
		cases[signature] = tsCopyCase{method("export function projectPut", "put(x)"), method("function payprovPut", signature), true}
	}
	fn := func(head, signature string) string {
		return head + "(list: L, log: Log) {\n  const put = " + signature + " { return log.put(x, 1).trim() }\n  return list.map(put).slice(0, 3)\n}\n"
	}
	cases["function"] = tsCopyCase{fn("export function projectPut", "function (x)"), fn("function payprovPut", "function <T>(x: T): U"), true}
	runTSCopyCases(t, " duplicates function ", cases)
}

// A colon that annotates nothing parts values, which two functions may have
// apart.
func TestTSAnnotationsLeaveValues(t *testing.T) {
	for _, source := range []string{
		"c.on() ? (1) : y => y.f()",
		"c.on() ? f(2) : (1) ? (3) : y => y.f()",
		"c.a() ? c.b() ? (1) : (2) : z => z",
		"c.on() ? f<A, B>(1) + (2) : y => y.f()",
		"c.on() ? f<A, Set<B>>(1) + (2) : y => y.f()",
		"f({ let: a, b: 1 })",
		"{ a: 1, f: y => y }",
		"c.f(a, c ? (1) : b)",
		"c.on() ? f(1) : g\n  { 5 }",
		"[c.on() ? (1) : 2, y => y.b()]",
		"(a = c.n() < 1, b = 2) => a",
		"(a) => a > b",
		"new Cls(a)",
		"x ? a : b",
		"{ if: (1), b: y => y }",
		"switch (c.k()) { case (1): return y => y }",
		"switch (c.k()) { case f(1): y => y }",
		"switch (c.k()) { case c.f(1): { g(2) } }",
		"for (const x of xs) f(x)",
		"let x = 1, y = 2",
		"let { a: b } = c",
	} {
		lines := strings.Split("function payprovUse(c, f, g) {\n  "+source+"\n}", "\n")
		plain := tsTokens(lines)
		assert.Len(t, parseTSSource(lines).toks, len(plain), source)
	}
	for source, want := range map[string]string{
		"const x: T<U>= 5":                        "const x : T < U >= 5",
		"c.on() ? (x): x is T => x : y => y":      "c . on ( ) ? ( x ) : x is T => x : y => y",
		"let x: ":                                 "let x :",
		"let x: [a":                               "let x : [ a",
		"let x: (A)[] = f":                        "let x = f",
		"let f: (...a: T[]) => void = g":          "let f = g",
		"let x: A extends B<infer U> ? U : C = 1": "let x = 1",
		"=> f(a: T":                               "=> f ( a : T",
		"let x: T.":                               "let x : T .",
		"let x: T.5":                              "let x : T .5",
		"let x: Map<A, B":                         "let x : Map < A , B",
		"let x: A |":                              "let x : A |",
		"let x: - y":                              "let x : - y",
		"let x: return = 1":                       "let x : return = 1",
		"let x: return y":                         "let x : return y",
		"let x: /a/ = 1":                          "let x : /a/ = 1",
		"let x: A extends B ? C = 1":              "let x : A extends B ? C = 1",
		"let x: T f(1)":                           "let x : T f ( 1 )",
		"let x: T[0] = 1":                         "let x = 1",
		"let x: T\n[0].f()":                       "let x [ 0 ] . f ( )",
		"let x: T\nf(1)":                          "let x f ( 1 )",
		"let x":                                   "let x",
		"let":                                     "let",
		"const f = (a: T, b) => a":                "const f = ( a , b ) => a",
		"var x: T = 1":                            "var x = 1",
		"let a: T, b = 1":                         "let a , b = 1",
		"for (const x: T of xs) f(x)":             "for ( const x of xs ) f ( x )",
		"<T>(x) => x":                             "( x ) => x",
		"<T % 2>(a) => b":                         "< T % 2 > ( a ) => b",
		"(a?, b) => b":                            "( a , b ) => b",
		"(readonly: T) => readonly":               "( readonly ) => readonly",
		"f({ [k](x: T) { b }, 'a b'(y: T) { b } })":              "f ( { [ k ] ( x ) { b } , 'a b' ( y ) { b } } )",
		"f(function* (x: T) { b })":                              "f ( function * ( x ) { b } )",
		"c ? { m(x): T { b } } : 1":                              "c ? { m ( x ) { b } } : 1",
		"c ? f((x): T => x) : 1":                                 "c ? f ( ( x ) => x ) : 1",
		"c ? 1 : 2; f = (x): T => x":                             "c ? 1 : 2 ; f = ( x ) => x",
		"[c ? 1 : 2, <A, B>(x): T => x]":                         "[ c ? 1 : 2 , ( x ) => x ]",
		"(x: T, ...y: Map<A, B>[]) => x":                         "( x , ... y ) => x",
		"(x: ns.Type<T>): `a${string}` => x":                     "( x ) => x",
		"f(":                                                     "f (",
		"(x: unique symbol, y: new () => T, z: typeof a.b) => x": "( x , y , z ) => x",
		"f<T,>(a): b => c":                                       "f ( a ) => c",
		"({ a: b }: T) => b":                                     "( { a : b } ) => b",
		"(a?: T, b?) => b":                                       "( a , b ) => b",
		"class A { constructor(private a: T, readonly b?: U) { f() } }": "class A { constructor ( private a , readonly b ) { f ( ) } }",
		"(...a: T[]) => a":                           "( ... a ) => a",
		"(a: T % 2, b: U) => a":                      "( a : T % 2 , b ) => a",
		"a(x): T\n{ b }":                             "a ( x ) : T { b }",
		"o.a(x: T) { b }":                            "o . a ( x : T ) { b }",
		"new A(x: T) { b }":                          "new A ( x : T ) { b }",
		"if (x) { b }":                               "if ( x ) { b }",
		"c ? a : 1, f = (x): T => x":                 "c ? a : 1 , f = ( x ) => x",
		"const a = c ? 1 : 2\nconst f = (x): T => x": "const a = c ? 1 : 2 const f = ( x ) => x",
	} {
		var got []string
		for _, tok := range parseTSSource(strings.Split(source, "\n")).toks {
			got = append(got, tok.text)
		}
		assert.Equal(t, want, strings.Join(got, " "), source)
	}
}

// An object with functions of its own is not all of a library function.
func TestDuplicateFuncOfLibraryTypeScriptObjectShare(t *testing.T) {
	runTSCopyCases(t, " is a near copy ", map[string]tsCopyCase{"own member": {tsStoreLibrary, tsStoreCopy, true}})
}

// Of two library functions that do the same a finding names the first.
func TestDuplicateFuncOfLibraryTypeScriptShortFirst(t *testing.T) {
	runTSCopyCases(t, "function projectDay of library", map[string]tsCopyCase{"two": {
		"export function projectDay(a: T) { return a.trim(1).at(2) }\nexport function projectKey(a: T) { return a.trim(1).at(2) }\n",
		"function payprovDay(a: T) { return a.trim(1).at(2) }", true,
	}})
}

// The defaults of the parameters of a callback are all that a near copy is
// held to of them, and an assignment in parentheses is no parameter.
func TestDuplicateFuncOfLibraryTypeScriptCallbackParameters(t *testing.T) {
	runTSCopyCases(t, "function projectRows of library", map[string]tsCopyCase{
		"rest":       tsCallbackCase("(x) => x.at(1)", "(...x) => x.at(1)", true),
		"assignment": tsCallbackCase("(z = c.lo)", "(z = c.hi)", true),
	})
}

// The annotation that takes several lines does not move the functions after
// it, nor the line a finding names.
func TestTSAnnotationsKeepFunctions(t *testing.T) {
	src := parseTSSource(strings.Split("const a: {\n  b: (c: T) => {\n d: U }\n} = f\nexport function payprovSum(a: T, b: U): { c: T } {\n  return a + b\n}\n", "\n"))
	require.Len(t, src.funcs, 1)
	f := src.funcs[0]
	assert.Equal(t, "payprovSum", f.name)
	assert.Equal(t, 5, f.line)
	assert.True(t, f.exported)
	assert.Equal(t, "(", src.text(f.paramsOpen))
	assert.Equal(t, "return", src.text(f.bodyOpen+1))
	assert.Equal(t, "}", src.text(f.bodyClose))
	assert.Equal(t, f.bodyClose, src.match[f.bodyOpen])
	assert.Equal(t, src.toks[0].line, src.toks[3].line, "const a = f")
	assert.Equal(t, 1, src.toks[f.bodyOpen+1].line-src.toks[f.bodyOpen].line)

	// the body the scan finds is a part of the result type
	assert.Empty(t, parseTSSource([]string{"function payprovCheck(x): x is { a: T } { return x }"}).funcs)
}

// A short function is a copy when it does the same, token for token; only the
// names of its parameters and variables and the annotations do not count.
func TestDuplicateFuncOfLibraryTypeScriptShortExact(t *testing.T) {
	date := "export function projectDate(date: Date): string {\n  return date.toISOString().slice(0, 10)\n}\n"
	cases := map[string]tsCopyCase{
		"other name":       {date, "function payprovDay(v: Date): string { return v.toISOString().slice(0, 10) }", true},
		"no annotations":   {date, "function payprovDay(v) { return v.toISOString().slice(0, 10) }", true},
		"semicolon":        {date, "function payprovDay(v: Date) {\n  return v.toISOString().slice(0, 10);\n}", true},
		"trailing comma":   {date, "function payprovDay(\n  v: Date,\n) { return v.toISOString().slice(0, 10,) }", true},
		"arrow":            {date, "const payprovDay = (v: Date): string => { return v.toISOString().slice(0, 10) }", true},
		"one parameter":    {date, "const payprovDay = v => { return v.toISOString().slice(0, 10) }", true},
		"method":           {date, "class P { day(v: Date) { return v.toISOString().slice(0, 10) } }", true},
		"callback":         {date, "payprovList.map((v: Date) => { return v.toISOString().slice(0, 10) })", true},
		"name in the file": {date, "const date = payprov()\nfunction day(date: Date) { return date.toISOString().slice(0, 10) }", true},
		"other method":     {date, "function payprovDay(v: Date) { return v.toUTCString().slice(0, 10) }", false},
		"other number":     {date, "function payprovDay(v: Date) { return v.toISOString().slice(0, 7) }", false},
		"optional chain":   {date, "function payprovDay(v?: Date) { return v?.toISOString().slice(0, 10) }", false},
		"extra parameter":  {date, "function payprovDay(v: Date, n: number) { return v.toISOString().slice(0, 10) }", false},
		"outer variable":   {date, "const now = payprov()\nfunction day() { return now.toISOString().slice(0, 10) }", false},
		"async":            {date, "async function payprovDay(v: Date) { return v.toISOString().slice(0, 10) }", false},
		"async arrow":      {date, "const payprovDay = async (v: Date) => { return v.toISOString().slice(0, 10) }", false},
		"async one name":   {date, "const payprovDay = async v => { return v.toISOString().slice(0, 10) }", false},
		"generator":        {date, "function* payprovDay(v: Date) { return v.toISOString().slice(0, 10) }", false},
		"method generator": {date, "class P { *day(v: Date) { return v.toISOString().slice(0, 10) } }", false},
		"accessor":         {date, "class P { set day(v: Date) { return v.toISOString().slice(0, 10) } }", false},
		"getter": {
			"export function projectNow() { return current().toISOString().slice(0, 10) }",
			"class P { get now() { return current().toISOString().slice(0, 10) } }", false,
		},
		"generic":           {date, "function payprovDay<T extends Day>(v: T) { return v.toISOString().slice(0, 10) }", true},
		"generic arrow":     {date, "const payprovDay = <T extends { a: Set<U> }, V extends Set<U>>(v: T): U => { return v.toISOString().slice(0, 10) }", true},
		"generic object":    {date, "const payprovDay = <T extends Map<{ id: U }, Set<U>>>(v: T) => { return v.toISOString().slice(0, 10) }", true},
		"generic async":     {date, "const payprovDay = async <T extends { id: string }>(v: T) => { return v.toISOString().slice(0, 10) }", false},
		"generic not read":  {date, "const payprovDay = async <T % 2>(v) => { return v.toISOString().slice(0, 10) }", false},
		"generics not read": {date, "const payprovDay = async <T % Set<U>>(v) => { return v.toISOString().slice(0, 10) }", false},
		"constructor":       {date, "class P { constructor(v: Date) { return v.toISOString().slice(0, 10) } }", false},
		"result not read":   {date, "const payprovDay = (v: Date): %T => { return v.toISOString().slice(0, 10) }", false},

		"two fields":      {"export function projectName(u: U) { return u.first.trim() + ' ' + u.last.trim() }", "function payprovPlace(p: P) { return p.city.trim() + ' ' + p.country.trim() }", false},
		"field":           {"export function projectName(u: U) { return u.name.trim().slice(0, 10) }", "function payprovPhone(u: U) { return u.phone.trim().slice(0, 10) }", false},
		"fields compared": {"export function projectDay(a: T, b: T) { return a.day === b.day && a.year === b.year && a.ok(b) }", "function payprovKey(a: T, b: T) { return a.key === b.key && a.kind === b.kind && a.ok(b) }", false},
		"size":            {"export function projectFull(a: S) { return a.size > 0 && a.ok(1, 2) }", "function payprovFull(a: S) { return a.length > 0 && a.ok(1, 2) }", false},
		"this field":      {"export function projectMark(v: V) { this.open = v.load(1).at(0)\n this.size = 0 }", "class P { mark(v: V) { this.seen = v.load(1).at(0)\n this.count = 0 } }", false},
		"private field":   {"export function projectMark(v: V) { v.a(this.b).c(1).d(2) }", "function payprovMark(b: V) { b.a(this.#b).c(1).d(2) }", false},
		"same fields":     {"export function projectName(u: U) { return u.first.trim() + ' ' + u.last.trim() }", "function payprovName(p: P) { return p.first.trim() + ' ' + p.last.trim() }", true},

		"order compared":   {"export function projectRank(a: T, b: T) { return a.rank() - b.rank() }", "payprovList.sort((a, b) => { return b.rank() - a.rank() })", false},
		"order of calls":   {"export function projectJoin(a: string, b: string) { return a.trim().concat(b.trim()) }", "function payprovJoin(a: string, b: string) { return b.trim().concat(a.trim()) }", false},
		"order declared":   {"export function projectRank(a: T, b: T) { return a.rank() - b.rank() }", "function payprovRank(b: T, a: T) { return a.rank() - b.rank() }", false},
		"order kept":       {"export function projectRank(a: T, b: T) { return a.rank() - b.rank() }", "payprovList.sort((x, y) => { return x.rank() - y.rank() })", true},
		"role":             {"export function projectDiff(a: D, b: D) { return a.diff(b, b.zone).at(0) }", "function payprovDiff(a: D, b: D) { return a.diff(b, a.zone).at(0) }", false},
		"rest":             {"export function projectJoin(a: S, b: S) { return a.trim().concat(b, 10) }", "function payprovJoin(a: S, ...b: S[]) { return a.trim().concat(b, 10) }", false},
		"default":          {"export function projectCut(s: string, n = 10) { return s.trim().slice(0, n) }", "function payprovCut(s: string, n = 20) { return s.trim().slice(0, n) }", false},
		"typed default":    {"export function projectCut(s: string, n: number = 10) { return s.trim().slice(0, n) }", "function payprovCut(s: string, n: number = 20) { return s.trim().slice(0, n) }", false},
		"same default":     {"export function projectCut(s: string, n = 10) { return s.trim().slice(0, n) }", "function payprovCut(v: string, m: number = 10) { return v.trim().slice(0, m) }", true},
		"name as default":  {"export function projectCut({ n = low }: O) { return n.trim().at(0) }", "function payprovCut({ n = high }: O) { return n.trim().at(0) }", false},
		"pattern key":      {"export function projectCut({ a: x }: T) { return x.trim().slice(0, 10) }", "function payprovCut({ b: x }: T) { return x.trim().slice(0, 10) }", false},
		"pattern name":     {"export function projectCut({ a }: T) { return a.trim().slice(0, 10) }", "function payprovCut({ b }: T) { return b.trim().slice(0, 10) }", false},
		"pattern renamed":  {"export function projectCut({ a }: T) { return a.trim().slice(0, 10) }", "function payprovCut({ a: v }: T) { return v.trim().slice(0, 10) }", true},
		"array pattern":    {"export function projectCut([a, b]: T) { return a.trim().concat(b, 10) }", "function payprovCut([x, y]: T) { return x.trim().concat(y, 10) }", true},
		"array swapped":    {"export function projectCut([a, b]: T) { return a.trim().concat(b, 10) }", "function payprovCut([b, a]: T) { return a.trim().concat(b, 10) }", false},
		"array hole":       {"export function projectCut([, b]: T) { return [b, 1,].concat(2) }", "function payprovCut([b]: T) { return [b, 1].concat(2) }", false},
		"elisions":         {"export function projectCut(b: T) { return [b, ,].concat(2, 3) }", "function payprovCut(b: T) { return [b,].concat(2, 3) }", false},
		"nested pattern":   {"export function projectCut({ a: { b = 1, ...c } }: T) { return c + b }", "function payprovCut({ a: { b: x = 1, ...y } }: T) { return y + x }", true},
		"computed pattern": {"export function projectCut({ [key()]: v }: T) { return v.at(0) }", "function payprovCut({ [key()]: w }: T) { return w.at(0) }", true},

		"constant of the module": {"const WIDTH = 3\nexport function projectCut(s: string) { return s.trim().slice(0, WIDTH) }", "const WIDTH = 5\nfunction payprovCut(s: string) { return s.trim().slice(0, WIDTH) }", false},
		"second constant":        {"const A = 1, WIDTH = 3\nexport function projectCut(s: string) { return s.trim().slice(0, WIDTH) }", "const A = 1, WIDTH = 5\nfunction payprovCut(s: string) { return s.trim().slice(0, WIDTH) }", false},
		"helper of the module":   {"function norm(s: string) { return s + 'y' }\nexport function projectLen(s: string) { return norm(s).trim().at(1).length }", "function norm(s: string) { return s + 'x' }\nfunction payprovLen(s: string) { return norm(s).trim().at(1).length }", false},
		"generator helper":       {"export function projectLen(s: string) { return norm(s).trim().at(1).length }", "function* norm(s: string) { yield s }\nfunction payprovLen(s: string) { return norm(s).trim().at(1).length }", false},
		"class of the module":    {"export function projectLen(s: string) { return new Norm(s).trim().at(1).length }", "class Norm { a() { return 1 } }\nfunction payprovLen(s: string) { return new Norm(s).trim().at(1).length }", false},
		"enum of the module":     {"export function projectLen(s: string) { return s.trim().at(Kind.Low) }", "enum Kind { Low = 3 }\nfunction payprovLen(s: string) { return s.trim().at(Kind.Low) }", false},
		"variable around":        {"export function projectSet(e: E) { setValue(e.target.value.trim().at(0)) }", "function Payprov() {\n  const [value, setValue] = useState('')\n  const change = (e: E) => { setValue(e.target.value.trim().at(0)) }\n}", false},
		"parameter around":       {"export function projectSet(e: E) { setValue(e.target.value.trim().at(0)) }", "function Payprov({ setValue }) {\n  const change = (e: E) => { setValue(e.target.value.trim().at(0)) }\n}", false},
		"parameter elsewhere":    {"export function projectSet(e: E) { setValue(e.target.value.trim().at(0)) }", "const other = setValue => setValue(1)\nconst change = (e: E) => { setValue(e.target.value.trim().at(0)) }", true},
		"own import":             {"import { norm } from './norm'\nexport function projectLen(s: string) { return norm(s).trim().at(1).length }", "import { norm } from './norm'\nfunction payprovLen(s: string) { return norm(s).trim().at(1).length }", false},
		"own alias import":       {"import { norm } from '@/norm'\nexport function projectLen(s: string) { return norm(s).trim().at(1).length }", "import { norm } from '@/norm'\nfunction payprovLen(s: string) { return norm(s).trim().at(1).length }", false},
		"package import":         {"import { norm } from 'fees'\nexport function projectLen(s: string) { return norm(s).trim().at(1).length }", "import { norm as tidy, trim } from 'fees'\nfunction payprovLen(s: string) { return tidy(s).trim().at(1).length }", true},
		"other package":          {"import { norm } from 'fees'\nexport function projectLen(s: string) { return norm(s).trim().at(1).length }", "import { norm } from 'rates'\nfunction payprovLen(s: string) { return norm(s).trim().at(1).length }", false},
		"default import":         {"import fees from 'fees'\nexport function projectLen(s: string) { return fees(s).trim().at(1).length }", "import { fees } from 'fees'\nfunction payprovLen(s: string) { return fees(s).trim().at(1).length }", false},
		"all of a package":       {"import * as fees from 'fees'\nexport function projectLen(s: string) { return fees.norm(s).trim().at(1) }", "import * as f from 'fees'\nfunction payprovLen(s: string) { return f.norm(s).trim().at(1) }", true},
		"required module":        {"import fees = require('fees')\nexport function projectLen(s: string) { return fees(s).trim().at(1).length }", "import fees = require('./fees')\nfunction payprovLen(s: string) { return fees(s).trim().at(1).length }", false},
		"cast":                   {"export function projectLen(s: any) { return (s as Text).trim().slice(1) }", "class Text { a() { return 1 } }\nfunction payprovLen(v: any) { return (v as Text).trim().slice(1) }", true},
		"key named as a name":    {"const name = 5\nexport function projectRow(v: V) { return { name: v.load(1).trim() } }", "const name = 6\nfunction payprovRow(x: V) { return { name: x.load(1).trim() } }", true},
		"shorthand":              {"export function projectRow(a: V, b: V) { return { a, b, c: a.load(b) } }", "function payprovRow(b: V, a: V) { return { b, a, c: b.load(a) } }", false},
		"yielded shorthand":      {"export function projectRow(a: V, b: V) { return wait(() => { yield { a } }, b) }", "function payprovRow(b: V, a: V) { return wait(() => { yield { b } }, a) }", false},
		"method key":             {"export function projectRow(a: V) { return { load() { return a.b() } } }", "function payprovRow(load: V) { return { load() { return load.b() } } }", true},
		"other method key":       {"export function projectRow(a: V) { return { load() { return a.b() } } }", "function payprovRow(save: V) { return { save() { return save.b() } } }", false},

		"local":              {"export function projectCut(s: string) { const v = s.trim()\n return v.slice(0, 10) }", "function payprovCut(t: string) {\n  const w: string = t.trim();\n  return w.slice(0, 10);\n}", true},
		"second local":       {"export function projectCut(s: S) { const v = s.a(), w = v.b()\n return w }", "function payprovCut(t: S) { const x = t.a(), y = x.b()\n return y }", true},
		"const of a block":   {"export function projectCut(s: S) { if (s) { const v = s }\n return v.b() }", "function payprovCut(t: S) { if (t) { const low = t }\n return low.b() }", false},
		"loop":               {"export function projectPut(m: M) { for (const v of m) { m.put(v, 1) } }", "function payprovPut(n: M) { for (const w of n) { n.put(w, 1) } }", true},
		"inner arrow":        {"export function projectPut(m: M) { return m.map(v => v.name).put(1) }", "function payprovPut(n: M) { return n.map(w => w.name).put(1) }", true},
		"inner shadow":       {"export function projectPut(m: M) { return m.map(v => v.a, v).b(2) }", "function payprovPut(m: M) { return m.map(w => w.a, w).b(2) }", false},
		"shadow of a name":   {"export function projectPut(m: M) { const f = v => v.a\n return f(m, v) }", "function payprovPut(m: M) { const f = w => w.a\n return f(m, w) }", false},
		"catch":              {"export function projectPut(m: M) { try { m.put() } catch (e) { throw e } }", "function payprovPut(n: M) { try { n.put() } catch (x: unknown) { throw x } }", true},
		"statements joined":  {"export function projectPut(m: M) { m.a(1)\n m.b(2)\n return m.c() }", "function payprovPut(m: M) { m.a(1); m.b(2); return m.c() }", true},
		"globals in a check": {lib: "export function projectPut(s: S) { if (low) { s.a(low) } }", own: "function payprovPut(s: S) { if (high) { s.a(high) } }"},
		"empty statement":    {"export function projectPut(m: M) { if (m.a(1))\n return m.b(2) }", "function payprovPut(m: M) { if (m.a(1));\n return m.b(2) }", false},
		"arrow this":         {"export function projectPut() { return this.a(1).b(2).c(3) }", "const payprovPut = () => { return this.a(1).b(2).c(3) }", false},
		"arrow arguments":    {"export function projectPut() { return put(arguments, 1).b(2) }", "const payprovPut = () => { return put(arguments, 1).b(2) }", false},

		"string":           {"export function projectKey(s: string) { return s.trim().split(',').join('-') }", "function payprovKey(s: string) { return s.trim().split(\",\").join(\"-\") }", true},
		"other string":     {"export function projectKey(s: string) { return s.trim().split(',').join('-') }", "function payprovKey(s: string) { return s.trim().split(';').join('-') }", false},
		"string or name":   {"export function projectKey(s: string) { return s.trim().split(at).join(1) }", "function payprovKey(s: string) { return s.trim().split('at').join(1) }", false},
		"regexp":           {"export function projectKey(s: string) { return s.replace(/a/g, '').trim() }", "function payprovKey(s: string) { return s.replace(/a/gi, '').trim() }", false},
		"operator":         {"export function projectSum(a: D, b: D) { return a.time() - b.time() }", "function payprovSum(a: D, b: D) { return a.time() + b.time() }", false},
		"template":         {"export function projectKey(a: K, b: K) { return put(`${a.x}-${b}\\${`, 1).at(2) }", "function payprovKey(c: K, d: K) { return put(`${c.x}-${d}\\${`, 1).at(2) }", true},
		"template swapped": {"export function projectKey(a: K, b: K) { return put(`${a}-${b}`, 1).at(2) }", "function payprovKey(b: K, a: K) { return put(`${a}-${b}`, 1).at(2) }", false},
		"template text":    {"export function projectKey(a: K, b: K) { return put(`${a}-${b}`, 1).at(2) }", "function payprovKey(a: K, b: K) { return put(`${a}:${b}`, 1).at(2) }", false},
		"template own":     {"export function projectKey(a: K) { return put(`${sep}-${a}`, 1).at(2) }", "const sep = 5\nfunction payprovKey(a: K) { return put(`${sep}-${a}`, 1).at(2) }", false},
		"template arrow":   {"export function projectKey(a: K) { return put(`${a.map(x => ({ v: x }))}`, 1).at(2) }", "function payprovKey(b: K) { return put(`${b.map(y => ({ v: y }))}`, 1).at(2) }", true},
		"template objects": {"export function projectKey(a: K) { return put(`${a.map(x => ({ v: x }))}`, 1).at(2) }", "function payprovKey(b: K) { return put(`${b.map(y => ({ w: y }))}`, 1).at(2) }", false},
		"markup": {
			"export function ProjectBox(box: T) { const n = box\n  return <Box size={n} />\n}",
			"function PayprovBox(box: T) { const n = box\n  return <Box size={n} />\n}", true,
		},
		"markup attribute": {
			"export function ProjectBox(box: T) { const n = box\n  return <Box n={n} />\n}",
			"function PayprovBox(box: T) { const m = box\n  return <Box m={m} />\n}", false,
		},
		"markup closed": {
			"export function ProjectBox(box: T) { const n = box\n  return <Box n={n}>\n  </Box>\n}",
			"function PayprovBox(box: T) { const m = box\n  return <Box m={m}>\n  </Box>\n}", false,
		},
		"name after an inner function": {"export function projectRow(a: T) { function f(b) { return b } return a.put(b) }", "function payprovRow(a: T) { function f(c) { return c } return a.put(b) }", true},
		"callback with arguments":      {"export function projectRow(a: T) { return a.map((b) => b.at(1, b)) }", "function payprovRow(a: T) { return a.map((c) => c.at(1, c)) }", true},
		"after a list":                 {"export function projectRow(a: T) { const b = [a]\n b.put(a, 1) }", "function payprovRow(a: T) { const b = [a]; b.put(a, 1); }", true},
		"after an object":              {"export function projectRow(a: T) { const b = { k: a }\n b.put(a, 1) }", "function payprovRow(a: T) { const b = { k: a }; b.put(a, 1); }", true},
		"loop on two lines":            {"export function projectRow(a: T) { for (const b of a.list())\n b.put(a, 1) }", "function payprovRow(a: T) { for (const b of a.list()) b.put(a, 1) }", true},
		"while on two lines":           {"export function projectRow(a: T) { while (a.ok(1))\n a.put(a, 1) }", "function payprovRow(a: T) { while (a.ok(1)) a.put(a, 1) }", true},
		"name after the block":         {"export function projectRow(a: T) { a.on(() => { let b = c }, c => 1) }", "function payprovRow(a: T) { a.on(() => { let b = d }, d => 1) }", false},
		"name on the next line":        {"export function projectRow(a: T) { const b = a.x\n f(b, 1), c = 2 }", "function payprovRow(a: T) { const b = a.x\n f(b, 1), d = 2 }", false},
		"name before a callback":       {"export function projectRow(a: T) { f(b)\n a.map(b => b.at(1)) }", "function payprovRow(a: T) { f(c)\n a.map(c => c.at(1)) }", false},
		"rest of a list":               {"export function projectRow(...[a, b]: T[]) { return a.load(b).trim().at(0) }", "function payprovRow(...[c, d]: T[]) { return c.load(d).trim().at(0) }", true},
		"var":                          {"export function projectRow(a: T) { var b = a.load(1)\n b.put(b, 2) }", "function payprovRow(a: T) { var c = a.load(1)\n c.put(c, 2) }", true},
		"let":                          {"export function projectRow(a: T) { let b = a.load(1)\n b.put(b, 2) }", "function payprovRow(a: T) { let c = a.load(1)\n c.put(c, 2) }", true},
		"markup attribute, field":      {"export function projectRow(n: T) { return <B n={n.a} x={1} /> }", "function payprovRow(m: T) { return <B m={m.a} x={1} /> }", false},
		"markup attribute, closed":     {"export function projectRow(n: T) { return <B n={n.a}>x</B>\n }", "function payprovRow(m: T) { return <B m={m.a}>x</B>\n }", false},
		"comma after a field":          {"export function projectRow(a: T) { a.put({ x: a.x, y: a.y }) }", "function payprovRow(b: T) { b.put({ x: b.x, y: b.y, }) }", true},
		"object in a template":         {"export function projectRow(a: T) { return a.put(`${f({ x: 1 }, a)}${a.y}`, 1, 2).trim() }", "function payprovRow(b: T) { return b.put(`${f({ x: 1 }, b)}${b.y}`, 1, 2).trim() }", true},
		"escaped hole":                 {"export function projectRow(a: T) { return a.put(`\\${a}`, 1, 2).trim().at() }", "function payprovRow(b: T) { return b.put(`\\${b}`, 1, 2).trim().at() }", false},
		"second key":                   {"export function projectRow(b: T) { return b.put({ x: 1, b: b.y }) }", "function payprovRow(c: T) { return c.put({ x: 1, c: c.y }) }", false},
		"second argument":              {"export function projectRow(a: T) { const b = a.x\n return a.put(1, b, a) }", "function payprovRow(a: T) { const c = a.x\n return a.put(1, c, a) }", true},
		"field with a default":         {"export function projectRow({ b = 1 }: T) { return b.load(1).trim() }", "function payprovRow({ c = 1 }: T) { return c.load(1).trim() }", false},
		"constant below":               {"export function projectRow(a: T) { return a.load(K).trim().at(0) }\nconst K = 5\n", "function payprovRow(a: T) { return a.load(K).trim().at(0) }\nconst K = 6\n", false},
		"name after a callback":        {"export function projectRow(a: T) { return a.map(b => b.x).f(b) }", "function payprovRow(a: T) { return a.map(c => c.x).f(b) }", true},
		"name after an arrow":          {"export function projectRow(a: T) { const f = b => b.x; return f(a, b) }", "function payprovRow(a: T) { const f = c => c.x; return f(a, b) }", true},
		"list":                         {"export function projectRow(a: T) { return a.put([a.x, a.y, 1]) }", "function payprovRow(b: T) { return b.put([b.x, b.y, 1,]) }", true},
		"optional property":            {"export function projectRow(a: T, b: T) { return a?.b(b).trim().at(0) }", "function payprovRow(a: T, c: T) { return a?.b(c).trim().at(0) }", true},
		"variable of a hole":           {"export function projectRow(a: T) { return `${m(b => b.x)}${a.y}`.trim().at(0, 1) }", "function payprovRow(c: T) { return `${m(d => d.x)}${c.y}`.trim().at(0, 1) }", true},
		"namespace of the module":      {"export function projectLen(s: string) { return s.trim().at(Kind.Low) }", "namespace Kind { export const Low = 3 }\nfunction payprovLen(s: string) { return s.trim().at(Kind.Low) }", false},
		"private field, long":          {"export function projectRow(a: T) { return this.#a.load(a.name).trim().at(0) }", "function payprovRow(b: T) { return this.#b.load(b.name).trim().at(0) }", false},
		"private field, same":          {"export function projectRow(a: T) { return this.#a.load(a.name).trim().at(0) }", "function payprovRow(b: T) { return this.#a.load(b.name).trim().at(0) }", true},
		"inner function":               {"export function projectRow(a: T) { function f() { return a.load(a) }\n return f }", "function payprovRow(b: T) { function g() { return b.load(b) }\n return g }", true},
		"operator on a line":           {"export function projectRow(a: T, k: K) { return a.put(k)\n  instanceof K && a.at(k) }", "function payprovRow(b: T, m: K) { return b.put(m) instanceof K && b.at(m) }", true},
		"in on a line":                 {"export function projectRow(a: T, k: K) { return a.put(k)\n  in K && a.at(k) }", "function payprovRow(b: T, m: K) { return b.put(m) in K && b.at(m) }", true},
		"else on a line":               {"export function projectRow(a: T) { if (a.ok) { a.put() }\n else { a.at() } }", "function payprovRow(a: T) { if (a.ok) { a.put() } else { a.at() } }", true},
		"short library, longer copy":   {"export function projectGuard(a: T, b: T) { return a.load(b).trim().at(0, 1) }", "function payprovGuard(a: T, b: T) { return a.load(b).trim().at(0, 1).put(b) }", false},
		"eleven tokens":                {"export function projectName(a: T) { return a.trim(1).at() }", "function payprovName(a: T) { return a.trim(1).at() }", false},
		"variables, no value":          {"export function projectRow(a: T) { let b, c = a.x\n b = c.y\n return f(b, c) }", "function payprovRow(a: T) { let d, e = a.x\n d = e.y\n return f(d, e) }", true},
		"variable, semicolon":          {"export function projectRow(a: T) { let b; b = a.x\n return f(b, a.y, 1) }", "function payprovRow(a: T) { let d; d = a.x\n return f(d, a.y, 1) }", true},
		"variable, line":               {"export function projectRow(a: T) { let b\n b = a.x\n return f(b, a.y, 1) }", "function payprovRow(a: T) { let d\n d = a.x\n return f(d, a.y, 1) }", true},
		"loop over keys":               {"export function projectPut(m: M) { for (const v in m) { m.put(v, 1) } }", "function payprovPut(n: M) { for (const w in n) { n.put(w, 1) } }", true},
		"name after a loop":            {"export function projectRow(a: T) { for (const b of a) { f(b) }\n b.put(1) }", "function payprovRow(a: T) { for (const c of a) { f(c) }\n b.put(1) }", true},
		"twelve tokens":                {"export function projectName(a: T) { return a.trim(1).at(2) }", "function payprovName(a: T) { return a.trim(1).at(2) }", true},
	}
	runTSCopyCases(t, " duplicates function ", cases)
}

const tsStoreLibrary = `export function makeProjectStore() {
  const values = new Map<string, string>()
  return {
    getItem: (key) => values.get(key) ?? null,
    setItem: (key, value) => { values.set(key, value) },
    removeItem: (key) => { values.delete(key) },
  }
}
`

const tsStoreCopy = `export const payprovStore = (() => {
  const data = new Map<string, string>()
  return {
    getItem: (key: string): string | null => data.get(key) ?? null,
    setItem: (key: string, value: string): void => { data.set(key, value) },
    removeItem: (key: string): void => { data.delete(key) },
    clear: (): void => { data.clear() },
  }
})()
`

// An object of functions is a copy when it holds the functions of a library
// object, each as it is, among functions of its own that write none of them
// over.
func TestDuplicateFuncOfLibraryTypeScriptObjectCopy(t *testing.T) {
	const clearItem = "    clear: (): void => { data.clear() },\n"
	with := func(member string) string { return strings.Replace(tsStoreCopy, clearItem, "    "+member+",\n", 1) }
	keys := strings.NewReplacer("getItem", "get", "setItem", "put", "removeItem", "del")
	methods := strings.NewReplacer("getItem: (key) => values.get(key) ?? null", "getItem(key) { return values.get(key) ?? null }", "setItem: (key, value) =>", "setItem(key, value)", "removeItem: (key) =>", "removeItem(key)")
	cases := map[string]tsCopyCase{
		"own member":     {tsStoreLibrary, tsStoreCopy, true},
		"typed methods":  {methods.Replace(tsStoreLibrary), "export const payprovStore = (() => {\n  const data = new Map<string, string>()\n  return {\n    getItem(key: string): string | null { return data.get(key) ?? null },\n    setItem(key: string, value: string): void { data.set(key, value) },\n    removeItem(key: string): void { data.delete(key) },\n" + clearItem + "  }\n})()\n", true},
		"same members":   {methods.Replace(tsStoreLibrary), "export const payprovStore = (() => {\n  const data = new Map<string, string>()\n  return {\n    getItem(key: string): string | null { return data.get(key) ?? null },\n    setItem(key: string, value: string): void { data.set(key, value) },\n    removeItem(key: string): void { data.delete(key) },\n  }\n})()\n", true},
		"renamed locals": {tsStoreLibrary, strings.ReplaceAll(strings.ReplaceAll(tsStoreCopy, "key", "k"), "value", "v"), true},
		"async arrow":    {strings.Replace(tsStoreLibrary, "getItem: (key)", "getItem: async (key)", 1), strings.Replace(tsStoreCopy, "getItem: (key", "getItem: async (key", 1), true},
		"one name":       {strings.Replace(tsStoreLibrary, "getItem: (key)", "getItem: key", 1), strings.Replace(tsStoreCopy, "getItem: (key: string): string | null", "getItem: key", 1), true},
		"getter":         {tsStoreLibrary, with("get size() { return data.size }"), true},
		"nested object":  {tsStoreLibrary, with("nested: { setItem: () => null }"), true},
		"named get":      {keys.Replace(tsStoreLibrary), keys.Replace(with("async(k) { return 1 }")), true},
		"generator":      {tsStoreLibrary, with("*all() { yield 1 }"), true},
		"setter":         {tsStoreLibrary, with("set size(v) { data.clear() }"), true},
		"template":       {tsStoreLibrary, with("label: () => `n${data.size}`"), true},
		"object before":  {strings.Replace(tsStoreLibrary, "  return {", "  const seed = { a: 1 }\n  return {", 1), strings.Replace(tsStoreCopy, "  return {", "  const seed = { a: 1 }\n  return {", 1), true},
		"type arguments": {tsStoreLibrary, with("old: new Map<string, string>()"), true},
		"string key":     {tsStoreLibrary, with("'clear-all': () => null"), true},
		"number key":     {tsStoreLibrary, with("5: () => null"), true},
		"generic":        {tsStoreLibrary, with("pick: <A, B>(k: A) => { data.clear() }"), true},

		"class of the file": {
			"class Store {}\n" + strings.Replace(tsStoreLibrary, "new Map", "new Store", 1),
			"class Store {}\n" + strings.Replace(tsStoreCopy, "new Map", "new Store", 1), false,
		},
		"longer member":       {strings.Replace(tsStoreLibrary, " ?? null", "", 1), tsStoreCopy, false},
		"spread":              {tsStoreLibrary, with("...payprovOver"), false},
		"computed":            {tsStoreLibrary, with("[payprovKey]: () => null"), false},
		"computed method":     {tsStoreLibrary, with("[payprovKey]() { return null }"), false},
		"escaped key":         {tsStoreLibrary, with(`'s\u0065tItem': () => null`), false},
		"same key":            {tsStoreLibrary, with("setItem: () => null"), false},
		"same string key":     {tsStoreLibrary, with("'setItem': () => null"), false},
		"same key, getter":    {tsStoreLibrary, with("get setItem() { return null }"), false},
		"same key, setter":    {tsStoreLibrary, with("set setItem(v) { data.clear() }"), false},
		"same key, async":     {tsStoreLibrary, with("async setItem() { return null }"), false},
		"same key, generator": {tsStoreLibrary, with("async *setItem() { return null }"), false},
		"same key, generic":   {tsStoreLibrary, with("setItem<A, B>(k: A) { return null }"), false},
		"same key, number":    {strings.Replace(tsStoreLibrary, "getItem", "1", 1), strings.Replace(with("1.0: () => null"), "getItem", "1", 1), false},
		"get, generic":        {keys.Replace(tsStoreLibrary), keys.Replace(with("get<T>(k) { return 1 }")), false},
		"set, generic":        {strings.NewReplacer("getItem", "get", "setItem", "set").Replace(tsStoreLibrary), strings.NewReplacer("getItem", "get", "setItem", "set").Replace(with("set<T>(k) { return 1 }")), false},
		"async, generic":      {strings.Replace(tsStoreLibrary, "getItem", "async", 1), strings.Replace(with("async<T>(k: T) { return 1 }"), "getItem", "async", 1), false},
		"get, strange type":   {keys.Replace(tsStoreLibrary), keys.Replace(with("get<T % 2>(k) { return 1 }")), false},

		"default of the function": {strings.Replace(tsStoreLibrary, "Store()", "Store(limit = 9)", 1), strings.Replace(tsStoreCopy, "(() =>", "((limit = 5) =>", 1), false},
		"default read":            {strings.Replace(strings.Replace(tsStoreLibrary, "Store()", "Store(seed = 1)", 1), "  return {", "  values.set('n', seed)\n  return {", 1), strings.Replace(strings.Replace(tsStoreCopy, "(() =>", "((seed = 2) =>", 1), "  return {", "  data.set('n', seed)\n  return {", 1), false},
		"default of a member":     {strings.Replace(tsStoreLibrary, "(key, value)", "(key, value: string = 'a')", 1), strings.Replace(tsStoreCopy, "value: string)", "value: string = 'b')", 1), false},
		"function async":          {tsStoreLibrary, strings.Replace(tsStoreCopy, "(() =>", "(async () =>", 1), false},
		"member async":            {tsStoreLibrary, strings.Replace(tsStoreCopy, "getItem: (", "getItem: async (", 1), false},
		"variables swapped": {
			strings.Replace(tsStoreLibrary, "  return {", "  const old = new Map<string, string>()\n  return {", 1),
			strings.Replace(strings.Replace(tsStoreCopy, "  return {", "  const old = new Map<string, string>()\n  return {", 1), "data.get(", "old.get(", 1), false,
		},
		"variables joined": {
			strings.Replace(strings.Replace(tsStoreLibrary, "  return {", "  const old = new Map<string, string>()\n  return {", 1), "values.get(", "old.get(", 1),
			strings.Replace(strings.Replace(tsStoreCopy, "  return {", "  const old = new Map<string, string>()\n  return {", 1), "old", "unused", 1), false,
		},
		"helper of the file": {
			strings.Replace(tsStoreLibrary, "values.set(key, value)", "values.set(norm(key), value)", 1),
			"function norm(s: string) { return s + 'x' }\n" + strings.Replace(tsStoreCopy, "data.set(key, value)", "data.set(norm(key), value)", 1), false,
		},
		"helper of the library": {
			"function norm(s: string) { return s + 'x' }\n" + strings.Replace(tsStoreLibrary, "values.set(key, value)", "values.set(norm(key), value)", 1),
			strings.Replace(tsStoreCopy, "data.set(key, value)", "data.set(norm(key), value)", 1), false,
		},
		"other value":          {tsStoreLibrary, strings.Replace(tsStoreCopy, "data.set(key, value)", "data.set(key, value.trim())", 1), false},
		"effect as it is made": {tsStoreLibrary, with("size: data.set('a', 'b').size"), false},
		"missing":              {tsStoreLibrary, strings.Replace(tsStoreCopy, "    removeItem: (key: string): void => { data.delete(key) },\n", "", 1), false},
		"other type made":      {tsStoreLibrary, strings.Replace(tsStoreCopy, "new Map", "new Payprov", 1), false},
		"cast":                 {tsStoreLibrary, strings.Replace(tsStoreCopy, "  }\n})", "  } as Store\n})", 1), false},
		"other fields": {
			"export function toProjectUser(r: Row) {\n  return {\n    id: r.id,\n    name: r.name,\n    email: r.email,\n    kind: r.kind,\n  }\n}\n",
			"function toPayprov(r: Row) {\n  return {\n    id: r.uid,\n    name: r.title,\n    email: r.contact,\n    kind: r.sort,\n    phone: r.phone,\n  }\n}\n", false,
		},
		"record with a field more": {
			"export function toProjectUser(r: Row) {\n  return {\n    id: r.id,\n    name: r.name,\n    email: r.email,\n    kind: r.kind,\n  }\n}\n",
			"function toPayprov(r: Row) {\n  return {\n    id: r.id,\n    name: r.name,\n    email: r.email,\n    kind: r.kind,\n    phone: r.phone,\n  }\n}\n", false,
		},
		"short record with a field more": {
			"export function toProjectUser(a: T) { return { x: a.load(), y: a.name, z: a.zone } }",
			"function toPayprov(a: T) { return { x: a.load(), y: a.name, z: a.zone, w: a.kind } }", false,
		},
		"state with a field more": {
			"export function useProjectState() {\n  const [a, setA] = useState(0)\n  const [b, setB] = useState(0)\n  return { a, setA, b, setB }\n}\n",
			"function usePayprov() {\n  const [a, setA] = useState(0)\n  const [b, setB] = useState(0)\n  return { a, setA, b, setB, extra: a + b }\n}\n", false,
		},
		"functions among fields": {
			"export function useProjectState() {\n  const [open, setOpen] = useState(false)\n  return { open, show: () => setOpen(true), hide: () => setOpen(false), name: f(1) }\n}\n",
			"function usePayprov() {\n  const [open, setOpen] = useState(false)\n  return { open, show: () => setOpen(true), hide: () => setOpen(false), name: f(1), flip: () => setOpen(1), drop: () => setOpen(2), other: () => setOpen(3) }\n}\n", false,
		},
		"empty object": {
			"export function makeProject(a: A) {\n  a.put(1).put(2).put(3).put(4)\n  return {}\n}\n",
			"function makePayprov(a: A) {\n  a.put(1).put(2).put(3).put(4)\n  return { name: 'payprov' }\n}\n", false,
		},
	}
	runTSCopyCases(t, "function makeProjectStore of library", cases)
}
