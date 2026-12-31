package frontendrules

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// X stands for a type in the first list and for a value in the second one.
func TestTypeCode(t *testing.T) {
	at := func(code string) bool {
		pos := strings.LastIndex(code, "X")
		return typeCode(code).typeAt(pos)
	}
	for _, code := range []string{
		"type A = X",
		"export type A<T> = X | null",
		"type A =\n  | string\n  | X",
		"type A = 'a' | X",
		"type A = Foo['a'] | X",
		"type A = { a: string; b: X }",
		"type A = {\n  a: string\n  b?: X | null\n}",
		"type A = {\n  a?: string\n  b: X\n}",
		"type A = { load: () => Promise<{ data: X }> }",
		"type A = [string, X]",
		"type A = [first: X]",
		"type A = (raw: string) => X",
		"type A = <T>(raw: T) => X",
		"type A = new (raw: string) => X",
		"type A<T> = T extends string ? X : never",
		"type A<T> = T extends string | number ? null : X",
		"type A = typeof X",
		"type A = keyof X",
		"interface A { b(raw: string): X }",
		"interface A extends B, X {}",
		"interface A extends X {}",
		"class A implements B, X {}",
		"class A<T extends X> extends B {}",
		"class A { b!: X }",
		"class A { private readonly b: X }",
		"class A { constructor(private b: X) {} }",
		"function f(cb: (err: Error | null) => X) {}",
		"function f<T extends Y = X>(x: T) {}",
		"function f({ a }: X) {}",
		"function f(): X {}",
		"const f = (x: unknown): x is X => true",
		"const f = (a: string, b?: X) => a",
		"let a: (X | null)[] = []",
		"let a: X = b",
		"const { a }: X = b",
		"const a = JSON.parse(b) as X",
		"const a = b satisfies X",
		"const a = new Map<string, X>()",
		"const a = load<X>(b)",
		"export type { X }",
		"export type { A, X }",
		"class A extends Guard('jwt') { b: X }",
		"class A extends mix(B, C) implements D { b: X }",
		"class A extends mix(omit(B, ['c'])) { b: X }",
	} {
		assert.True(t, at(code), code)
	}
	for _, code := range []string{
		"new X()",
		"X.start()",
		"class A extends X {}",
		"export default class extends X {}",
		"class A<T> extends X {}",
		"class A { b = X }",
		"class A { b() { return { c: X } } }",
		"const a = { b: X, c: 1 }",
		"const a = { b: 1, c: X }",
		"const a = { b: { c: X } }",
		"const a = { X }",
		"const a = [b, X]",
		"const a = b || X",
		"const a = b && X",
		"const a = b ?? X",
		"const a = b ? c : X",
		"const a = b ? X : c",
		"const a = b?.c ? { d: 1 } : X",
		"const a = (b) => X",
		"const a = b => X",
		"const a: Foo = X",
		"register(b, X)",
		"register(X)",
		"register({ b: X })",
		"if (typeof X === 'function') {}",
		"if (a instanceof X) {}",
		"switch (a) { case b: X }",
		"for (; i < X; i++) {}",
		"const a = <X />",
		"return <X />",
		"export { X }",
		"export { A, X }",
		"const a = b as B || X",
		"class A extends Guard('jwt') { b = { c: X } }",
		"class A extends mix(B, X) { b: C }",
		"@X",
		"X",
	} {
		assert.False(t, at(code), code)
	}
}
