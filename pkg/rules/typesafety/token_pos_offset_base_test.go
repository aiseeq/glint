package typesafety

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// A position minus the Base of its file is the offset inside that file, also
// when a variable or an unexported field holds the Base. A value that anything
// else may have been put into proves nothing.
func TestTokenPosOffsetMinusHeldBase(t *testing.T) {
	const field = `package lines

import "go/token"

type source struct {
	file *token.File
	base int
}

func (s *source) offset(p token.Pos) int { return int(p) - s.base }

`
	line := []int{10}
	cases := []struct {
		name, source string
		want         []int
	}{
		{"field assigned", field + `func load(f *token.File) *source {
	s := &source{file: f}
	s.base = f.Base()
	return s
}`, nil},
		{"field of a literal", field + `func load(f *token.File) *source { return &source{file: f, base: f.Base()} }`, nil},
		{"field of a literal without names", field + `func load(f *token.File) *source { return &source{f, f.Base()} }`, nil},
		{"field filled through a variable", field + `func load(f *token.File) *source {
	base := f.Base()
	return &source{file: f, base: base}
}`, nil},
		{"field never filled", field + `func load(f *token.File) *source { return &source{file: f} }`, line},
		{"field filled otherwise once", field + `func load(f *token.File) *source {
	s := &source{file: f, base: f.Base()}
	if f.Size() == 0 {
		s.base = 1
	}
	return s
}`, line},
		{"literal without names filled otherwise", field + `func load(f *token.File) *source { return &source{f, 1} }

func again(f *token.File) *source { return &source{f, f.Base()} }`, line},
		{"field stepped", field + `func load(f *token.File) *source {
	s := &source{file: f, base: f.Base()}
	s.base++
	return s
}`, line},
		{"field written through its address", field + `func load(f *token.File) *source {
	s := &source{file: f, base: f.Base()}
	set(&s.base)
	return s
}

func set(n *int) { *n = 1 }`, line},
		{"field taken from a call", field + `func load(f *token.File) *source {
	s := &source{file: f, base: f.Base()}
	_, s.base = bounds()
	return s
}

func bounds() (int, int) { return 0, 1 }`, line},
		{"field taken by a range", field + `func load(f *token.File) *source {
	s := &source{file: f, base: f.Base()}
	for s.base = range 3 {
	}
	return s
}`, line},
		{"field anyone may fill", `package lines

import "go/token"

type Source struct{ Base int }

func New(f *token.File) Source { return Source{Base: f.Base()} }

// Offset is called with a Source of another package too.
func (s Source) Offset(p token.Pos) int { return int(p) - s.Base }`, line},
		{"variable", `package lines

import "go/token"

func offsets(f *token.File, ps []token.Pos) (out []int) {
	base := f.Base()
	for _, p := range ps {
		out = append(out, int(p)-base)
	}
	return out
}`, nil},
		{"variable declared with its value", `package lines

import "go/token"

func offset(f *token.File, p token.Pos) int {
	var base = f.Base()
	return int(p) - base
}`, nil},
		{"variable filled after its declaration", `package lines

import "go/token"

func offset(f *token.File, p token.Pos) int {
	var base int
	base = f.Base()
	return int(p) - base
}`, nil},
		{"variable of another value", `package lines

import "go/token"

func offset(f *token.File, p token.Pos) int {
	first := 1
	return int(p) - first
}`, []int{7}},
		{"parameter", `package lines

import "go/token"

// offset takes the base from its caller, who may pass anything.
func offset(base int, p token.Pos) int { return int(p) - base }`, []int{6}},
		{"parameter also assigned", `package lines

import "go/token"

func offset(f *token.File, base int, p token.Pos) int {
	if f != nil {
		base = f.Base()
	}
	return int(p) - base
}`, []int{9}},
	}
	files := make(map[string]map[string]string, len(cases))
	for _, tc := range cases {
		files[tc.name] = map[string]string{"lines.go": tc.source + "\n"}
	}
	found := rulestest.RunRuleOnCases(t, NewTokenPosOffsetRule(), nil, files)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, rulestest.ViolationLines(found[tc.name]))
		})
	}
}
