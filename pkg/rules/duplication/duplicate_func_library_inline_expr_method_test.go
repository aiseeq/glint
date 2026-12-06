package duplication

import (
	"go/ast"
	"go/importer"
	"go/types"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A library expression that calls a function of its own package, here one
// with an effect, is out of the grammar: no copy of it is told, with a
// variable or with a call as the argument.
func TestDuplicateFuncOfLibraryInlineExprMethodBeforeEffect(t *testing.T) {
	violations := nearLibraryFindings(t, `package lib

var ticks int

func Tick() int { ticks++; return ticks }

func Stamp(n int) int { return Tick() + n*2 + n }
`, `package app

import (
	"strconv"
	"time"

	"example.com/owner/lib"
)

func payprovStampPlain(y int, label string) string {
	r := lib.Tick() + y*2 + y
	return label + strconv.Itoa(r)
}

func payprovStampYear(t time.Time, label string) string {
	r := lib.Tick() + t.Year()*2 + t.Year()
	return label + strconv.Itoa(r)
}

func payprovStampIn(t time.Time, loc *time.Location, label string) string {
	r := lib.Tick() + t.In(loc).Year()*2 + t.In(loc).Year()
	return label + strconv.Itoa(r)
}
`)
	assert.Empty(t, inlineExprCalls(violations))
}

// The methods of time.Time inlineExprTimeMethod accepts read the fields of
// the value: each takes no argument, so no argument can make it panic, has a
// value receiver, so no nil pointer can, and gives one value. Every exported
// method of time.Time is called here, on a value and through a pointer; In,
// Add, Round, Truncate and the others that take an argument are refused, and
// so is every method through the pointer.
func TestDuplicateFuncOfLibraryPureTimeMethodsTakeNoArgument(t *testing.T) {
	pkg, err := importer.Default().Import("time")
	require.NoError(t, err)
	named, ok := pkg.Scope().Lookup("Time").Type().(*types.Named)
	require.True(t, ok)
	qualifier := func(p *types.Package) string { return p.Name() }
	var src strings.Builder
	src.WriteString("package p\n\nimport \"time\"\n\nfunc use(t time.Time, p *time.Time) {\n")
	for m := range named.Methods() {
		if !m.Exported() {
			continue
		}
		sig := m.Signature()
		args := make([]string, 0, sig.Params().Len())
		for p := range sig.Params().Variables() {
			args = append(args, "*new("+types.TypeString(p.Type(), qualifier)+")")
		}
		for _, recv := range []string{"t", "p"} {
			call := recv + "." + m.Name() + "(" + strings.Join(args, ", ") + ")"
			if n := sig.Results().Len(); n > 0 {
				call = strings.TrimSuffix(strings.Repeat("_, ", n), ", ") + " = " + call
			}
			src.WriteString("\t" + call + "\n")
		}
	}
	src.WriteString("}\n")
	file, info := inlineExprTypecheck(t, src.String())
	var accepted []string
	calls := 0
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || info.Selections[sel] == nil {
			return true
		}
		fn := info.Selections[sel].Obj().(*types.Func)
		calls++
		if !inlineExprTimeMethod(info.Selections[sel]) {
			return true
		}
		assert.Equal(t, "t", sel.X.(*ast.Ident).Name, fn.Name()+" through a pointer")
		accepted = append(accepted, fn.Name())
		sig := fn.Signature()
		assert.Zero(t, sig.Params().Len(), fn.Name()+" takes an argument")
		assert.Equal(t, 1, sig.Results().Len(), fn.Name()+" gives "+strconv.Itoa(sig.Results().Len())+" values")
		_, pointer := sig.Recv().Type().(*types.Pointer)
		assert.False(t, pointer, fn.Name()+" has a pointer receiver")
		return true
	})
	require.Greater(t, calls, 60, src.String())
	sort.Strings(accepted)
	assert.Equal(t, []string{"Day", "Hour", "IsZero", "Minute", "Month", "Nanosecond", "Second", "UTC", "Unix", "Weekday", "Year", "YearDay"}, accepted)
}
