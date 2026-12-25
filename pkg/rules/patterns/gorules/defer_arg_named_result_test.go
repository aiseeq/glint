package gorules

import (
	"fmt"
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/require"
)

// Arguments of a deferred call are evaluated at the defer statement, so a
// named result passed to it is the value at that moment, not the one the
// function returns.
func TestDeferArgNamedResult(t *testing.T) {
	tests := []struct {
		name string
		body string
		want bool
	}{
		{name: "minimal: return with a value sets the result after defer", body: `func run() (err error) { defer finish(err); return errors.New("x") }`, want: true},
		{name: "result assigned after defer", body: `func run() (err error) { defer finish(err); err = do(); return }`, want: true},
		{name: "method call with the result among arguments", body: `func (r *recorder) run() (err error) { defer r.end("f", err); err = do(); return err }`, want: true},
		{name: "result inside an argument expression", body: `func run() (err error) { defer report(err != nil); return do() }`, want: true},
		{name: "result of another type", body: `func count() (n int) { defer record(n); n = 5; return }`, want: true},
		{name: "result set by := in an if after defer", body: `func run() (err error) { defer finish(err); if err = do(); err != nil { return }; return nil }`, want: true},
		{name: "closure reads the result when it runs", body: `func run() (err error) { defer func() { finish(err) }(); return do() }`},
		{name: "pointer to the result", body: `func run() (err error) { defer finishPtr(&err); return do() }`},
		{name: "result not changed after defer", body: `func run() (err error) { err = do(); defer finish(err); return }`},
		{name: "return of the result itself", body: `func run() (err error) { err = do(); defer finish(err); return err }`},
		{name: "shadowing variable of the same name", body: `func run() (err error) { if err := do(); err != nil { defer finish(err); return err }; return nil }`},
		{name: "blank first result, the named one returned as itself", body: `func run() (_ int, err error) { defer finish(err); return 0, err }`},
		{name: "blank first result, the named one returned with a value", body: `func run() (_ int, err error) { defer finish(err); return 0, do() }`, want: true},
		{name: "the result returned in parentheses", body: `func run() (err error) { defer finish(err); return (err) }`},
		{name: "unnamed results", body: `func run() error { err := do(); defer finish(err); return nil }`},
		{name: "defer in a loop, the result set again on the next pass", body: `func run(xs []int) (err error) { for range xs { err = do(); defer finish(err) }; return }`, want: true},
		{name: "result set in a closure called on the spot", body: `func run() (err error) { defer finish(err); func() { err = do() }(); return }`, want: true},
		{name: "result set by a later deferred closure, which runs first", body: `func run() (err error) { defer finish(err); defer func() { err = do() }(); return }`, want: true},
		{name: "named result of a function literal", body: `func run() { _ = func() (err error) { defer finish(err); return do() } }`, want: true},
		{name: "result set through a pointer after defer", body: `func run() (err error) { defer finish(err); setErr(&err); return }`, want: true},
		{name: "result assigned in parentheses", body: `func run() (err error) { defer finish(err); (err) = do(); return }`, want: true},
		{name: "address of the result passed to a closure called on the spot", body: `func run() (err error) { defer finish(err); func(e *error) {}(&err); return }`, want: true},
		{name: "return inside a closure called on the spot is its own", body: `func run() (err error) { defer finish(err); _ = func() error { return do() }(); return }`},
		{name: "result set in a goroutine, which runs apart", body: `func run() (err error) { defer finish(err); go func() { err = do() }(); return }`},
		{name: "defer in a loop, the result set only before the loop", body: `func run(xs []int) (err error) { err = do(); for range xs { defer finish(err) }; return }`},
		{name: "pointer to the result taken before defer", body: `func run() (err error) { setErr(&err); defer finish(err); return }`},
		{name: "function literal with a shadowing result of its own", body: `func run() (err error) { err = do(); defer finish(err); _ = func() error { err := do(); return err }; return }`},
		{name: "function literal whose named result is not changed after defer", body: `func run() { _ = func() (err error) { err = do(); defer finish(err); return err } }`},
		{name: "assignment only inside a later closure that never runs before return", body: `func run() (err error) { defer finish(err); keep(func() { err = do() }); return }`},
		{name: "defer in a loop with a conditional break, set again on the next pass", body: `func run(xs []int, c bool) (err error) { for range xs { err = do(); defer finish(err); if c { break } }; return }`, want: true},
		{name: "break after defer leaves a switch, the loop goes on", body: `func run(xs []int, c bool) (err error) { for range xs { err = do(); switch { case c: defer finish(err); break } }; return }`, want: true},
		{name: "break after defer leaves the inner loop, the outer one goes on", body: `func run(xs []int) (err error) { for range xs { err = do(); for range xs { defer finish(err); break } }; return }`, want: true},
		{name: "result set by the range clause on the next pass", body: `func run(errs []error) (err error) { for _, err = range errs { defer finish(err) }; return }`, want: true},
		{name: "result set by the post statement of the loop", body: `func run() (err error) { for i := 0; i < 2; i, err = i+1, do() { defer finish(err) }; return }`, want: true},
		{name: "defer in a loop left by break right after", body: `func run(xs []int) (err error) { for range xs { err = do(); defer finish(err); break }; return }`},
		{name: "defer in a loop left by return right after", body: `func run(xs []int) (err error) { for range xs { err = do(); defer finish(err); return }; return }`},
		{name: "defer in a loop left by panic right after", body: `func run(xs []int) (err error) { for range xs { err = do(); defer finish(err); panic(err) } ; return }`},
		{name: "result set in the init of the loop, which runs once", body: `func run() (err error) { i := 0; for err = do(); i < 2; i++ { defer finish(err) }; return }`},
		{name: "labeled break after defer leaves the outer loop too", body: `func run(xs []int) (err error) { outer: for range xs { err = do(); for range xs { defer finish(err); break outer } }; return }`},
		{name: "a builtin other than panic after defer, the loop goes on", body: `func run(xs []int) (err error) { for range xs { err = do(); defer finish(err); println(err) }; return }`, want: true},
		{name: "defer in a case left by return right after", body: `func run(xs []int, c bool) (err error) { for range xs { err = do(); switch { case c: defer finish(err); return } }; return }`},
		{name: "range with := declares its own variable", body: `func run(errs []error) (err error) { for _, err := range errs { defer finish(err) }; return }`},
		{name: "goto out of the loop after defer", body: `func run(xs []int) (err error) { for range xs { err = do(); defer finish(err); goto done }; done: return }`},
		{name: "if and else after defer both return", body: `func run(xs []int, c bool) (err error) { for range xs { err = do(); defer finish(err); if c { return } else { return } }; return }`},
		{name: "defer in an inner block, break after the block", body: `func run(xs []int) (err error) { for range xs { err = do(); { defer finish(err) }; break }; return }`},
		{name: "defer in a case, break out of the labeled switch, return after it", body: `func run(xs []int, c bool) (err error) { for range xs { err = do(); sw: switch { case c: defer finish(err); break sw }; return }; return }`},
		{name: "defer in an if, return after the if", body: `func run(xs []int, c bool) (err error) { for range xs { err = do(); if c { defer finish(err) }; return }; return }`},
		{name: "defer in an if, break after the if", body: `func run(xs []int, c bool) (err error) { for range xs { err = do(); if c { defer finish(err) }; break }; return }`},
		{name: "continue before the return after defer goes on with the loop", body: `func run(xs []int, c bool) (err error) { for range xs { err = do(); defer finish(err); if c { continue }; return }; return }`, want: true},
		{name: "continue of the outer loop from an inner one after defer", body: `func run(xs []int) (err error) { outer: for range xs { err = do(); defer finish(err); for range xs { continue outer }; return }; return }`, want: true},
		{name: "break of an inner loop after defer, then return", body: `func run(xs []int) (err error) { for range xs { err = do(); defer finish(err); for range xs { break }; return }; return }`},
		{name: "another defer after the defer, the loop goes on", body: `func run(xs []int) (err error) { for range xs { err = do(); defer finish(err); defer keep(nil) }; return }`, want: true},
		{name: "os.Exit after defer ends the loop", body: `func run(xs []int) (err error) { for range xs { err = do(); defer finish(err); os.Exit(1) }; return }`},
		{name: "a switch after defer whose cases all return", body: `func run(xs []int, c bool) (err error) { for range xs { err = do(); defer finish(err); switch { case c: return; default: return } }; return }`},
		{name: "a goto back to the label of the loop runs it again", body: `func run(xs []int) (err error) { i := 0; top: for range xs { err = do(); defer finish(err); break }; i++; if i < 2 { goto top }; return }`, want: true},
		{name: "a goto back from the loop to a label before it runs it again", body: `func run(xs []int, n int) (err error) { retry: n++; for range xs { err = do(); defer finish(err); if n < 2 { goto retry }; return }; return }`, want: true},
		{name: "a goto back to a label after the setting runs nothing again", body: `func run(xs []int, n int) (err error) { err = do(); defer finish(err); again: n++; if n < 2 { goto again }; return }`},
		{name: "a goto back before the defer, then return", body: `func run(xs []int, n int) (err error) { again: n++; err = do(); if n < 2 { goto again }; defer finish(err); return }`},
		{name: "a goto back that ends the loop body does not run the loop again", body: `func run(xs []int, n int) (err error) { for range xs { err = do(); top: n++; defer finish(err); if n > 1 { return }; goto top }; return }`},
		{name: "a goto back to a label after the defer in a loop that runs again", body: `func run(xs []int, n int) (err error) { for range xs { err = do(); defer finish(err); again: n++; if n < 2 { goto again } }; return }`, want: true},
		{name: "the outer loop of two runs the setting again", body: `func run(xs []int) (err error) { for range xs { err = do(); for range xs { defer finish(err) } }; return }`, want: true},
		{name: "a goto back to a label in the loop, then the loop goes on", body: `func run(xs []int, k int) (err error) { for range xs { err = do(); again: if k == 0 { defer finish(err); k++; goto again } }; return }`, want: true},
		{name: "a goto back to a label in the loop, then continue", body: `func run(xs []int, k int) (err error) { for range xs { err = do(); again: if k > 0 { continue }; defer finish(err); k++; goto again }; return }`, want: true},
		{name: "a goto back from a case to a label in the loop", body: `func run(xs []int, k int) (err error) { for range xs { err = do(); again: switch { case k == 0: defer finish(err); k++; goto again } }; return }`, want: true},
		{name: "a goto back to the label of an inner loop, then the outer loop goes on", body: `func run(xs []int, k int) (err error) { for range xs { err = do(); again: for ; k == 0; k++ { defer finish(err); k = 1; goto again } }; return }`, want: true},
		{name: "a goto forward after the defer in a loop leaves it", body: `func run(xs []int) (err error) { for range xs { err = do(); defer finish(err); goto out }; out: return }`},
	}
	sources := map[string]map[string]string{}
	for _, tc := range tests {
		sources[tc.name] = map[string]string{"run.go": `package p

import (
	"errors"
	"os"
)

var _ = errors.New
var _ = os.Exit

type recorder struct{}

func (r *recorder) end(string, error) {}
func finish(error)                   {}
func finishPtr(*error)               {}
func report(bool)                    {}
func record(int)                     {}
func keep(func())                    {}
func do() error                      { return nil }

` + tc.body + "\n\nfunc setErr(*error) {}\n"}
	}
	require.Len(t, sources, len(tests), "every case has a name of its own")
	found := rulestest.RunRuleOnCases(t, NewDeferArgNamedResultRule(), nil, sources)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			violations := found[tc.name]
			if tc.want {
				require.Len(t, violations, 1, tc.name+"\n"+sources[tc.name]["run.go"])
				require.Equal(t, "defer-arg-named-result", violations[0].Rule)
				require.Equal(t, 21, violations[0].Line, tc.name)
				return
			}
			require.Empty(t, violations, tc.name)
		})
	}
}

// A chain of gotos back, each reached after the defer only through the goto
// back to the label below it, takes a walk of the body per label: a chain
// within the bound finds the setting at its top, a longer one is not
// followed to the end and finds nothing, in time linear in its length. A
// chain in a loop past the bound still reaches the next pass, and a goto
// back reached only from a label jumped back to does not, then, end the
// loop body.
func TestDeferArgNamedResultGotoChain(t *testing.T) {
	chain := func(k int) string {
		var b strings.Builder
		fmt.Fprintf(&b, "package p\n\nfunc finish(error) {}\nfunc do() error  { return nil }\n\nfunc run() (err error) {\n\tc := 0\nL%d:\n\tif c == %d {\n\t\terr = do()\n\t}\n", k, k)
		for i := k - 1; i > 0; i-- {
			fmt.Fprintf(&b, "L%d:\n\tif c == %d {\n\t\tc++\n\t\tgoto L%d\n\t}\n", i, i, i+1)
		}
		b.WriteString("\tdefer finish(err)\n\tif c == 0 {\n\t\tc++\n\t\tgoto L1\n\t}\n\treturn\n}\n")
		return b.String()
	}
	var loop strings.Builder
	loop.WriteString("package p\n\nfunc finish(error) {}\nfunc do() error  { return nil }\n\nfunc run() (err error) {\n\tfor i := 0; i < 2; i++ {\n\t\terr = do()\n\t\tdefer finish(err)\n\t\tgoto L1\n\tL12:\n\t\tcontinue\n")
	for i := 11; i > 0; i-- {
		fmt.Fprintf(&loop, "\tL%d:\n\t\tgoto L%d\n", i, i+1)
	}
	loop.WriteString("\t}\n\treturn\n}\n")
	var cased strings.Builder
	cased.WriteString("package p\n\nfunc finish(error) {}\nfunc do() error  { return nil }\n\nvar d int\n\nfunc run() (err error) {\n\tc := 0\n\tfor i := 0; i < 2; i++ {\n\t\terr = do()\n\tM:\n\t\tc++\n\tL:\n\t\tswitch c {\n\t\tcase 1:\n\t\t\tdefer finish(err)\n\t\t\tc = 2\n\t\t\tif d == 0 {\n\t\t\t\tgoto L\n\t\t\t}\n\t\t\treturn\n\t\tcase 2:\n\t\t\tgoto M\n\t\tdefault:\n\t\t\tif d < 0 {\n\t\t\t\tgoto X\n\t\t\t}\n\t\t\treturn\n\t\t}\n\t}\n\treturn\nC9:\n\treturn\n")
	for i := 8; i > 0; i-- {
		fmt.Fprintf(&cased, "C%d:\n\tgoto C%d\n", i, i+1)
	}
	cased.WriteString("X:\n\tgoto C1\n}\n")
	// past the bound a chain after the defer passes a label that only a
	// goto forward before the defer reaches: its goto back is not marked
	var forward strings.Builder
	forward.WriteString("package p\n\nfunc finish(error) {}\nfunc do() error  { return nil }\n\nfunc run() (err error) {\n\tc := 0\nB:\n\terr = do()\n\tc++\n\tif c == 1 {\n\t\tgoto F\n\t}\n\tgoto S\nC10:\n\treturn\n")
	for i := 9; i > 0; i-- {
		fmt.Fprintf(&forward, "C%d:\n\tgoto C%d\n", i, i+1)
	}
	forward.WriteString("S:\n\tdefer finish(err)\n\tgoto C1\nF:\n\tgoto B\n}\n")
	found := rulestest.RunRuleOnCases(t, NewDeferArgNamedResultRule(), nil, map[string]map[string]string{
		"chain within the bound": {"run.go": chain(deferLoopMaxWalks)},
		"chain past the bound":   {"run.go": chain(deferLoopMaxWalks + 1)},
		"long chain":             {"run.go": chain(3000)},
		"chain in a loop":        {"run.go": loop.String()},
		"chain before a case":    {"run.go": cased.String()},
		"goto forward":           {"run.go": forward.String()},
	})
	require.Len(t, found["chain within the bound"], 1)
	require.Empty(t, found["chain past the bound"])
	require.Empty(t, found["long chain"])
	require.Len(t, found["chain in a loop"], 1)
	require.Empty(t, found["chain before a case"])
	require.Empty(t, found["goto forward"])
}
