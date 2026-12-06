package duplication

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// joinStep is statement i of a shared chain: an if of three lines that is not
// an error guard, with its own call.
func joinStep(i int) string {
	return fmt.Sprintf("\tif v%d := step%d(x); v%d > 0 {\n\t\tx += v%d\n\t}\n", i, i, i, i)
}

// joinFunc is a function whose body is steps from..to of the chain.
func joinFunc(name string, from, to int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "func %s(x int) int {\n", name)
	for i := from; i <= to; i++ {
		b.WriteString(joinStep(i))
	}
	b.WriteString("\treturn x\n}\n\n")
	return b.String()
}

// joinSupport declares the calls of steps 0..n.
func joinSupport(n int) string {
	var b strings.Builder
	b.WriteString("package payprov\n\n")
	for i := 0; i <= n; i++ {
		fmt.Fprintf(&b, "func step%d(x int) int { return x - %d }\n\n", i, i)
	}
	return b.String()
}

// joinFile is a file of package payprov holding src.
func joinFile(src string) string {
	return "package payprov\n\n" + src
}

// findingsIn keeps the findings whose copy lies in file.
func findingsIn(found []string, file string) []string {
	var in []string
	for _, f := range found {
		if strings.HasPrefix(f, file+":") {
			in = append(in, f)
		}
	}
	return in
}

// The copy in settle overlaps three originals in a chain: the first overlaps
// the second, the second the third, the first not the third. One copied run
// is one finding.
func TestRenamedDuplicateSequenceChainOfOriginals(t *testing.T) {
	files := map[string]string{
		"payprov/support.go": joinSupport(15),
		"payprov/settle.go":  joinFile(joinFunc("settle", 0, 15)),
		"payprov/open.go":    joinFile(joinFunc("open", 0, 6)),
		"payprov/hold.go":    joinFile(joinFunc("hold", 4, 10)),
		"payprov/close.go":   joinFile(joinFunc("close", 9, 15)),
	}
	got := renamedBlockFindings(t, files)
	assert.Len(t, findingsIn(got, "payprov/settle.go"), 1, "%v", got)
}

// The copy in settle starts at one statement with two originals, one longer:
// the finding names the longer one, though the shorter one lies in a file
// earlier by name.
func TestRenamedDuplicateSequenceSameStartLongerOriginal(t *testing.T) {
	files := map[string]string{
		"payprov/support.go": joinSupport(15),
		"payprov/settle.go":  joinFile(joinFunc("settle", 0, 15)),
		"payprov/open.go":    joinFile(joinFunc("open", 0, 10)),
		"payprov/hold.go":    joinFile(joinFunc("hold", 0, 6)),
	}
	got := renamedBlockFindings(t, files)
	assert.Contains(t, got, "payprov/settle.go:4 -> payprov/open.go:4")
}

// The copy in settle starts at one statement with two originals of one size
// in one file: the finding names the earlier one.
func TestRenamedDuplicateSequenceSameStartEarlierOriginal(t *testing.T) {
	files := map[string]string{
		"payprov/support.go": joinSupport(15),
		"payprov/settle.go":  joinFile(joinFunc("settle", 0, 15)),
		"payprov/legacy.go":  joinFile(joinFunc("open", 0, 6) + joinFunc("hold", 0, 6)),
	}
	got := renamedBlockFindings(t, files)
	assert.Contains(t, got, "payprov/settle.go:4 -> payprov/legacy.go:4")
}

// joinLoop is a loop large enough for renamed-duplicate-block on its own.
const joinLoop = `	for _, p := range xs {
		d := 0
		for _, r := range ys {
			d = max(d, r*p-r/2+p%3)
		}
		if d > x || (d < -x && p > 0) {
			x += d * 2
			ys = append(ys, d)
		}
	}
`

// loopFunc is a function that opens with joinLoop and goes on with steps 1..to.
func loopFunc(name string, to int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "func %s(x int, xs, ys []int) int {\n", name)
	b.WriteString(joinLoop)
	for i := 1; i <= to; i++ {
		b.WriteString(joinStep(i))
	}
	b.WriteString("\treturn x\n}\n\n")
	return b.String()
}

// A copied run that opens with a copied loop is one finding, not the run and
// the loop at one line.
func TestRenamedDuplicateBlockRunOpensWithLoop(t *testing.T) {
	files := map[string]string{
		"payprov/support.go": joinSupport(15),
		"payprov/settle.go":  joinFile(loopFunc("settle", 15)),
		"payprov/open.go":    joinFile(loopFunc("open", 6)),
	}
	got := renamedBlockFindings(t, files)
	assert.Len(t, findingsIn(got, "payprov/settle.go"), 1, "%v", got)
}

// Two originals of one share in one file: the earlier one is the original.
func TestRenamedDuplicateBlockOriginalEarlierInFile(t *testing.T) {
	loopOnly := func(name string) string {
		return "func " + name + "(x int, xs, ys []int) int {\n" + joinLoop + "\treturn x\n}\n\n"
	}
	files := map[string]string{
		"payprov/support.go": joinSupport(15),
		"payprov/legacy.go":  joinFile(loopOnly("first") + loopOnly("second")),
		"payprov/settle.go":  joinFile(loopFunc("settle", 2)),
	}
	got := renamedBlockFindings(t, files)
	assert.NotEmpty(t, got)
	for _, f := range got {
		assert.True(t, strings.HasSuffix(f, "-> payprov/legacy.go:4"), f)
	}
}
