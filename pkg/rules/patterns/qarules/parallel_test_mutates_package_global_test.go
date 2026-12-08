package qarules

import (
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
)

// One test per line: a finding is named by the test function on its line.
var parallelGlobalFiles = map[string]string{
	"sample/state.go": `package sample
import ("sync"; "os")
type Event struct{}
var mu sync.Mutex
var observer func(Event)
var g int
func SetObserver(f func(Event)) { mu.Lock(); observer = f; mu.Unlock() }
func SetPlain(v int) { g = v }
type Receiver struct { value int }
func (r *Receiver) Set() { r.value = 1 }
func (r *Receiver) SetG() { g = 1 }
func NewReceiver() (*Receiver, error) { return &Receiver{}, nil }
var Shared Receiver
type Resetter struct{}
func (Resetter) Reset() { g = 0 }
func Reset() {}
func Local() { value := 0; value++; _ = value }
func Read() { _ = observer }
func Foreign() { os.Stdout = nil }
var once sync.Once
func Initialize() { once.Do(func() { observer = nil }) }
`,
	"other/other.go": `package other
var V int
func SetV(v int) { V = v }
func SetPlain(int) {}
`,
	"other/other_test.go": `package other
import ("testing"; "example.com/rulestest/sample")
func TestOtherCallsSample(t *testing.T) { t.Parallel(); sample.SetPlain(1) }
`,
	"sample/state_test.go": `package sample
import ("testing"; "example.com/rulestest/other")
type suite struct{}
func (suite) Run(string, func(*testing.T)) {}
func init() { SetObserver(nil) }
func TestMain(m *testing.M) { SetObserver(nil); m.Run() }
func TestParallel(t *testing.T) { t.Parallel(); SetObserver(nil) }
func TestSub(t *testing.T) { t.Run("sub", func(t *testing.T) { t.Parallel(); SetObserver(nil) }) }
func TestParentPar(t *testing.T) { t.Parallel(); t.Run("x", func(t *testing.T) { SetPlain(1) }) }
func TestSerial(t *testing.T) { SetObserver(nil) }
func TestSafe(t *testing.T) { t.Parallel(); (&Receiver{}).Set(); Local(); Read(); Initialize(); Foreign(); other.SetV(1) }
func TestShadow(t *testing.T) { t.Parallel(); SetObserver := func(func(Event)) {}; SetObserver(nil) }
func TestPlain(t *testing.T) { Read() }
func TestMethodLit(t *testing.T) { t.Parallel(); (&Receiver{}).SetG() }
func TestMethodVar(t *testing.T) { t.Parallel(); r, err := NewReceiver(); _ = err; r.SetG() }
func TestMethodGlobal(t *testing.T) { t.Parallel(); Shared.SetG() }
func TestMethodValue(t *testing.T) { t.Parallel(); var r Resetter; r.Reset() }
func TestMethodParam(t *testing.T) { t.Parallel(); use := func(r *Receiver) { r.SetG() }; use(&Receiver{}) }
func TestMethodNew(t *testing.T) { t.Parallel(); new(Resetter).Reset() }
func TestFreeNotMethod(t *testing.T) { t.Parallel(); Reset() }
func TestSerialMethod(t *testing.T) { Resetter{}.Reset() }
func TestCleanup(t *testing.T) { t.Parallel(); t.Cleanup(func() { SetPlain(0) }) }
func TestGo(t *testing.T) { t.Parallel(); done := make(chan bool); go func() { SetPlain(1); done <- true }(); <-done }
func TestClosure(t *testing.T) { t.Parallel(); run := func() { SetPlain(1) }; run() }
func TestSerialCleanup(t *testing.T) { t.Cleanup(func() { SetPlain(0) }) }
func TestSuiteRun(t *testing.T) { var s suite; s.Run("x", func(t *testing.T) { t.Parallel(); SetPlain(1) }) }
`,
	"sample/external_test.go": `package sample_test
import ("testing"; "example.com/rulestest/sample"; "example.com/rulestest/other")
func TestExternal(t *testing.T) { t.Parallel(); sample.SetObserver(nil) }
func TestExternalSerial(t *testing.T) { sample.SetObserver(nil) }
func TestExternalMethod(t *testing.T) { t.Parallel(); r := sample.Receiver{}; r.SetG() }
func TestOtherImport(t *testing.T) { t.Parallel(); other.SetPlain(1); _ = sample.SetPlain }
func TestShadowImport(t *testing.T) { t.Parallel(); sample := struct{ SetPlain func(int) }{func(int) {}}; sample.SetPlain(1) }
func TestLocalSame(t *testing.T) { t.Parallel(); SetPlain(1) }
`,
	"sample/helpers_test.go": `package sample_test
func SetPlain(int) {}
`,
}

var parallelGlobalWant = []string{
	"TestCleanup", "TestClosure", "TestExternal", "TestExternalMethod", "TestGo",
	"TestMethodGlobal", "TestMethodLit", "TestMethodNew", "TestMethodParam", "TestMethodValue", "TestMethodVar",
	"TestParallel", "TestParentPar", "TestSub",
}

// The tests that call a writer, in a subtest or a closure too, stay
// sequential without a finding; TestPlain shows the rule still runs.
var serialGlobalWant = []string{"TestPlain"}

// Glint loads packages with Tests:false, so test files come without types.
func TestParallelTestMutatesPackageGlobal(t *testing.T) {
	checkParallelGlobal(t, rulestest.Project(t, parallelGlobalFiles), parallelGlobalWant, serialGlobalWant)
}

// With Tests:true the test files come typed, and the writer is declared in
// both P and P [P.test]: a call from P [P.test] and P_test [P.test] still
// finds it.
func TestParallelGlobalAcrossTestPackageVariants(t *testing.T) {
	checkParallelGlobal(t, typedTestProject(t, parallelGlobalFiles), parallelGlobalWant, serialGlobalWant)
}

// typedTestProject loads files with Tests:true, so test files come typed.
func typedTestProject(t *testing.T, files map[string]string) *core.GoProjectContext {
	t.Helper()
	root, contexts := rulestest.Module(t, files)
	project, err := core.LoadGoProject(root, contexts, core.GoProjectOptions{ListPackages: func(cfg *packages.Config, patterns ...string) ([]*packages.Package, error) {
		cfg.Tests = true
		return rulestest.ListPackages(cfg, patterns...)
	}})
	if err != nil {
		t.Fatal(err)
	}
	return project
}

func checkParallelGlobal(t *testing.T, project *core.GoProjectContext, parallelWant, serialWant []string) {
	t.Helper()
	parallelWant, serialWant = slices.Sorted(slices.Values(parallelWant)), slices.Sorted(slices.Values(serialWant))
	got, err := NewParallelTestMutatesPackageGlobalRule().AnalyzeGoProject(project)
	if err != nil {
		t.Fatal(err)
	}
	if names := findingTests(project, got); !slices.Equal(names, parallelWant) {
		t.Errorf("parallel rule:\n got  %v\n want %v", names, parallelWant)
	}
	rule := NewTestWithoutParallelRule()
	if err := rule.Configure(map[string]any{"require": true}); err != nil {
		t.Fatal(err)
	}
	serial, err := rule.AnalyzeGoProject(project)
	if err != nil {
		t.Fatal(err)
	}
	if names := findingTests(project, serial); !slices.Equal(names, serialWant) {
		t.Errorf("test-without-parallel:\n got  %v\n want %v", names, serialWant)
	}
}

// findingTests names the function declared on the line of each finding.
func findingTests(project *core.GoProjectContext, found []*core.Violation) []string {
	names := make([]string, 0, len(found))
	for _, v := range found {
		name := v.File + ":?"
		if file, err := project.File(v.File); err == nil {
			line := file.GetLine(v.Line)
			if _, rest, ok := strings.Cut(line, "func "); ok {
				name, _, _ = strings.Cut(rest, "(")
			}
		}
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}
