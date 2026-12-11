package main

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
)

// sampleContexts builds a handful of parsed Go files that trip a broad set of
// rules, so that the whole registry actually runs over them.
func sampleContexts(t *testing.T, count int) []*core.FileContext {
	t.Helper()
	contexts := make([]*core.FileContext, 0, count)
	for i := range count {
		code := fmt.Sprintf(`package svc

import "fmt"

type Config%d struct {
	Name    string
	Timeout int
	Retries int
}

// Handler%d does work.
type Handler%d struct{ cfg Config%d }

func Build%d(name string) (interface{}, error) {
	cfg := Config%d{Name: name, Timeout: 30, Retries: 3}
	if cfg.Name == "" {
		return nil, nil
	}
	other := Config%d{Name: "other", Timeout: 60, Retries: 5}
	fmt.Println(other)
	// TODO: revisit this fallback
	value, err := lookup(name)
	if err != nil {
		return "", nil
	}
	return value, nil
}

func lookup(name string) (string, error) {
	if len(name) > 42 {
		return "", fmt.Errorf("too long")
	}
	return name, nil
}
`, i, i, i, i, i, i, i)
		contexts = append(contexts, goContext(t, fmt.Sprintf("pkg/svc/file%d.go", i), code))
	}
	return contexts
}

func fingerprint(violations core.ViolationList) string {
	var b strings.Builder
	for _, v := range violations {
		fmt.Fprintf(&b, "%s|%s|%d|%s\n", v.Rule, v.File, v.Line, v.Message)
	}
	return b.String()
}

type sharedIndexKey struct{}

type concurrentProjectFilesRule struct {
	*rules.BaseRule
	ready   *atomic.Int32
	started chan struct{}
	once    *sync.Once
	// serial is set when an index waited in vain for the others: they ran
	// one after another
	serial *atomic.Bool
}

func (r *concurrentProjectFilesRule) AnalyzeFile(*core.FileContext) []*core.Violation { return nil }
func (r *concurrentProjectFilesRule) ResetState()                                     {}
func (r *concurrentProjectFilesRule) UseProjectFiles(files []*core.FileContext) {
	if r.ready.Add(1) == 4 {
		r.once.Do(func() { close(r.started) })
	}
	select {
	case <-r.started:
	case <-time.After(10 * time.Second):
		r.serial.Store(true)
	}
	for _, file := range files {
		core.FileShared(file, sharedIndexKey{}, func() int { return len(file.Lines) })
	}
}

// Indexing rules in parallel must safely share the same FileContexts and the
// per-file derived-value cache.
func TestProjectFileIndexesAreConcurrentAndRaceFree(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
	var ready atomic.Int32
	var once sync.Once
	var serial atomic.Bool
	started := make(chan struct{})
	ruleList := make([]rules.Rule, 4)
	for i := range ruleList {
		ruleList[i] = &concurrentProjectFilesRule{
			BaseRule: rules.NewBaseRule(fmt.Sprintf("shared-index-%d", i), "patterns", "test", core.SeverityLow),
			ready:    &ready,
			started:  started,
			once:     &once,
			serial:   &serial,
		}
	}
	files := sampleContexts(t, 8)
	indexed, panics, err := indexProjectRules(ruleList, files, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(panics) != 0 {
		t.Fatalf("unexpected index panics: %v", panics)
	}
	if serial.Load() {
		t.Fatal("project-file indexes ran one after another, not concurrently")
	}
	if len(indexed) != len(ruleList) || ready.Load() != int32(len(ruleList)) {
		t.Fatalf("indexes=%d, concurrent index calls=%d; want %d", len(indexed), ready.Load(), len(ruleList))
	}
}

// orderedStatefulRule notes the files it is given, in their order; on its
// first one it waits for the other stateful rules of the run.
type orderedStatefulRule struct {
	*concurrentProjectFilesRule
	seen *[]string
}

func (r *orderedStatefulRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if len(*r.seen) == 0 {
		r.UseProjectFiles(nil)
	}
	*r.seen = append(*r.seen, ctx.RelPath)
	panic(r.Name())
}

// statelessCounter is a stateless rule that counts the files it is given.
type statelessCounter struct {
	*rules.BaseRule
	files atomic.Int32
}

func (r *statelessCounter) AnalyzeFile(*core.FileContext) []*core.Violation {
	r.files.Add(1)
	return nil
}

// Stateful rules run beside one another, each seeing the files one after
// another in their order; their panics are reported by file, then by rule.
func TestStatefulRulesRunConcurrentlyEachInFileOrder(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
	var ready atomic.Int32
	var once sync.Once
	var serial atomic.Bool
	started := make(chan struct{})
	seen := make([][]string, 4)
	ruleList := make([]rules.Rule, 4)
	for i := range ruleList {
		ruleList[i] = &orderedStatefulRule{
			concurrentProjectFilesRule: &concurrentProjectFilesRule{
				BaseRule: rules.NewBaseRule(fmt.Sprintf("stateful-%d", i), "patterns", "test", core.SeverityLow),
				ready:    &ready,
				started:  started,
				once:     &once,
				serial:   &serial,
			},
			seen: &seen[i],
		}
	}
	files := sampleContexts(t, 8)
	var wantFiles, wantPanics []string
	for _, file := range files {
		wantFiles = append(wantFiles, file.RelPath)
		for _, rule := range ruleList {
			wantPanics = append(wantPanics, file.RelPath+" "+rule.Name())
		}
	}
	counting := &statelessCounter{BaseRule: rules.NewBaseRule("counting", "patterns", "test", core.SeverityLow)}
	_, panics, err := analyzeFilesContained(files, append(ruleList, counting), core.DefaultConfig(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := int(counting.files.Load()); got != len(files) {
		t.Errorf("the stateless rule ran %d times; want once for each of %d files", got, len(files))
	}
	if serial.Load() {
		t.Fatal("stateful rules ran one after another, not concurrently")
	}
	for i, got := range seen {
		if !slices.Equal(got, wantFiles) {
			t.Errorf("rule %d saw %v; want %v", i, got, wantFiles)
		}
	}
	var gotPanics []string
	for _, p := range panics {
		gotPanics = append(gotPanics, p.file+" "+p.rule)
	}
	if !slices.Equal(gotPanics, wantPanics) {
		t.Errorf("panics %v; want %v", gotPanics, wantPanics)
	}
}

// Analysis runs rules concurrently; the reported findings and their order must
// not depend on scheduling. Run with -race to also catch shared rule state.
func TestAnalyzeFilesIsDeterministicAndRaceFree(t *testing.T) {
	cfg := core.DefaultConfig()
	allRules := rules.All()
	contexts := sampleContexts(t, 12)

	rules.ResetState(allRules)
	want := fingerprint(mustAnalyzeFiles(t, contexts, allRules, cfg, nil))
	if want == "" {
		t.Fatal("sample files produced no findings — the test would not prove anything")
	}

	for run := range 8 {
		rules.ResetState(allRules)
		got := fingerprint(mustAnalyzeFiles(t, contexts, allRules, cfg, nil))
		if got != want {
			t.Fatalf("run %d produced different findings:\nwant:\n%s\ngot:\n%s", run, want, got)
		}
	}
}

// The Go project rules run concurrently too; their findings and order must
// not depend on scheduling. Run with -race to also catch state two project
// rules share.
func TestProjectRulesAreDeterministicAndRaceFree(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
	module := t.TempDir()
	writeModuleFile(t, module, "go.mod", "module example.com/check\n\ngo 1.24\n")
	writeModuleFile(t, module, "svc/shared.go", "package svc\n\n// Shared is built everywhere.\ntype Shared struct {\n\tName    string\n\tTimeout int\n\tRetries int\n}\n")
	for i := range 4 {
		writeModuleFile(t, module, fmt.Sprintf("svc/file%d.go", i), fmt.Sprintf(`package svc

import (
	"errors"
	"fmt"
)

// Build%d builds a value from a name.
func Build%d(name string, unused int) (Shared, error) {
	if name == "" {
		return Shared{}, errors.New("empty")
	}
	fmt.Println(Shared{Name: name, Timeout: 60, Retries: %d})
	if err := run%d(); err != nil && err.Error() == "boom" {
		return Shared{}, nil
	}
	return Shared{Name: name, Timeout: 30, Retries: 3}, nil
}

func run%d() error { return nil }
`, i, i, i, i, i))
	}
	cfg := core.DefaultConfig()
	allRules := rules.All()
	prepared, err := prepareAnalysis(core.NewGoProjectLoader(), module, cfg, allRules, false)
	if err != nil {
		t.Fatal(err)
	}
	projectFindings := func() string {
		t.Helper()
		rules.ResetState(allRules)
		violations, panics, err := analyzeProjectContained(prepared.contexts, prepared.contexts, allRules, allRules, cfg, prepared.project, nil)
		if err != nil || len(panics) > 0 {
			t.Fatalf("analyze: %v %v", err, panics)
		}
		return fingerprint(violations)
	}

	want := projectFindings()
	for _, rule := range []string{"unused-param", "error-string-compare"} {
		if !strings.Contains(want, rule+"|") {
			t.Fatalf("the sample module must trip the project rule %s — the test would not prove anything:\n%s", rule, want)
		}
	}
	for run := range 4 {
		if got := projectFindings(); got != want {
			t.Fatalf("run %d produced different findings:\nwant:\n%s\ngot:\n%s", run, want, got)
		}
	}
}
