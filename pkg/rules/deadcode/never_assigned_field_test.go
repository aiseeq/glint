package deadcode

import (
	"maps"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
)

func analyzeNeverAssigned(t *testing.T, files map[string]string) []*core.Violation {
	t.Helper()
	violations, err := NewNeverAssignedFieldRule().AnalyzeGoProject(rulestest.Project(t, files))
	require.NoError(t, err)
	return violations
}

// Классический случай: конструктор перестал заполнять поле, читатели остались.
// Компилируется, падает на первом обращении.
func TestNeverAssignedFieldReportsDependencyDroppedFromConstructor(t *testing.T) {
	violations := analyzeNeverAssigned(t, map[string]string{
		"composer.go": `package composer

type Logger interface{ Info(string) }

type Manager interface{ Apply() }

type Composer struct {
	logger  Logger
	manager Manager
}

func New(m Manager) *Composer {
	return &Composer{manager: m}
}

func (c *Composer) Apply() {
	c.logger.Info("applied")
	c.manager.Apply()
}
`,
	})

	require.Len(t, violations, 1)
	assert.Equal(t, 8, violations[0].Line)
	assert.Contains(t, violations[0].Message, "logger")
}

// Поле, заполняемое присваиванием после конструктора, — рабочая проводка.
func TestNeverAssignedFieldAcceptsSetterAssignment(t *testing.T) {
	violations := analyzeNeverAssigned(t, map[string]string{
		"composer.go": `package composer

type Logger interface{ Info(string) }

type Composer struct {
	logger Logger
}

func New() *Composer { return &Composer{} }

func (c *Composer) SetLogger(l Logger) { c.logger = l }

func (c *Composer) Apply() { c.logger.Info("applied") }
`,
	})

	assert.Empty(t, violations)
}

func TestNeverAssignedFieldCountsExternalTestWritesOnlyForImportedExportedFields(t *testing.T) {
	tests := []struct {
		name      string
		files     map[string]string
		wantFound bool
		fieldName string
		wantFile  string
	}{
		{
			name: "external composite literal imports declaration package",
			files: map[string]string{
				"go.mod": `module payprov

go 1.26.0
`,
				"projectA/options.go": `package projectA

type Options struct { F func() }

func (o Options) Run() { o.F() }
`,
				"projectB/options_test.go": `package projectB_test

				import projectA "payprov/projectA"

func fixture() { _ = projectA.Options{F: func(){}} }
`,
			},
			fieldName: "F",
		},
		{
			name: "external composite literal imports package with raw string path",
			files: map[string]string{
				"go.mod": `module payprov

go 1.26.0
`,
				"projectA/options.go": `package projectA

type Options struct{ F func() }

func (o Options) Run() { o.F() }
`,
				"projectB/options_test.go": "package projectB_test\n\nimport `payprov/projectA`\n\nfunc fixture() { _ = projectA.Options{F: func(){}} }\n",
			},
			fieldName: "F",
		},
		{
			name: "implicit import name comes from declared package name",
			files: map[string]string{
				"go.mod": `module payprov

go 1.26.0
`,
				"proj-a/options.go": `package projectA

var F = func() {}

type Options struct{ F func() }

func (o Options) Run() { o.F() }
`,
				"projectB/options_test.go": `package projectB_test

import "payprov/proj-a"

func fixture() { projectA.F() }
`,
			},
			wantFound: true,
			fieldName: "F",
			wantFile:  "proj-a/options.go",
		},
		{
			name: "package variable selector is not a field write",
			files: map[string]string{
				"go.mod": `module payprov

go 1.26.0
`,
				"projectA/options.go": `package projectA

var F = func() {}

type Options struct{ F func() }

func (o Options) Run() { o.F() }
`,
				"projectB/options_test.go": `package projectB_test

import "payprov/projectA"

func fixture() { projectA.F() }
`,
			},
			wantFound: true,
			fieldName: "F",
			wantFile:  "projectA/options.go",
		},
		{
			name: "external composite literal assigns field of aliased struct type",
			files: map[string]string{
				"go.mod": `module payprov

go 1.26.0
`,
				"projectA/options.go": `package projectA

type Options = struct{ F func() }

func Run(o Options) { o.F() }
`,
				"projectB/options_test.go": `package projectB_test

import "payprov/projectA"

func fixture() { _ = projectA.Options{F: func(){}} }
`,
			},
			fieldName: "F",
		},
		{
			name: "external assignment imports declaration package",
			files: map[string]string{
				"go.mod": `module payprov

go 1.26.0
`,
				"projectA/options.go": `package projectA

type Options struct { F func() }

func (o Options) Run() { o.F() }
`,
				"projectB/options_test.go": `package projectB_test

				import projectA "payprov/projectA"

func fixture() { o := projectA.Options{}; o.F = func(){} }
`,
			},
			fieldName: "F",
		},
		{
			name: "sibling writer before importing test does not leak its field name",
			files: map[string]string{
				"go.mod": `module payprov

go 1.26.0
`,
				"projectA/options.go": `package projectA

type Options struct{ F func() }

func (o Options) Run() { o.F() }
`,
				"projectB/a_test.go": `package projectB_test

type Other struct{ F func() }

func writer() { _ = Other{F: func(){}} }
`,
				"projectB/b_test.go": `package projectB_test

import projectA "payprov/projectA"

func importer() { _ = projectA.Options{} }
`,
			},
			wantFound: true,
			fieldName: "F",
			wantFile:  "projectA/options.go",
		},
		{
			name: "importing test before sibling writer does not change the result",
			files: map[string]string{
				"go.mod": `module payprov

go 1.26.0
`,
				"projectA/options.go": `package projectA

type Options struct{ F func() }

func (o Options) Run() { o.F() }
`,
				"projectB/a_test.go": `package projectB_test

import projectA "payprov/projectA"

func importer() { _ = projectA.Options{} }
`,
				"projectB/b_test.go": `package projectB_test

type Other struct{ F func() }

func writer() { _ = Other{F: func(){}} }
`,
			},
			wantFound: true,
			fieldName: "F",
			wantFile:  "projectA/options.go",
		},
		{
			name: "unexported field key in another package stays unassigned",
			files: map[string]string{
				"go.mod": `module payprov

go 1.26.0
`,
				"projectA/options.go": `package projectA

type Options struct { f func() }

func (o Options) Run() { o.f() }
`,
				"projectB/options_test.go": `package projectB_test

import "payprov/projectA"

type Other struct { F func() }

type Local struct { f func() }

func fixture() { _ = Other{F: func(){}}; _ = Local{f: func(){}}; _ = projectA.Options{} }
`,
			},
			wantFound: true,
			fieldName: "f",
			wantFile:  "projectA/options.go",
		},
		{
			name: "same exported field name without importing declaration package",
			files: map[string]string{
				"projectA/options.go": `package projectA

type Options struct { F func() }

func (o Options) Run() { o.F() }
`,
				"projectB/options_test.go": `package projectB_test

type Other struct { F func() }

func fixture() { _ = Other{F: func(){}} }
`,
			},
			wantFound: true,
			fieldName: "F",
			wantFile:  "projectA/options.go",
		},
		{
			name: "same exported field name in another package is not assigned by imported package",
			files: map[string]string{
				"go.mod": `module payprov

go 1.26.0
`,
				"projectA/options.go": `package projectA

type Options struct{ F func() }

func (o Options) Run() { o.F() }
`,
				"projectD/options.go": `package projectD

type Options struct{ F func() }

func (o Options) Run() { o.F() }
`,
				"projectB/options_test.go": `package projectB_test

import "payprov/projectA"

func fixture() { _ = projectA.Options{F: func(){}} }
`,
			},
			wantFound: true,
			fieldName: "F",
			wantFile:  "projectD/options.go",
		},
		{
			name: "build-excluded non-test writer does not count",
			files: map[string]string{
				"go.mod": `module payprov

go 1.26.0
`,
				"projectA/options.go": `package projectA

type Options struct{ F func() }

func (o Options) Run() { o.F() }
`,
				"projectB/b.go": `package projectB

func Hello() {}
`,
				"projectB/b_windows.go": `//go:build windows

package projectB

import "payprov/projectA"

func winOptions() projectA.Options { return projectA.Options{F: func(){}} }
`,
			},
			wantFound: true,
			fieldName: "F",
			wantFile:  "projectA/options.go",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			violations := analyzeNeverAssigned(t, tt.files)
			if tt.wantFound {
				require.Len(t, violations, 1)
				assert.Contains(t, violations[0].Message, "."+tt.fieldName)
				assert.Equal(t, tt.wantFile, violations[0].File)
			} else {
				assert.Empty(t, violations)
			}
		})
	}
}

// projectAWithTest is a module whose projectA.Options.F is read but never
// assigned, and a projectB test file importing projectA; projectA also has a
// package variable F, so projectA.F may name either, and an unexported
// variable named like the third-party package of the tests.
func projectAWithTest(test string, extra map[string]string) map[string]string {
	files := map[string]string{
		"go.mod": "module payprov\n\ngo 1.26.0\n",
		"projectA/options.go": `package projectA

var F []func()

var Default Options

var matcher = 0

type Options struct{ F func() }

func (o Options) Run() { o.F() }
`,
		"projectB/options_test.go": test,
	}
	maps.Copy(files, extra)
	return files
}

// A test file writes a field through x.F when x is a value; x naming a package,
// the module's or a third-party one whose name differs from its path, does not.
func TestNeverAssignedFieldTellsPackageSelectorsFromValues(t *testing.T) {
	tests := []struct {
		name    string
		test    string
		extra   map[string]string
		written bool
	}{
		{
			name: "third-party package named unlike its path",
			test: `package projectB_test

import (
	"example.com/matcher/v4"

	"payprov/projectA"
)

func fixture() { _ = projectA.Options{}; _ = matcher.F(); _ = matcher.F }
`,
		},
		{
			name: "raw string import of the package",
			test: "package projectB_test\n\nimport `payprov/projectA`\n\nfunc fixture() { _ = projectA.Options{}; _ = projectA.F }\n",
		},
		{
			name: "members of an aliased import stay out of the file scope",
			test: `package projectB_test

import (
	"example.com/matcher/v4"

	pa "payprov/projectA"
)

func fixture() { _ = pa.Options{}; _ = matcher.F }
`,
		},
		{
			name: "local declared by := after the package selector",
			test: `package projectB_test

import "payprov/projectA"

func fixture() {
	{
		projectA := projectA.F
		_ = projectA
	}
	{
		var projectA = projectA.F
		_ = projectA
	}
	if projectA := projectA.F; projectA != nil {
		_ = projectA
	}
	for _, projectA := range projectA.F {
		projectA()
	}
	_ = projectA.F
}
`,
		},
		{
			name: "local named after the package",
			test: `package projectB_test

import "payprov/projectA"

//go:linkname linked
func linked()

func fixture() {
	for range 3 {
	}
	projectA := projectA.Options{}
	projectA.F = func() {}
}
`,
			written: true,
		},
		{
			name: "local var named after the package",
			test: `package projectB_test

import "payprov/projectA"

func fixture() {
	var projectA = projectA.Options{}
	projectA.F = func() {}
}
`,
			written: true,
		},
		{
			name: "parameter named after the package",
			test: `package projectB_test

import "payprov/projectA"

func fixture(projectA *projectA.Options) { projectA.F = func() {} }
`,
			written: true,
		},
		{
			name: "named result named after the package",
			test: `package projectB_test

import "payprov/projectA"

func fixture() (projectA projectA.Options) {
	projectA.F = func() {}
	return
}
`,
			written: true,
		},
		{
			name: "receiver named after the package",
			test: `package projectB_test

import "payprov/projectA"

var _ projectA.Options

type holder struct{ F func() }

func (projectA *holder) set() { projectA.F = func() {} }
`,
			written: true,
		},
		{
			name: "closure parameter named after the package",
			test: `package projectB_test

import "payprov/projectA"

var set = func(projectA *projectA.Options) { projectA.F = func() {} }
`,
			written: true,
		},
		{
			name: "range variable named after the package",
			test: `package projectB_test

import "payprov/projectA"

func fixture(all []*projectA.Options) {
	for _, projectA := range all {
		projectA.F = func() {}
	}
}
`,
			written: true,
		},
		{
			name: "package variable of another test file",
			test: `package projectB_test

import "payprov/projectA"

var _ projectA.Options

func fixture() { shared.F = func() {} }
`,
			extra: map[string]string{"projectB/vars_test.go": `package projectB_test

import "payprov/projectA"

var shared projectA.Options
`},
			written: true,
		},
		{
			name: "package variable of the tested package",
			test: `package projectB

import "payprov/projectA"

var _ projectA.Options

func fixture() { Shared.F = func() {} }
`,
			extra: map[string]string{"projectB/b.go": `package projectB

import "payprov/projectA"

var Shared projectA.Options
`},
			written: true,
		},
		{
			name: "switch init variable ends with the switch",
			test: `package projectB_test

import "payprov/projectA"

func fixture() {
	switch projectA := (projectA.Options{}); {
	default:
		projectA.Run()
	}
	_ = projectA.F
}
`,
		},
		{
			name: "case clause variable ends with the clause",
			test: `package projectB_test

import "payprov/projectA"

func fixture(n int) {
	switch n {
	case 1:
		projectA := projectA.Options{}
		projectA.Run()
	case 2:
		_ = projectA.F
	}
}
`,
		},
		{
			name: "type switch variable is not in scope in the case list",
			test: `package projectB_test

import "payprov/projectA"

func fixture(v any) {
	_ = projectA.Options{}
	switch projectA := v.(type) {
	case projectA.F:
		_ = projectA
	}
}
`,
			extra: map[string]string{"projectA/options.go": `package projectA

type F int

type Options struct{ F func() }

func (o Options) Run() { o.F() }
`},
		},
		{
			name: "type switch variable ends with the switch",
			test: `package projectB_test

import "payprov/projectA"

func fixture(v any) {
	switch projectA := v.(type) {
	case projectA.Options:
		projectA.Run()
	}
	_ = projectA.F
}
`,
		},
		{
			name: "type switch init variable ends with the switch",
			test: `package projectB_test

import "payprov/projectA"

func fixture() {
	switch projectA := (projectA.Options{}); any(projectA).(type) {
	default:
		projectA.Run()
	}
	_ = projectA.F
}
`,
		},
		{
			name: "type switch variable in a case body",
			test: `package projectB_test

import "payprov/projectA"

func fixture(v any) {
	switch projectA := v.(type) {
	case *projectA.Options:
		projectA.F = func() {}
	}
}
`,
			written: true,
		},
		{
			name: "closure writes through a captured variable",
			test: `package projectB_test

import "payprov/projectA"

func fixture() {
	projectA := projectA.Options{}
	set := func() { projectA.F = func() {} }
	set()
	projectA.Run()
}
`,
			written: true,
		},
		{
			name: "select receive variable ends with its clause",
			test: `package projectB_test

import "payprov/projectA"

func fixture(ch chan projectA.Options) {
	select {
	case projectA := <-ch:
		projectA.Run()
	default:
		_ = projectA.F
	}
	_ = projectA.F
}
`,
		},
		{
			name: "select receive variable is not in a sibling case",
			test: `package projectB_test

import "payprov/projectA"

func fixture(ch chan projectA.Options, done chan struct{}) {
	select {
	case projectA := <-ch:
		projectA.Run()
	case <-done:
		_ = projectA.F
	}
}
`,
		},
		{
			name: "select receive variable in its clause",
			test: `package projectB_test

import "payprov/projectA"

func fixture(ch chan projectA.Options) {
	select {
	case projectA := <-ch:
		projectA.F = func() {}
	}
}
`,
			written: true,
		},
		{
			name: "variable of a dot-imported package",
			test: `package projectB_test

import (
	. "example.com/assert/v2"

	. "payprov/projectA"
)

func fixture() { Default.F = func() {}; Equal() }
`,
			written: true,
		},
	}

	cases := make(map[string]map[string]string, len(tests))
	for _, tt := range tests {
		files := projectAWithTest(tt.test, tt.extra)
		delete(files, "go.mod")
		for path, source := range files {
			files[path] = strings.ReplaceAll(source, "payprov/", "example.com/rulestest/")
		}
		cases[tt.name] = files
	}
	found := rulestest.RunRuleOnCases(t, NewNeverAssignedFieldRule(), map[string]string{
		"go.mod": "module example.com/rulestest\n\ngo 1.26.0\n",
	}, cases)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			violations := found[tt.name]
			if tt.written {
				assert.Empty(t, violations)
				return
			}
			require.Len(t, violations, 1)
			assert.Contains(t, violations[0].Message, "Options.F")
			assert.Equal(t, "projectA/options.go", violations[0].File)
		})
	}
}

func TestNeverAssignedFieldSkipsProgramFixturesInTestHelperPackages(t *testing.T) {
	violations := analyzeNeverAssigned(t, map[string]string{
		"pipe/job.go": `package pipe

type Job struct {
	Watch func()
	Line  string
}

func NewJob(line string) *Job { return &Job{Watch: func() {}, Line: line} }

func (j *Job) Run() { j.Watch() }
`,
		"pipe/jobtest/scene.go": `package jobtest

import (
	"testing"
	"example.com/rulestest/pipe"
)

func Line(t *testing.T) string {
	t.Helper()
	j := &pipe.Job{Line: "scene"}
	return j.Line
}
`,
	})
	assert.Empty(t, violations, "a fixture in a test-helper package is not a program literal")
}

// Позиционный литерал не называет полей и заполняет все — из него нельзя
// заключить, что какое-то поле осталось пустым.
func TestNeverAssignedFieldAcceptsPositionalLiteral(t *testing.T) {
	violations := analyzeNeverAssigned(t, map[string]string{
		"deps.go": `package deps

type Logger interface{ Info(string) }

type Repo interface{ Get() string }

type deps struct {
	logger Logger
	repo   Repo
}

func New(l Logger, r Repo) *deps { return &deps{l, r} }

func (d *deps) Run() string {
	d.logger.Info("run")
	return d.repo.Get()
}
`,
	})

	assert.Empty(t, violations)
}

// Поле примитивного типа пропускается: отсутствие записи даёт неверное значение,
// а не панику, и такие поля штатно заполняет рефлексия (json/sql).
func TestNeverAssignedFieldIgnoresBasicTypes(t *testing.T) {
	violations := analyzeNeverAssigned(t, map[string]string{
		"row.go": `package row

type Row struct {
	name  string
	count int
}

func (r *Row) Describe() string {
	if r.count > 0 {
		return r.name
	}
	return ""
}
`,
	})

	assert.Empty(t, violations)
}

// Поле, которое никто не читает, — забота unused-field, а не этого правила.
func TestNeverAssignedFieldIgnoresUnreadField(t *testing.T) {
	violations := analyzeNeverAssigned(t, map[string]string{
		"cache.go": `package cache

type Logger interface{ Info(string) }

type Cache struct {
	logger Logger
}

func New() *Cache { return &Cache{} }
`,
	})

	assert.Empty(t, violations)
}

// Взятие адреса поля отдаёт запись наружу (sql.Scan(&r.field)) — это запись.
func TestNeverAssignedFieldAcceptsAddressOfField(t *testing.T) {
	violations := analyzeNeverAssigned(t, map[string]string{
		"scan.go": `package scan

type Row struct {
	values *[]string
}

func fill(dst **[]string) { *dst = nil }

func (r *Row) Load() int {
	fill(&r.values)
	if r.values == nil {
		return 0
	}
	return len(*r.values)
}
`,
	})

	assert.Empty(t, violations)
}

// Опциональный фильтр: указатель никто не заполняет, но каждый читатель проверяет
// на nil — это вводит в заблуждение, но не падает, и правилу здесь делать нечего.
func TestNeverAssignedFieldIgnoresNilCheckedPointer(t *testing.T) {
	violations := analyzeNeverAssigned(t, map[string]string{
		"filter.go": `package filter

type Filter struct {
	userID *string
}

func (f *Filter) Query() string {
	if f.userID == nil {
		return "all"
	}
	return "one"
}
`,
	})

	assert.Empty(t, violations)
}

// Указатель, который разыменовывают без проверки, падает так же, как интерфейс.
func TestNeverAssignedFieldReportsDereferencedPointer(t *testing.T) {
	violations := analyzeNeverAssigned(t, map[string]string{
		"holder.go": `package holder

type Inner struct{ Name string }

type Holder struct {
	inner *Inner
}

func New() *Holder { return &Holder{} }

func (h *Holder) Name() string { return h.inner.Name }
`,
	})

	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "inner")
}

func TestNeverAssignedFieldOnlyReportsPanickingFunctionAndInterfaceUses(t *testing.T) {
	violations := analyzeNeverAssigned(t, map[string]string{
		"hooks.go": `package hooks

type Service interface{ Run() }

type BorrowedFunc struct{ callback func() }
type CalledFunc struct{ callback func() }
type BorrowedInterface struct{ service Service }
type CalledInterface struct{ service Service }
type SentChannel struct{ events chan int }

func consume(any) {}
func returnService(h *BorrowedInterface) Service { return h.service }
func (h *BorrowedFunc) pass() {
	_ = struct{ callback func() }{callback: h.callback}
	consume((h.callback))
	_ = h.callback == nil
}
func (h *CalledFunc) call() { (h.callback)() }
func (h *BorrowedInterface) pass() {
	consume(h.service)
	_ = h.service == nil
}
func (h *CalledInterface) call() { h.service.Run() }
func (h *SentChannel) send() { h.events <- 1 }
`,
	})

	require.Len(t, violations, 3)
	assert.ElementsMatch(t, []any{
		"CalledFunc.callback",
		"CalledInterface.service",
		"SentChannel.events",
	}, []any{
		violations[0].Context["field"],
		violations[1].Context["field"],
		violations[2].Context["field"],
	})
}

func TestNeverAssignedFieldOnlyReportsPanickingInterfaceTypeAssertion(t *testing.T) {
	violations := analyzeNeverAssigned(t, map[string]string{
		"assertion.go": `package assertion

type Service interface{ Run() }

type Checked struct{ service Service }
type Declared struct{ service Service }
type Switched struct{ service Service }
type Asserted struct{ service Service }

func (h *Checked) check() { _, _ = h.service.(interface{ Run() }) }
func (h *Declared) check() bool {
	var _, ok = h.service.(interface{ Run() })
	return ok
}
func (h *Switched) kind() int {
	switch h.service.(type) {
	case nil:
		return 0
	}
	return 1
}
func (h *Asserted) assert() { _ = h.service.(interface{ Run() }) }
`,
	})

	require.Len(t, violations, 1)
	assert.Equal(t, "Asserted.service", violations[0].Context["field"])
}

// A decoder fills exported fields by name, without tags: a response struct
// handed to json.Unmarshal is assigned even though no statement assigns it.
func TestNeverAssignedFieldAcceptsFieldsOfDecodedType(t *testing.T) {
	violations := analyzeNeverAssigned(t, map[string]string{
		"payprov.go": `package payprov

import "encoding/json"

type Page struct{ Token string }

type Response struct {
	Meta map[string]string
	Next *Page
}

func Parse(data []byte) (string, error) {
	var r Response
	if err := json.Unmarshal(data, &r); err != nil {
		return "", err
	}
	r.Meta["seen"] = "yes"
	return r.Next.Token, nil
}
`,
	})

	assert.Empty(t, violations)
}

// Ranging over a nil slice runs zero times and reading a nil map yields the
// zero value: neither panics, so a never-assigned slice or a map that is only
// read is not a crash waiting to happen.
func TestNeverAssignedFieldIgnoresNilSliceAndMapReads(t *testing.T) {
	violations := analyzeNeverAssigned(t, map[string]string{
		"registry.go": `package registry

import "errors"

type registry struct {
	hooks []func()
	names map[string]int
}

func newRegistry() *registry { return &registry{} }

func Run() (int, error) {
	r := newRegistry()
	for _, h := range r.hooks {
		h()
	}
	n, ok := r.names["x"]
	if !ok {
		return 0, errors.New("none")
	}
	return n + len(r.names), nil
}
`,
	})

	assert.Empty(t, violations)
}

// Storing into a nil map panics: a map field nothing assigns but something
// writes into is the crash this rule exists for.
func TestNeverAssignedFieldReportsWriteIntoNilMap(t *testing.T) {
	violations := analyzeNeverAssigned(t, map[string]string{
		"registry.go": `package registry

type registry struct {
	names map[string]int
	hits  map[string]int
}

func newRegistry() *registry { return &registry{} }

func (r *registry) Add(name string) {
	r.names[name] = len(r.names)
	r.hits[name]++
}
`,
	})

	require.Len(t, violations, 2)
	assert.Contains(t, violations[0].Message, "registry.names")
	assert.Contains(t, violations[1].Message, "registry.hits")
}
