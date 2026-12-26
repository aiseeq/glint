package deadcode

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
)

func analyzeFields(t *testing.T, files map[string]string) []*core.Violation {
	t.Helper()
	violations, err := NewUnusedFieldRule().AnalyzeGoProject(rulestest.Project(t, files))
	require.NoError(t, err)
	return violations
}

// A field nothing reads and nothing writes is dead weight: it costs memory per
// instance and misleads every reader of the struct.
func TestUnusedFieldReportsNeverMentionedField(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"cache.go": `package cache

type Cache struct {
	entries map[string]string
	hits    int
}

func New() *Cache {
	return &Cache{entries: make(map[string]string)}
}

func (c *Cache) Get(key string) string {
	return c.entries[key]
}
`,
	})

	require.Len(t, violations, 1)
	assert.Equal(t, 5, violations[0].Line)
	assert.Contains(t, violations[0].Message, "hits")
}

// White-box tests assert on internal counters all the time. Test packages are
// not loaded (packages.Load runs with Tests:false), so without a fallback scan
// a field read only by its test was reported as dead.
func TestUnusedFieldAcceptsFieldReadOnlyByTest(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"cache.go": `package cache

type Cache struct {
	entries map[string]string
	hits    int
}

func New() *Cache {
	return &Cache{entries: make(map[string]string)}
}

func (c *Cache) Get(key string) string {
	c.hits++
	return c.entries[key]
}
`,
		"cache_test.go": `package cache

import "testing"

func TestGetCountsHits(t *testing.T) {
	c := New()
	c.Get("a")
	if c.hits != 1 {
		t.Fatalf("hits = %d", c.hits)
	}
}
`,
	})

	assert.Empty(t, violations, "a field read by its white-box test is not dead")
}

// A similarly named but different identifier in the test must not save the field.
func TestUnusedFieldTestMentionMustMatchWholeName(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"cache.go": `package cache

type Cache struct {
	entries map[string]string
	hits    int
}

func New() *Cache {
	return &Cache{entries: make(map[string]string)}
}

func (c *Cache) Get(key string) string {
	c.hits++
	return c.entries[key]
}
`,
		"cache_test.go": `package cache

import "testing"

func TestGet(t *testing.T) {
	hitsTotal := 0
	c := New()
	c.Get("a")
	_ = hitsTotal
	_ = c
	if testing.Short() {
		t.Skip()
	}
}
`,
	})

	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "hits")
}

// A field written but never read is a computation nobody consumes.
func TestUnusedFieldReportsWriteOnlyField(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"cache.go": `package cache

type Cache struct {
	entries map[string]string
	hits    int
}

func New() *Cache {
	return &Cache{entries: make(map[string]string), hits: 0}
}

func (c *Cache) Get(key string) string {
	c.hits++
	return c.entries[key]
}
`,
	})

	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "hits")
	assert.Contains(t, violations[0].Message, "never read")
}

func TestUnusedFieldAcceptsReadField(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"cache.go": `package cache

type Cache struct {
	entries map[string]string
	hits    int
}

func (c *Cache) Get(key string) string {
	c.hits++
	return c.entries[key]
}

func (c *Cache) Hits() int {
	return c.hits
}
`,
	})

	assert.Empty(t, violations)
}

// An exported field of an exported type is part of the package's API: the code
// that reads it may live outside the analyzed tree.
func TestUnusedFieldIgnoresExportedField(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"cache.go": `package cache

type Stats struct {
	Hits   int
	Misses int
}

func New() *Stats {
	return &Stats{}
}
`,
	})

	assert.Empty(t, violations)
}

// Exported settings are judged inside the module, including reads from an
// external test package in the same directory.
func TestUnusedFieldAcceptsExportedFieldReadFromExternalTestPackage(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"cache.go": `package cache

type CacheConfig struct {
	Endpoint string
}
`,
		"cache_test.go": `package cache_test

import (
	"testing"
	cache "example.com/rulestest"
)

func TestExternalRead(t *testing.T) {
	config := cache.CacheConfig{}
	_ = config.Endpoint
}
`,
	})

	assert.Empty(t, violations)
}

// Serialization fills and reads tagged fields without naming them in code.
func TestUnusedFieldIgnoresTaggedField(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"cache.go": `package cache

type entry struct {
	key   string ` + "`json:\"key\"`" + `
	value string
}

func New() *entry {
	return &entry{}
}

func (e *entry) Value() string { return e.value }
`,
	})

	assert.Empty(t, violations)
}

// An embedded field provides the methods of its type; nothing has to mention it.
func TestUnusedFieldIgnoresEmbeddedField(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"cache.go": `package cache

import "sync"

type Cache struct {
	sync.Mutex
	value int
}

func (c *Cache) Set(v int) {
	c.Lock()
	defer c.Unlock()
	c.value = v
}

func (c *Cache) Get() int {
	return c.value
}
`,
	})

	assert.Empty(t, violations)
}

// A blank field is padding or alignment, never meant to be used.
func TestUnusedFieldIgnoresBlankField(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"cache.go": `package cache

type Cache struct {
	_     [0]func()
	value int
}

func (c *Cache) Get() int { return c.value }
`,
	})

	assert.Empty(t, violations)
}

// A type that is only ever constructed reaches its fields through the literal.
func TestUnusedFieldCountsLiteralKeyAsWrite(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"cache.go": `package cache

type entry struct {
	value string
}

func New(v string) *entry {
	return &entry{value: v}
}
`,
	})

	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "never read")
}

// Repro from glint itself: a struct used as a map key has every field read by
// the runtime when it hashes and compares it, so no field of it is dead.
func TestUnusedFieldIgnoresStructUsedAsMapKey(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"cache.go": `package cache

type key struct {
	file string
	line int
}

func Dedupe(files []string, lines []int) int {
	seen := make(map[key]bool)
	for i, f := range files {
		seen[key{file: f, line: lines[i]}] = true
	}
	return len(seen)
}
`,
	})

	assert.Empty(t, violations)
}

// Comparing two values reads every field just as hashing does.
func TestUnusedFieldIgnoresComparedStruct(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"cache.go": `package cache

type point struct {
	x int
	y int
}

func Same(a, b point) bool {
	return a == b
}
`,
	})

	assert.Empty(t, violations)
}

// A struct handed over as an empty interface is compared or hashed as the
// interface's dynamic value: a context key, a key of a map[any]. Every field
// is read then, although no selector names it.
func TestUnusedFieldIgnoresStructPassedAsEmptyInterface(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"cache.go": `package cache

type ctxKey struct{ name string }

type entryKey struct{ literal bool }

var values = map[any]int{}

func store(key any, v int) { values[key] = v }

func Save(v int) {
	store(ctxKey{name: "user"}, v)
	values[entryKey{literal: true}] = v
}
`,
	})

	assert.Empty(t, violations)
}

// Formatting or logging a struct through ...any prints its fields and uses
// none of them.
func TestUnusedFieldReportsStructPassedToVariadicAny(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"cache.go": `package cache

import "fmt"

type settings struct{ retries int }

func Describe() string { return fmt.Sprint(settings{retries: 3}) }
`,
	})

	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "retries")
}

// An interface with methods is used through them: the methods read what they
// need, and a field no method reads stays dead.
func TestUnusedFieldReportsStructPassedAsMethodInterface(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"cache.go": `package cache

type namer interface{ Name() string }

type user struct {
	name  string
	cache string
}

func (u user) Name() string { return u.name }

func show(n namer) string { return n.Name() }

func Show() string { return show(user{name: "a", cache: "b"}) }
`,
	})

	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "cache")
}

func TestUnusedFieldReportsWrittenUnreadRequestField(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"api/request.go": `package api

type CompleteRequest struct {
	ID string ` + "`json:\"id\"`" + `
	Note string ` + "`json:\"note\"`" + `
}

func handle() {
	req := &CompleteRequest{ID: "x", Note: "operator note"}
	complete(req)
}

func complete(req *CompleteRequest) { _ = req.ID }
`,
	})
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "CompleteRequest.Note")
}

func TestUnusedFieldAcceptsRequestSerializedThroughInterface(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"api/request.go": `package api

type CreateRequest struct {
	Payload string ` + "`json:\"payload\"`" + `
}

func postJSONCall(body any) {}

func send(req *CreateRequest) { postJSONCall(req) }

func handle() { send(&CreateRequest{Payload: "value"}) }
`,
	})
	assert.Empty(t, violations)
}

func TestUnusedFieldAcceptsMarshalledRequest(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"api/request.go": `package api

import "encoding/json"

type CreateRequest struct {
	Payload string ` + "`json:\"payload\"`" + `
}

func encode() ([]byte, error) {
	return json.Marshal(&CreateRequest{Payload: "value"})
}
`,
	})
	assert.Empty(t, violations)
}

func TestUnusedFieldReportsCollectedFieldDespiteTestFormatting(t *testing.T) {
	root, contexts := rulestest.Module(t, map[string]string{
		"data/rows.go": `package data

type Row struct { label string }

func collect() []Row { return []Row{{label: "x"}} }
`,
		"data/rows_test.go": `package data

import "testing"

func TestCollect(t *testing.T) { t.Logf("rows: %+v", collect()) }
`,
	})
	project, err := core.LoadGoProject(root, contexts, core.GoProjectOptions{ListPackages: rulestest.ListPackages})
	require.NoError(t, err)

	violations, err := NewUnusedFieldRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "Row.label")
}

func TestUnusedFieldReportsRequestFieldDespiteSameNameOnOtherTypeInTest(t *testing.T) {
	root, contexts := rulestest.Module(t, map[string]string{
		"api/request.go": `package api

type CreateRequest struct {
	Payload string ` + "`json:\"payload\"`" + `
}

func build() *CreateRequest { return &CreateRequest{Payload: ""} }

type Event struct { Payload string }
`,
		"api/request_test.go": `package api

import "testing"

func TestEvent(t *testing.T) { _ = Event{Payload: "x"}.Payload }
`,
	})
	project, err := core.LoadGoProject(root, contexts, core.GoProjectOptions{ListPackages: rulestest.ListPackages})
	require.NoError(t, err)

	violations, err := NewUnusedFieldRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "CreateRequest.Payload")
}

func TestUnusedFieldAcceptsLiveAndUnfilledRequestAndOtherTaggedType(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"api/request.go": `package api

type CompleteRequest struct {
	Note string ` + "`json:\"note\"`" + `
	Other string ` + "`json:\"other\"`" + `
}

type Record struct { Note string ` + "`json:\"note\"`" + ` }

func handle(req *CompleteRequest) {
	complete(req)
	_ = &CompleteRequest{}
	_ = &Record{Note: "stored elsewhere"}
}

func complete(req *CompleteRequest) { _ = req.Note }
`,
	})
	assert.Empty(t, violations)
}

func TestUnusedFieldMetadata(t *testing.T) {
	rule := NewUnusedFieldRule()
	assert.Equal(t, "unused-field", rule.Name())
	assert.Equal(t, "deadcode", rule.Category())
	assert.False(t, rule.RequiresSSA())
	assert.Nil(t, rule.AnalyzeFile(nil))
}

func TestUnusedFieldRejectsNilProject(t *testing.T) {
	_, err := NewUnusedFieldRule().AnalyzeGoProject(nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nil Go project context")
}

// Внутри метода generic-типа обращение c.field даёт поле инстанцированной структуры —
// это другой *types.Var, чем объявление. Пока ключом был указатель, каждое такое чтение
// терялось и любое generic-поле объявлялось мёртвым.
func TestUnusedFieldSeesReadsInsideGenericType(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"cache.go": `package cache

type box[T any] struct {
	fetch func() T
	val   T
	dead  int
}

func (b *box[T]) get() T {
	b.val = b.fetch()
	return b.val
}
`,
	})

	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "dead")
}

// Generic-тип, инстанцированный извне: чтение через конкретный аргумент типа тоже
// должно засчитываться объявленному полю.
func TestUnusedFieldSeesReadsThroughInstantiatedGeneric(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"cache.go": `package cache

type pair[T any] struct {
	first  T
	second T
}

func firstOf(p *pair[string]) string {
	return p.first
}
`,
	})

	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "second")
}

// Repro from a real project: six behaviour options were set in the literals of
// a registry and read nowhere, so the code paths behind them were unreachable.
// A composite literal counts as use for the compiler and for deadcode tools,
// which is why the settings survived so long.
func TestUnusedFieldReportsOptionFieldOnlyWritten(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"tactics.go": `package tactics

type Opts struct {
	Wave     int
	MacroAt  int
}

var registry = map[string]Opts{
	"rush":  {Wave: 6, MacroAt: 3},
	"macro": {Wave: 0, MacroAt: 1},
}

func waveOf(name string) int {
	return registry[name].Wave
}
`,
	})

	require.Len(t, violations, 1)
	assert.Equal(t, 5, violations[0].Line)
	assert.Contains(t, violations[0].Message, "MacroAt")
	assert.Contains(t, violations[0].Message, "is set but never read")
}

// A setting nothing sets and nothing reads is declared and forgotten: the
// message must not claim it is set.
func TestUnusedFieldReportsSettingNeitherSetNorRead(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"feed.go": `package feed

type Config struct {
	Limit    int
	Keywords []string
}

func Limit(cfg Config) int {
	return cfg.Limit
}
`,
	})

	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "Config.Keywords is never set nor read")
	assert.NotContains(t, violations[0].Message, "is set but")
}

// An exported field of an ordinary struct may well be read outside the analyzed
// tree; only settings types are checked, where a field nobody reads means the
// setting does nothing.
func TestUnusedFieldAcceptsExportedFieldOfPlainStruct(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"model.go": `package model

type Order struct {
	ID     string
	Amount int
}

func New(id string) Order {
	return Order{ID: id, Amount: 1}
}
`,
	})

	assert.Empty(t, violations)
}

// A setting that is read somewhere is doing its job.
func TestUnusedFieldAcceptsReadOptionField(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"tactics.go": `package tactics

type Settings struct {
	Wave int
}

var defaults = Settings{Wave: 6}

func wave() int { return defaults.Wave }
`,
	})

	assert.Empty(t, violations)
}

// A setting the program never reads itself is still read by the encoder when
// the struct is marshalled — the value leaves the process, so the field is not
// dead.
func TestUnusedFieldAcceptsMarshalledSettingType(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"report.go": `package report

import "encoding/json"

type ExportOptions struct {
	Format string
}

func Dump() ([]byte, error) {
	return json.Marshal(ExportOptions{Format: "csv"})
}
`,
	})

	assert.Empty(t, violations)
}

// A map keyed by an instantiated generic struct hashes the fields of that
// instance: the fields of the generic declaration are read.
func TestUnusedFieldIgnoresGenericStructUsedAsMapKey(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"dedup.go": `package dedup

type pair[K comparable] struct {
	left  K
	right K
}

func Seen(a, b int) bool {
	seen := map[pair[int]]bool{}
	k := pair[int]{left: a, right: b}
	if seen[k] {
		return true
	}
	seen[k] = true
	return false
}
`,
	})

	assert.Empty(t, violations)
}

// Comparing a struct compares the structs and arrays nested in it, field by
// field, all the way down.
func TestUnusedFieldIgnoresFieldsOfNestedComparedStruct(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"same.go": `package same

type cell struct{ v int }

type inner struct {
	id    int
	cells [2]cell
}

type outer struct {
	in   inner
	name string
}

func Same(a, b int) bool {
	x := outer{in: inner{id: a}, name: "x"}
	y := outer{in: inner{id: b}, name: "x"}
	return x == y
}
`,
	})

	assert.Empty(t, violations)
}

// A field read only by a test that the configuration excluded from analysis
// is still read: excluding a file hides its findings, not its references.
func TestUnusedFieldCountsTestFileExcludedFromAnalysis(t *testing.T) {
	root, contexts := rulestest.Module(t, map[string]string{
		"p/worker.go":      "package p\n\ntype worker struct {\n\tlimit int\n\tspare int\n}\n\nfunc New() *worker { return &worker{limit: 3, spare: 1} }\n",
		"p/worker_test.go": "package p\n\nimport \"testing\"\n\nfunc TestLimit(t *testing.T) { _ = New().limit }\n",
	})
	analyzed := make([]*core.FileContext, 0, len(contexts))
	for _, fileCtx := range contexts {
		if !fileCtx.IsTestFile() {
			analyzed = append(analyzed, fileCtx)
		}
	}
	project, err := core.LoadGoProject(root, analyzed, core.GoProjectOptions{ListPackages: rulestest.ListPackages})
	require.NoError(t, err)

	violations, err := NewUnusedFieldRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "spare")
}

// A filter field callers set and nothing reads: the caller asking for
// records created after a date gets them all.
func TestUnusedFieldReportsUnreadFilterField(t *testing.T) {
	violations := analyzeFields(t, map[string]string{
		"history.go": `package history

import "time"

type HistoryFilters struct {
	Kind         string     ` + "`json:\"kind\"`" + `
	CreatedAfter *time.Time ` + "`json:\"createdAfter\"`" + `
}

type Record struct {
	Kind string
}

func Apply(records []Record, f *HistoryFilters) []Record {
	var out []Record
	for _, r := range records {
		if f.Kind == "" || r.Kind == f.Kind {
			out = append(out, r)
		}
	}
	return out
}

func Today(records []Record, start time.Time) []Record {
	return Apply(records, &HistoryFilters{CreatedAfter: &start})
}
`,
	})

	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "CreatedAfter")
}

// A generic function with a comparable type parameter compares its values
// whole, as == does: slices.Contains(seen, p), a has of the project's own.
func TestUnusedFieldIgnoresStructComparedByGeneric(t *testing.T) {
	bodies := map[string]string{
		"slices.Contains":     "slices.Contains(seen, p)",
		"slices.Compact":      "len(slices.Compact(seen)) > 0",
		"function of its own": "has(seen, p)",
		"explicit argument":   "has[point](seen, p)",
		"nested in another":   "has([][2]point{{p, p}}, [2]point{p, p})",
		"generic type":        "(set[point]{}).empty()",
	}
	cases := make(map[string]map[string]string, len(bodies))
	for name, body := range bodies {
		cases[name] = map[string]string{"cache.go": `package cache

import "slices"

type point struct {
	x int
	y int
}

type set[T comparable] map[T]bool

func (s set[T]) empty() bool { return len(s) == 0 }

func has[T comparable](xs []T, x T) bool { return slices.Index(xs, x) >= 0 }

func Known(seen []point, x, y int) bool {
	p := point{x: x, y: y}
	seen = append(seen, p)
	return ` + body + `
}
`}
	}
	found := rulestest.RunRuleOnCases(t, NewUnusedFieldRule(), nil, cases)
	for name := range bodies {
		t.Run(name, func(t *testing.T) {
			assert.Empty(t, found[name])
		})
	}
}

// A type parameter without a constraint compares nothing.
func TestUnusedFieldReportsStructCopiedByGeneric(t *testing.T) {
	violations := analyzeFields(t, map[string]string{"cache.go": `package cache

import "slices"

type point struct {
	x int
	y int
}

func Copy(xs []int) int {
	var seen []point
	for _, x := range xs {
		seen = append(seen, point{x: x, y: x})
	}
	return len(slices.Clone(seen))
}
`})

	assert.Len(t, violations, 2)
}
