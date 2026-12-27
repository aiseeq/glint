package concurrencyrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUnboundedSyncMapRule_Metadata(t *testing.T) {
	rule := NewUnboundedSyncMapRule()
	assert.Equal(t, "unbounded-sync-map", rule.Name())
	assert.Equal(t, "patterns", rule.Category())
	assert.Equal(t, core.SeverityMedium, rule.DefaultSeverity())
	assert.False(t, rule.RequiresSSA())
}

// Репро с ревью projectD 2026-08 (№22): пакетные sync.Map доменных расписаний и
// robots.txt росли неограниченно — Store на каждый новый домен, Delete нет
// нигде в пакете. За месяцы работы демона набор доменов только растёт.
func TestUnboundedSyncMapRule_Detection(t *testing.T) {
	tests := []struct {
		name    string
		files   map[string]string
		expects []string
	}{
		{
			name: "package-level sync.Map with Store and no Delete",
			files: map[string]string{
				"cache/cache.go": `package cache

import "sync"

var domainSchedules sync.Map

// Register запоминает расписание домена
func Register(domain string, value int) {
	domainSchedules.Store(domain, value)
}

// Get возвращает расписание
func Get(domain string) (any, bool) {
	return domainSchedules.Load(domain)
}
`,
			},
			expects: []string{"domainSchedules"},
		},
		{
			// Repro: taking an entry out with LoadAndDelete shrinks the map,
			// but only Delete/CompareAndDelete/Clear were counted.
			name: "LoadAndDelete evicts",
			files: map[string]string{
				"cache/cache.go": `package cache

import "sync"

var pending sync.Map

func Put(k string, v int) { pending.Store(k, v) }

func Take(k string) (any, bool) { return pending.LoadAndDelete(k) }
`,
			},
		},
		{
			name: "Swap grows, CompareAndSwap only replaces",
			files: map[string]string{
				"cache/cache.go": `package cache

import "sync"

var swapped sync.Map

var replaced sync.Map

func Set(k string, v int) (any, bool) { return swapped.Swap(k, v) }

func Replace(k string, old, v int) bool { return replaced.CompareAndSwap(k, old, v) }
`,
			},
			expects: []string{"swapped"},
		},
		{
			name: "CompareAndDelete and Clear evict",
			files: map[string]string{
				"cache/cache.go": `package cache

import "sync"

var byKey sync.Map

var all sync.Map

func Put(k string, v int) { byKey.Store(k, v); all.Store(k, v) }

func Drop(k string, v int) bool { return byKey.CompareAndDelete(k, v) }

func Reset() { all.Clear() }
`,
			},
		},
		{
			name: "LoadOrStore also grows the map",
			files: map[string]string{
				"cache/cache.go": `package cache

import "sync"

var states sync.Map

// State отдаёт состояние домена
func State(key string) any {
	value, _ := states.LoadOrStore(key, struct{}{})
	return value
}
`,
			},
			expects: []string{"states"},
		},
		{
			name: "Delete in another file of the package makes it bounded",
			files: map[string]string{
				"cache/cache.go": `package cache

import "sync"

var schedules sync.Map

// Register запоминает расписание
func Register(key string, value int) { schedules.Store(key, value) }
`,
				"cache/sweep.go": `package cache

// Sweep вытесняет устаревшие записи
func Sweep(cutoff int64) {
	schedules.Range(func(key, value any) bool {
		schedules.Delete(key)
		return true
	})
}
`,
			},
		},
		{
			name: "Delete only in tests does not bound production growth",
			files: map[string]string{
				"cache/cache.go": `package cache

import "sync"

var schedules sync.Map

// Register запоминает расписание
func Register(key string, value int) { schedules.Store(key, value) }
`,
				"cache/cache_test.go": `package cache

import "testing"

func TestRegister(t *testing.T) {
	Register("a", 1)
	schedules.Delete("a")
}
`,
			},
			expects: []string{"schedules"},
		},
		{
			name: "local sync.Map is scoped by its function lifetime",
			files: map[string]string{
				"cache/cache.go": `package cache

import "sync"

// Collect собирает значения в локальную карту
func Collect(keys []string) int {
	var seen sync.Map
	for _, key := range keys {
		seen.Store(key, struct{}{})
	}
	count := 0
	seen.Range(func(_, _ any) bool { count++; return true })
	return count
}
`,
			},
		},
		{
			name: "read-only package sync.Map does not grow",
			files: map[string]string{
				"cache/cache.go": `package cache

import "sync"

var lookups sync.Map

// Lookup читает без записи
func Lookup(key string) (any, bool) { return lookups.Load(key) }
`,
			},
		},
		{
			name: "map escaping by pointer is left alone",
			files: map[string]string{
				"cache/cache.go": `package cache

import "sync"

var shared sync.Map

// Register запоминает значение
func Register(key string, value int) { shared.Store(key, value) }

// Expose отдаёт карту наружу — судьбу записей отсюда не видно
func Expose() *sync.Map { return &shared }
`,
			},
		},
	}

	cases := make(map[string]map[string]string, len(tests))
	for _, tt := range tests {
		cases[tt.name] = tt.files
	}
	found := rulestest.RunRuleOnCases(t, NewUnboundedSyncMapRule(), nil, cases)
	// Alone, for the first package of the module to be one the answer hangs on.
	found[tests[0].name] = rulestest.RunRuleOnFiles(t, NewUnboundedSyncMapRule(), tests[0].files)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, v := range found[tt.name] {
				name, ok := v.Context["variable"].(string)
				require.True(t, ok, "context variable must be a string")
				got = append(got, name)
			}
			assert.ElementsMatch(t, tt.expects, got)
		})
	}
}
