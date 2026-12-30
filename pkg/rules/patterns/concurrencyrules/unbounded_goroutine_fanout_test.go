package concurrencyrules

import (
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

func TestUnboundedGoroutineFanoutRule_Metadata(t *testing.T) {
	rule := NewUnboundedGoroutineFanoutRule()
	assert.Equal(t, "unbounded-goroutine-fanout", rule.Name())
	assert.Equal(t, "patterns", rule.Category())
	assert.Equal(t, core.SeverityMedium, rule.DefaultSeverity())
	assert.False(t, rule.RequiresSSA())
}

func TestUnboundedGoroutineFanoutRule_Detection(t *testing.T) {
	tests := []struct {
		name    string
		source  string
		expects []string
	}{
		{
			// Репро: обновление балансов запускало по горутине на каждый кошелёк
			// из настроек — все запросы к внешнему API уходили разом, и
			// провайдер отвечал 429 на всю пачку.
			name: "a goroutine per configured wallet, all at once",
			source: `package app

import (
	"context"
	"sync"
)

type Balances struct{ wallets []string }

func (b *Balances) fetch(ctx context.Context, addr string) int { return len(addr) }

func (b *Balances) Refresh(ctx context.Context) []int {
	var wg sync.WaitGroup
	results := make([]int, len(b.wallets))
	for i, wallet := range b.wallets {
		wg.Add(1)
		go func(idx int, addr string) {
			defer wg.Done()
			results[idx] = b.fetch(ctx, addr)
		}(i, wallet)
	}
	wg.Wait()
	return results
}
`,
			expects: []string{"app/app.go:17"},
		},
		{
			name: "semaphore in the loop or in the goroutine bounds the fan-out",
			source: `package app

import (
	"context"
	"sync"
)

func fetch(ctx context.Context, id string) {}

func All(ctx context.Context, ids []string) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for _, id := range ids {
		wg.Add(1)
		sem <- struct{}{}
		go func(id string) {
			defer wg.Done()
			defer func() { <-sem }()
			fetch(ctx, id)
		}(id)
	}
	wg.Wait()
}

func Each(ctx context.Context, ids []string) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for _, id := range ids {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			fetch(ctx, id)
		}(id)
	}
	wg.Wait()
}
`,
		},
		{
			name: "fixed small sets and worker pools",
			source: `package app

import (
	"context"
	"sync"
)

func fetch(ctx context.Context, id string) {}

func Fixed(ctx context.Context) {
	var wg sync.WaitGroup
	for _, id := range []string{"a", "b", "c"} {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			fetch(ctx, id)
		}(id)
	}
	sources := [3]string{"x", "y", "z"}
	for _, id := range sources {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			fetch(ctx, id)
		}(id)
	}
	wg.Wait()
}

func Pool(ctx context.Context, ids []string, workers int) {
	jobs := make(chan string)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				fetch(ctx, id)
			}
		}()
	}
	for _, id := range ids {
		jobs <- id
	}
	close(jobs)
	wg.Wait()
}
`,
		},
		{
			// Health checkers registered by the code: the list holds functions,
			// and its length is fixed by the program, not by data.
			name: "a goroutine per registered check function",
			source: `package app

import (
	"context"
	"sync"
)

type Checker func(ctx context.Context) error

type Health struct {
	checks []Checker
	named  map[string]Checker
}

func (h *Health) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, check := range h.checks {
		wg.Add(1)
		go func(c Checker) {
			defer wg.Done()
			_ = c(ctx)
		}(check)
	}
	for _, check := range h.named {
		wg.Add(1)
		go func(c Checker) {
			defer wg.Done()
			_ = c(ctx)
		}(check)
	}
	wg.Wait()
}
`,
		},
		{
			name: "goroutines doing only in-memory work",
			source: `package app

import "sync"

func Sum(chunks [][]int) []int {
	var wg sync.WaitGroup
	out := make([]int, len(chunks))
	for i, chunk := range chunks {
		wg.Add(1)
		go func(i int, chunk []int) {
			defer wg.Done()
			for _, v := range chunk {
				out[i] += v
			}
		}(i, chunk)
	}
	wg.Wait()
	return out
}
`,
		},
	}

	cases := make(map[string]map[string]string, len(tests))
	for _, tt := range tests {
		cases[tt.name] = map[string]string{"app/app.go": tt.source}
	}
	found := rulestest.RunRuleOnCases(t, NewUnboundedGoroutineFanoutRule(), nil, cases)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expects, patterntest.FoundLines(found[tt.name]))
		})
	}
}

// A list is fixed where the loop reads it: what it is given after the loop does
// not make it long, a list loaded on one of the paths does.
func TestUnboundedGoroutineFanoutRule_ListAssignedAgain(t *testing.T) {
	source := func(body string) map[string]string {
		return map[string]string{"app/app.go": `package app

import (
	"context"
	"sync"
)

type Hosts struct{ seen []int }

func load() []string { return nil }

func (h *Hosts) fetch(ctx context.Context, host string) int { return len(host) }

func (h *Hosts) Ping(ctx context.Context, all bool) {
	var wg sync.WaitGroup
	defer wg.Wait()
` + body + `}
`}
	}
	found := rulestest.RunRuleOnCases(t, NewUnboundedGoroutineFanoutRule(), nil, map[string]map[string]string{
		"after the loop": source(`	hosts := []string{"a", "b"}
	for _, host := range hosts {
		wg.Add(1)
		go func(host string) { defer wg.Done(); h.seen[0] = h.fetch(ctx, host) }(host)
	}
	hosts = load()
	_ = hosts
`),
		"before the loop, on one path": source(`	hosts := []string{"a", "b"}
	if all {
		hosts = load()
	}
	for _, host := range hosts {
		wg.Add(1)
		go func(host string) { defer wg.Done(); h.seen[0] = h.fetch(ctx, host) }(host)
	}
`),
		"a literal on both paths": source(`	hosts := []string{"a", "b"}
	if all {
		hosts = []string{"a", "b", "c"}
	}
	for _, host := range hosts {
		wg.Add(1)
		go func(host string) { defer wg.Done(); h.seen[0] = h.fetch(ctx, host) }(host)
	}
`),
	})
	assert.Empty(t, found["after the loop"])
	assert.NotEmpty(t, found["before the loop, on one path"])
	assert.Empty(t, found["a literal on both paths"])
}

// A map that began as a literal holds as many entries as the loop that fills it
// adds.
func TestUnboundedGoroutineFanout_MapFilledInLoop(t *testing.T) {
	const src = `package p

import (
	"context"
	"sync"
)

func run(context.Context, string) {}

func fan(ctx context.Context, hosts []string) {
	var wg sync.WaitGroup
	defer wg.Wait()
	uniq := map[string]bool{}
	FILL
	for h := range uniq {
		wg.Add(1)
		go func() { defer wg.Done(); run(ctx, h) }()
	}
}
`
	for fill, want := range map[string][]string{
		`for _, h := range hosts { uniq[h] = true }`: {"p/p.go:17"},
		`uniq["main"] = true`:                        nil,
	} {
		assert.Equal(t, want, rulestest.ProjectRulePlaces(t, NewUnboundedGoroutineFanoutRule(), map[string]string{"p/p.go": strings.Replace(src, "FILL", fill, 1)}), fill)
	}
}

// However entries get into the map, their number is not that of the literal.
func TestUnboundedGoroutineFanout_MapThatMayGrow(t *testing.T) {
	const src = `package p

import (
	"context"
	"sync"
)

func run(context.Context, string) {}

func fill(map[string]int) {}

func fan(ctx context.Context, hosts []string) {
	var wg sync.WaitGroup
	defer wg.Wait()
	uniq := map[string]int{"main": 1}
	FILL
	for h := range uniq {
		wg.Add(1)
		go func() { defer wg.Done(); run(ctx, h) }()
	}
}
`
	places := []string{"p/p.go:19"}
	for fill, want := range map[string][]string{
		`for _, h := range hosts { uniq[h]++ }`:                                     places,
		`for _, h := range hosts { uniq[h] += 2 }`:                                  places,
		`alias := uniq; for _, h := range hosts { alias[h] = 1 }`:                   places,
		`add := func(h string) { uniq[h] = 1 }; for _, h := range hosts { add(h) }`: places,
		`fill(uniq)`: places,
		`uniq["main"]++; uniq["spare"] = len(uniq); delete(uniq, "main")`: nil,
		`for _, h := range hosts { _ = uniq[h]; delete(uniq, h) }`:        nil,
	} {
		assert.Equal(t, want, rulestest.ProjectRulePlaces(t, NewUnboundedGoroutineFanoutRule(), map[string]string{"p/p.go": strings.Replace(src, "FILL", fill, 1)}), fill)
	}
}
