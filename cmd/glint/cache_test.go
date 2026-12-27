package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/patterns/frontendrules"
	"github.com/aiseeq/glint/pkg/rules/patterns/qarules"
	"github.com/aiseeq/glint/pkg/rules/patterns/shellrules"
)

// countingRule reports one finding per file and counts how often it runs.
type countingRule struct {
	*rules.BaseRule
	calls        atomic.Int32
	readsOthers  bool
	contextValue int
}

type indexedFindingRule struct {
	*rules.BaseRule
	indexCalls int
	fileCalls  int
	value      string
}

func (r *indexedFindingRule) ResetState()                         { r.indexCalls = 0 }
func (r *indexedFindingRule) UseProjectFiles([]*core.FileContext) { r.indexCalls++ }
func (*indexedFindingRule) RootFilesOnlyProjectFiles()            {}
func (r *indexedFindingRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	r.fileCalls++
	return []*core.Violation{r.CreateViolation(ctx.RelPath, 1, "indexed finding "+r.value)}
}

type subsetIndexedFindingRule struct{ *indexedFindingRule }

func (*subsetIndexedFindingRule) RootCacheFile(ctx *core.FileContext) bool {
	return ctx.IsTypeScriptFile()
}

func (r *subsetIndexedFindingRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if !r.RootCacheFile(ctx) {
		return nil
	}
	return r.indexedFindingRule.AnalyzeFile(ctx)
}

type excludedInputFindingRule struct{ *indexedFindingRule }

func (*excludedInputFindingRule) ProjectFilesCacheExclusion() string {
	return "depends on external state"
}

type diskInputFindingRule struct{ *indexedFindingRule }

func (*diskInputFindingRule) ReadsOtherFiles() bool { return true }

type externalToolFindingRule struct{ *indexedFindingRule }

func (*externalToolFindingRule) CheckTools([]*core.FileContext) error { return nil }

func runIndexedCached(t *testing.T, dir string, rule rules.Rule, root, run []*core.FileContext) core.ViolationList {
	t.Helper()
	return runIndexedCachedRoot(t, dir, "/project", rule, root, run)
}

func runIndexedCachedRoot(t *testing.T, dir, projectRoot string, rule rules.Rule, root, run []*core.FileContext) core.ViolationList {
	t.Helper()
	cache, err := openResultCache(dir, projectRoot, nil, "build", "stamp")
	require.NoError(t, err)
	cache.keyProject("", "test-inputs", nil, []rules.Rule{rule}, "")
	cfg := core.DefaultConfig()
	rootRules := append(rules.GetEnabled(cfg, false), rule)
	got, panics, err := analyzeProjectContained(run, root, []rules.Rule{rule}, rootRules, cfg, nil, cache)
	require.NoError(t, err)
	require.Empty(t, panics)
	require.NoError(t, cache.save())
	return got
}

func runIndexedUncached(t *testing.T, rule rules.Rule, root, run []*core.FileContext) core.ViolationList {
	t.Helper()
	cfg := core.DefaultConfig()
	rootRules := append(rules.GetEnabled(cfg, false), rule)
	got, panics, err := analyzeProjectContained(run, root, []rules.Rule{rule}, rootRules, cfg, nil, nil)
	require.NoError(t, err)
	require.Empty(t, panics)
	return got
}

func newIndexedFindingRule() *indexedFindingRule {
	return &indexedFindingRule{BaseRule: rules.NewBaseRule("indexed-finding", "patterns", "test indexed results", core.SeverityMedium)}
}

func newIndexedFindingRuleWithValue(value string) *indexedFindingRule {
	rule := newIndexedFindingRule()
	rule.value = value
	return rule
}

func TestProjectFileRuleFindingsAreReusedForUnchangedRoot(t *testing.T) {
	dir := t.TempDir()
	root := []*core.FileContext{goContext(t, "a.go", "package a\n"), goContext(t, "b.go", "package b\n")}
	firstRule := newIndexedFindingRule()
	want := runIndexedCached(t, dir, firstRule, root, root)
	require.Equal(t, 1, firstRule.indexCalls)
	require.Equal(t, 2, firstRule.fileCalls)

	secondRule := newIndexedFindingRule()
	got := runIndexedCached(t, dir, secondRule, root, root)
	assert.Equal(t, fingerprint(want), fingerprint(got))
	assert.Zero(t, secondRule.indexCalls, "the hit skips building the index")
	assert.Zero(t, secondRule.fileCalls, "the hit skips the per-file rule")
}

func TestPartialProjectFileRunDoesNotReplaceWholeRootFindings(t *testing.T) {
	dir := t.TempDir()
	root := []*core.FileContext{goContext(t, "a.go", "package a\n"), goContext(t, "b.go", "package b\n")}
	full := newIndexedFindingRule()
	want := runIndexedCached(t, dir, full, root, root)

	changed := []*core.FileContext{root[0], goContext(t, "b.go", "package b // changed\n")}
	partialRule := newIndexedFindingRule()
	partial := runIndexedCached(t, dir, partialRule, changed, []*core.FileContext{changed[0]})
	require.Len(t, partial, 1)
	assert.Equal(t, 1, partialRule.indexCalls, "changed root input reruns on a partial request")

	lastRule := newIndexedFindingRule()
	got := runIndexedCached(t, dir, lastRule, changed, changed)
	assert.Equal(t, fingerprint(want), fingerprint(got))
	assert.Equal(t, 1, lastRule.indexCalls, "partial result was not written as a whole-root result")
	assert.Equal(t, fingerprint(runIndexedUncached(t, newIndexedFindingRule(), changed, changed)), fingerprint(got))
}

func TestProjectFilesWithExternalInputsMatchUncachedResults(t *testing.T) {
	root := []*core.FileContext{goContext(t, "a.go", "package a\n")}
	for _, test := range []struct {
		name string
		make func(value string) rules.Rule
	}{
		{name: "environment, git, time, or external file", make: func(value string) rules.Rule {
			return &excludedInputFindingRule{indexedFindingRule: newIndexedFindingRuleWithValue(value)}
		}},
		{name: "disk files and symlink targets", make: func(value string) rules.Rule {
			return &diskInputFindingRule{indexedFindingRule: newIndexedFindingRuleWithValue(value)}
		}},
		{name: "external program", make: func(value string) rules.Rule {
			return &externalToolFindingRule{indexedFindingRule: newIndexedFindingRuleWithValue(value)}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			first := test.make("old input")
			runIndexedCached(t, dir, first, root, root)
			second := test.make("changed input")
			got := runIndexedCached(t, dir, second, root, root)
			want := runIndexedUncached(t, test.make("changed input"), root, root)
			assert.Equal(t, fingerprint(want), fingerprint(got))
		})
	}
}

func newCountingRule(name string, readsOthers bool) *countingRule {
	return &countingRule{
		BaseRule:     rules.NewBaseRule(name, "patterns", "counts its runs", core.SeverityMedium),
		readsOthers:  readsOthers,
		contextValue: 7,
	}
}

func (r *countingRule) ReadsOtherFiles() bool { return r.readsOthers }

func (r *countingRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	r.calls.Add(1)
	v := r.CreateViolation(ctx.RelPath, 1, "seen "+ctx.Lines[0])
	v.WithContext("count", r.contextValue)
	v.WithContext("pattern", "counting")
	return []*core.Violation{v}
}

func runCached(t *testing.T, dir, stamp string, contexts []*core.FileContext, list []rules.Rule) (core.ViolationList, *resultCache) {
	t.Helper()
	cache, err := openResultCache(dir, "/project", nil, "build", stamp)
	require.NoError(t, err)
	violations, err := analyzeFiles(contexts, list, core.DefaultConfig(), nil, cache)
	require.NoError(t, err)
	require.NoError(t, cache.save())
	return violations, cache
}

func runSubsetIndexedCached(t *testing.T, dir, version, value, path string) (core.ViolationList, bool, *subsetIndexedFindingRule) {
	t.Helper()
	cfg := core.DefaultConfig()
	contexts := []*core.FileContext{
		core.NewFileContext("/project/"+path, "/project", []byte("const value = 1\n"), cfg),
	}
	rule := &subsetIndexedFindingRule{newIndexedFindingRuleWithValue(value)}
	list := []rules.Rule{rule}
	cache, err := openResultCache(dir, "/project", nil, "build", "stamp")
	require.NoError(t, err)
	cache.ruleFingerprints[reflect.TypeFor[subsetIndexedFindingRule]().PkgPath()] = version
	cache.keyProject("", "same-inputs", nil, list, "")
	found, panics, err := analyzeProjectContained(contexts, contexts, list, append(rules.GetEnabled(cfg, false), rule), cfg, nil, cache)
	require.NoError(t, err)
	require.Empty(t, panics)
	hit := cache.rootRuleReusable(rule)
	require.NoError(t, cache.save())
	return found, hit, rule
}

func TestRootSubsetCacheInvalidatesChangedRuleFingerprint(t *testing.T) {
	dir := t.TempDir()
	first, hit, _ := runSubsetIndexedCached(t, dir, "rule-v1", "old", "view.ts")
	require.False(t, hit)
	require.Len(t, first, 1)
	require.Equal(t, "indexed finding old", first[0].Message)
	second, hit, rule := runSubsetIndexedCached(t, dir, "rule-v2", "new", "view.ts")
	require.False(t, hit, "a new rule fingerprint must invalidate the subset")
	require.Equal(t, 1, rule.indexCalls)
	require.Len(t, second, 1)
	require.Equal(t, "indexed finding new", second[0].Message)
}

func TestRootSubsetCacheInvalidatesRenamedFile(t *testing.T) {
	dir := t.TempDir()
	first, hit, _ := runSubsetIndexedCached(t, dir, "rule-v1", "same", "old.ts")
	require.False(t, hit)
	require.Len(t, first, 1)
	require.Equal(t, "old.ts", first[0].File)
	second, hit, rule := runSubsetIndexedCached(t, dir, "rule-v1", "same", "new.ts")
	require.False(t, hit, "a renamed input must invalidate the subset")
	require.Equal(t, 1, rule.indexCalls)
	require.Len(t, second, 1)
	require.Equal(t, "new.ts", second[0].File)
}

func TestRootSubsetCacheRetainsAndInvalidatesFindings(t *testing.T) {
	dir := t.TempDir()
	cfg := core.DefaultConfig()
	files := func(goCode, typeCode string) []*core.FileContext {
		return []*core.FileContext{
			goContext(t, "a.go", goCode),
			core.NewFileContext("/project/types.ts", "/project", []byte(typeCode), cfg),
			core.NewFileContext("/project/view.ts", "/project", []byte("export function displayStatus(w: Item): string {\n if (w.status === 'pending' || w.status === 'approved') return 'pending'\n return 'done'\n}\n"), cfg),
		}
	}
	run := func(inputs string, contexts []*core.FileContext, cached bool) (core.ViolationList, bool) {
		rule := frontendrules.NewTSDerivedFieldRecomputedRule()
		list := []rules.Rule{rule}
		var cache *resultCache
		if cached {
			var err error
			cache, err = openResultCache(dir, "/project", nil, "build", "stamp")
			require.NoError(t, err)
			cache.keyProject("", inputs, nil, list, "")
		}
		found, panics, err := analyzeProjectContained(contexts, contexts, list, append(rules.GetEnabled(cfg, false), rule), cfg, nil, cache)
		require.NoError(t, err)
		require.Empty(t, panics)
		hit := cache != nil && cache.rootRuleReusable(rule)
		if cache != nil {
			require.NoError(t, cache.save())
		}
		return found, hit
	}
	withGroup := "interface Item { status: string; statusGroup: string }\n"
	first, hit := run("go-before", files("package a\n", withGroup), true)
	require.False(t, hit)
	require.Len(t, first, 1)
	changedGo := files("package a // edited\n", withGroup)
	second, hit := run("go-after", changedGo, true)
	require.True(t, hit)
	full, _ := run("", changedGo, false)
	require.Equal(t, fingerprint(full), fingerprint(second))
	changedType := files("package a // edited\n", "interface Item { status: string }\n")
	third, hit := run("go-after", changedType, true)
	require.False(t, hit)
	full, _ = run("", changedType, false)
	require.Empty(t, third)
	require.Equal(t, fingerprint(full), fingerprint(third))
}

func TestResultCacheReusesFindingsOfUnchangedFiles(t *testing.T) {
	dir := t.TempDir()
	local := newCountingRule("counting-local", false)
	reader := newCountingRule("counting-reader", true)
	list := []rules.Rule{local, reader}
	contexts := []*core.FileContext{
		goContext(t, "a.go", "package a\n"),
		goContext(t, "b.go", "package b\n"),
	}

	first, _ := runCached(t, dir, "stamp-1", contexts, list)
	require.Equal(t, int32(2), local.calls.Load())

	second, cache := runCached(t, dir, "stamp-1", contexts, list)
	assert.Equal(t, int32(2), local.calls.Load(), "an unchanged file is not analyzed again")
	assert.Equal(t, int32(4), reader.calls.Load(), "a rule that reads other files always runs")
	assert.Equal(t, 2, cache.reused)
	assert.Equal(t, fingerprint(first), fingerprint(second))
	for _, v := range second {
		assert.IsType(t, 0, v.Context["count"], "context values keep their type")
	}

	second[0].Message = "changed by a caller"
	third, _ := runCached(t, dir, "stamp-1", contexts, list)
	assert.Equal(t, fingerprint(first), fingerprint(third), "callers get copies, not the stored findings")

	contexts[1] = goContext(t, "b.go", "package b // edited\n")
	runCached(t, dir, "stamp-1", contexts, list)
	assert.Equal(t, int32(3), local.calls.Load(), "only the edited file is analyzed again")

	runCached(t, dir, "stamp-2", contexts, list)
	assert.Equal(t, int32(5), local.calls.Load(), "another stamp discards the cache")
}

func TestResultCacheInvalidatesOnlyRulesWithChangedFingerprint(t *testing.T) {
	dir := t.TempDir()
	rule := newCountingRule("fingerprinted", false)
	ctx := []*core.FileContext{goContext(t, "a.go", "package a\n")}
	run := func(fingerprint string) core.ViolationList {
		cache, err := openResultCache(dir, "/project", nil, "build", "stamp")
		require.NoError(t, err)
		cache.ruleFingerprints[reflect.TypeFor[countingRule]().PkgPath()] = fingerprint
		got, err := analyzeFiles(ctx, []rules.Rule{rule}, core.DefaultConfig(), nil, cache)
		require.NoError(t, err)
		require.NoError(t, cache.save())
		return got
	}

	first := run("package-A")
	firstInfo, err := os.Stat(stampedResultCachePath(dir, "/project", "build", "stamp"))
	require.NoError(t, err)
	second := run("package-B")
	secondInfo, err := os.Stat(stampedResultCachePath(dir, "/project", "build", "stamp"))
	require.NoError(t, err)
	assert.False(t, os.SameFile(firstInfo, secondInfo), "a changed rule fingerprint replaces the cache")
	assert.Equal(t, fingerprint(first), fingerprint(second))
	uncached, err := analyzeFiles(ctx, []rules.Rule{newCountingRule("fingerprinted", false)}, core.DefaultConfig(), nil, nil)
	require.NoError(t, err)
	assert.Equal(t, fingerprint(uncached), fingerprint(second), "changed rule findings match a full run")
	assert.Equal(t, int32(2), rule.calls.Load(), "a package change reruns its findings")
	third := run("package-B")
	assert.Equal(t, fingerprint(second), fingerprint(third))
	assert.Equal(t, int32(2), rule.calls.Load(), "the rebuilt package now reuses its findings")
}

func TestResultCacheChangedStampRewritesAndMatchesUncached(t *testing.T) {
	dir := t.TempDir()
	ctx := []*core.FileContext{goContext(t, "a.go", "package a\n")}
	rule := newCountingRule("counting-local", false)
	first, cache := runCached(t, dir, "config-A", ctx, []rules.Rule{rule})
	firstInfo, err := os.Stat(cache.path)
	require.NoError(t, err)
	second, nextCache := runCached(t, dir, "config-B", ctx, []rules.Rule{newCountingRule("counting-local", false)})
	secondInfo, err := os.Stat(nextCache.path)
	require.NoError(t, err)
	assert.False(t, os.SameFile(firstInfo, secondInfo), "a changed config stamp replaces the cache")
	assert.Equal(t, fingerprint(first), fingerprint(second))
	uncached, err := analyzeFiles(ctx, []rules.Rule{newCountingRule("counting-local", false)}, core.DefaultConfig(), nil, nil)
	require.NoError(t, err)
	assert.Equal(t, fingerprint(uncached), fingerprint(second), "changed config findings match a full run")
}

func TestResultCacheEmitsOnlyEnabledRuleFindings(t *testing.T) {
	dir := t.TempDir()
	removed := newCountingRule("removed-rule", false)
	active := newCountingRule("active-rule", false)
	ctx := []*core.FileContext{goContext(t, "a.go", "package a\n")}
	runCached(t, dir, "stamp", ctx, []rules.Rule{removed})
	got, _ := runCached(t, dir, "stamp", ctx, []rules.Rule{active})
	require.Len(t, got, 1)
	assert.Equal(t, active.Name(), got[0].Rule)
}

func TestRestrictedRunPreservesFullRunCache(t *testing.T) {
	dir := t.TempDir()
	contexts := []*core.FileContext{goContext(t, "a.go", "package a\n"), goContext(t, "b.go", "package b\n")}
	full := newCountingRule("full-rule", false)
	restricted := newCountingRule("restricted-rule", true)
	run := func(stamp string, rule *countingRule) *resultCache {
		_, cache := runCached(t, dir, stamp, contexts, []rules.Rule{rule})
		return cache
	}

	first := run("loader", full)
	assert.Zero(t, first.reused)
	assert.Equal(t, int32(2), full.calls.Load())

	second, err := openResultCache(dir, "/project", nil, "build", "loader")
	require.NoError(t, err)
	_, err = analyzeFiles(contexts, []rules.Rule{restricted}, core.DefaultConfig(), nil, second)
	require.NoError(t, err)
	require.NoError(t, second.save())
	assert.Equal(t, int32(2), restricted.calls.Load())

	third := run("loader", full)
	assert.Equal(t, 2, third.reused, "the full run reuses its original file findings")
	assert.Equal(t, int32(2), full.calls.Load())
}

func TestRestrictedRunCacheDoesNotReuseChangedFile(t *testing.T) {
	dir := t.TempDir()
	contexts := []*core.FileContext{goContext(t, "a.go", "package a\n"), goContext(t, "b.go", "package b\n")}
	rule := newCountingRule("full-rule", false)
	run := func(files []*core.FileContext, stamp string) *resultCache {
		_, cache := runCached(t, dir, stamp, files, []rules.Rule{rule})
		return cache
	}

	run(contexts, "loader")
	restricted, err := openResultCache(dir, "/project", nil, "build", "loader")
	require.NoError(t, err)
	require.NoError(t, restricted.save())
	changed := []*core.FileContext{goContext(t, "a.go", "package a // edited\n"), contexts[1]}
	third := run(changed, "loader")
	assert.Equal(t, 1, third.reused, "only the unchanged file is reused")
	assert.Equal(t, int32(3), rule.calls.Load(), "the edited file is analyzed again after the restricted run")
}

func TestFullRunDropsDeletedFileFromCache(t *testing.T) {
	dir := t.TempDir()
	rule := newCountingRule("full-rule", false)
	a := goContext(t, "a.go", "package a\n")
	b := goContext(t, "b.go", "package b\n")

	first, err := openResultCache(dir, "/project", nil, "build", "stamp")
	require.NoError(t, err)
	first.rootRunComplete = true
	_, err = analyzeFiles([]*core.FileContext{a, b}, []rules.Rule{rule}, core.DefaultConfig(), nil, first)
	require.NoError(t, err)
	require.NoError(t, first.save())

	second, err := openResultCache(dir, "/project", nil, "build", "stamp")
	require.NoError(t, err)
	second.rootRunComplete = true
	_, err = analyzeFiles([]*core.FileContext{a}, []rules.Rule{rule}, core.DefaultConfig(), nil, second)
	require.NoError(t, err)
	require.NoError(t, second.save())

	third, err := openResultCache(dir, "/project", nil, "build", "stamp")
	require.NoError(t, err)
	assert.NotContains(t, third.previous, "b.go", "a complete full-root save drops deleted files")
}

// Files the run did not analyze and rules it did not execute keep their
// findings for unchanged inputs.
func TestResultCacheKeepsUnanalyzedFilesAndMergesRules(t *testing.T) {
	dir := t.TempDir()
	first := newCountingRule("counting-first", false)
	second := newCountingRule("counting-second", false)
	a := goContext(t, "a.go", "package a\n")
	b := goContext(t, "b.go", "package b\n")

	runCached(t, dir, "stamp", []*core.FileContext{a, b}, []rules.Rule{first})
	runCached(t, dir, "stamp", []*core.FileContext{a}, []rules.Rule{second})
	_, cache := runCached(t, dir, "stamp", []*core.FileContext{a}, []rules.Rule{first, second})

	assert.Equal(t, int32(1), second.calls.Load())
	assert.Equal(t, int32(2), first.calls.Load(), "a.go keeps its findings of the first rule")
	assert.Equal(t, 1, cache.reused)
	assert.Contains(t, cache.previous, "b.go", "a file the run did not analyze is preserved")
}

// Every registered rule's findings survive the cache unchanged, and a second
// run over the same files analyzes nothing with a file-local rule.
func TestResultCacheRoundTripsEveryRule(t *testing.T) {
	dir := t.TempDir()
	allRules := rules.All()
	contexts := sampleContexts(t, 4)

	rules.ResetState(allRules)
	first, _ := runCached(t, dir, "stamp", contexts, allRules)
	require.NotEmpty(t, first)
	rules.ResetState(allRules)
	second, cache := runCached(t, dir, "stamp", contexts, allRules)

	assert.Equal(t, fingerprint(first), fingerprint(second))
	assert.Equal(t, len(contexts), cache.reused)
}

func TestProjectCacheKeepsDifferentInputsAcrossSequentialAndConcurrentSaves(t *testing.T) {
	for _, concurrent := range []bool{false, true} {
		name := "sequential"
		if concurrent {
			name = "concurrent"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			save := func(inputs string) {
				cache, err := openResultCache(dir, "/project", nil, "build", "stamp")
				require.NoError(t, err)
				cache.keyProject("", inputs, nil, nil, "")
				cache.currentProject = &projectEntry{Inputs: inputs, Scope: "", Violations: map[string][]core.Violation{"marker": {{Message: inputs}}}}
				require.NoError(t, cache.save())
			}
			if concurrent {
				var wg sync.WaitGroup
				for _, inputs := range []string{"inputs-a", "inputs-b"} {
					wg.Add(1)
					go func(inputs string) { defer wg.Done(); save(inputs) }(inputs)
				}
				wg.Wait()
			} else {
				save("inputs-a")
				save("inputs-b")
			}
			for _, inputs := range []string{"inputs-a", "inputs-b"} {
				cache, err := openResultCache(dir, "/project", nil, "build", "stamp")
				require.NoError(t, err)
				assert.NotNil(t, cache.keyProject("", inputs, nil, nil, ""), inputs)
				assert.Equal(t, inputs, cache.projectHit.Violations["marker"][0].Message)
			}
		})
	}
}

func TestCorruptProjectCacheWarnsAndReportsCorruptMiss(t *testing.T) {
	dir := t.TempDir()
	path := projectCachePath(dir, "/project", "build", "inputs")
	require.NoError(t, os.WriteFile(path, []byte("not a project cache"), 0o600))
	cache, err := openResultCache(dir, "/project", nil, "build", "stamp")
	require.NoError(t, err)
	oldStderr := os.Stderr
	reader, writer, err := os.Pipe()
	require.NoError(t, err)
	os.Stderr = writer
	assert.Nil(t, cache.keyProject("", "inputs", nil, nil, ""))
	os.Stderr = oldStderr
	require.NoError(t, writer.Close())
	warning, err := io.ReadAll(reader)
	require.NoError(t, err)
	require.NoError(t, reader.Close())
	assert.Contains(t, string(warning), "warning: project result cache "+path+" not used:")
	assert.Equal(t, "corrupt", cache.projectMiss)
	assert.Nil(t, cache.previousProject)
}

// analyzeCachedRoot runs one root through the check pipeline with the cache,
// as runCheck does.
func analyzeCachedRoot(t *testing.T, root string, list []rules.Rule) (*preparedRoot, core.ViolationList) {
	return analyzeCachedRootWithConfig(t, root, list, core.DefaultConfig())
}

func analyzeCachedRootWithConfig(t *testing.T, root string, list []rules.Rule, cfg *core.Config) (*preparedRoot, core.ViolationList) {
	t.Helper()
	prepared, err := prepareAnalysis(core.NewGoProjectLoader(), root, cfg, list, true)
	require.NoError(t, err)
	require.NotNil(t, prepared.cache)
	rootRules := append(rules.GetEnabled(cfg, false), list...)
	violations, panics, err := analyzeProjectContained(prepared.contexts, prepared.rootFiles, list, rootRules, cfg, prepared.project, prepared.cache)
	require.Empty(t, panics)
	require.NoError(t, err)
	require.NoError(t, prepared.cache.save())
	return prepared, violations
}

// While no input of the typed load changes, the project is not loaded and its
// findings come from the cache; the Go files still get their syntax trees. A
// frontend edit changes no input, a Go edit anywhere in the module does.
func TestProjectCacheSkipsTheLoadWhileGoInputsAreUnchanged(t *testing.T) {
	t.Setenv("GLINT_CACHE_DIR", t.TempDir())
	module := t.TempDir()
	writeModuleFile(t, module, "go.mod", "module example.com/check\n\ngo 1.24\n")
	writeModuleFile(t, module, "svc/check.go", "package svc\n\nfunc Value() int { return 1 }\n")
	writeModuleFile(t, module, "lib/lib.go", "package lib\n\nvar X = 1\n")
	writeModuleFile(t, module, "svc/web/app.ts", "export const a = 1\n")
	root := filepath.Join(module, "svc")
	rule := newProjectStubRule()
	rule.findings = []*core.Violation{rule.CreateViolation("check.go", 3, "finding")}
	list := []rules.Rule{rule}

	first, want := analyzeCachedRoot(t, root, list)
	require.NotNil(t, first.project)
	require.Equal(t, 1, rule.projectCalls)
	require.Len(t, want, 1)

	second, got := analyzeCachedRoot(t, root, list)
	assert.Nil(t, second.project, "unchanged inputs are not loaded")
	assert.Equal(t, 1, rule.projectCalls)
	assert.Equal(t, fingerprint(want), fingerprint(got))
	for _, ctx := range second.contexts {
		if ctx.IsGoFile() {
			assert.NotNil(t, ctx.GoAST, "%s keeps its syntax tree for the file rules", ctx.RelPath)
		}
	}

	writeModuleFile(t, root, "web/app.ts", "export const a = 2\n")
	analyzeCachedRoot(t, root, list)
	assert.Equal(t, 1, rule.projectCalls, "a frontend edit leaves the typed load as it was")

	writeModuleFile(t, module, "lib/lib.go", "package lib\n\nvar X = 2\n")
	third, _ := analyzeCachedRoot(t, root, list)
	assert.NotNil(t, third.project)
	assert.Equal(t, 2, rule.projectCalls, "a Go edit outside the analyzed files still reloads")
}

// A frontend edit leaves the typed load as it was, so the run takes the
// project entry from the cache; the findings it computed for the changed root
// are still written, and the next run over the same files reuses them.
func TestRootFindingsAreStoredWhileTheTypedLoadIsCached(t *testing.T) {
	t.Setenv("GLINT_CACHE_DIR", t.TempDir())
	root := t.TempDir()
	writeModuleFile(t, root, "go.mod", "module example.com/check\n\ngo 1.24\n")
	writeModuleFile(t, root, "check.go", "package check\n")
	writeModuleFile(t, root, "app.ts", "export const a = 1\n")
	run := func(value string) (*indexedFindingRule, core.ViolationList) {
		rule := newIndexedFindingRuleWithValue(value)
		_, found := analyzeCachedRoot(t, root, []rules.Rule{newProjectStubRule(), rule})
		return rule, found
	}
	run("before the edit")

	writeModuleFile(t, root, "app.ts", "export const a = 2\n")
	edited, want := run("after the edit")
	require.Equal(t, 1, edited.indexCalls, "the edit reruns the rule")

	again, got := run("not computed")
	assert.Zero(t, again.indexCalls, "the run after the edit stored its findings")
	assert.Equal(t, fingerprint(want), fingerprint(got))
}

// A run of some rules on an empty cache keeps no root findings, so it must
// not mark its rules as cached: the next full run would take no findings for
// the answer.
func TestRunOfSomeRulesDoesNotHideRootFindings(t *testing.T) {
	t.Setenv("GLINT_CACHE_DIR", t.TempDir())
	root := t.TempDir()
	writeModuleFile(t, root, "go.mod", "module example.com/check\n\ngo 1.24\n")
	writeModuleFile(t, root, "check.go", "package check\n")
	cfg := core.DefaultConfig()
	list := []rules.Rule{newProjectStubRule(), newIndexedFindingRule()}
	prepared, err := prepareAnalysis(core.NewGoProjectLoader(), root, cfg, list, true)
	require.NoError(t, err)
	found, panics, err := analyzeProjectContained(prepared.contexts, prepared.rootFiles, list, list, cfg, prepared.project, prepared.cache)
	require.NoError(t, err)
	require.Empty(t, panics)
	require.Len(t, found, 1)
	require.NoError(t, prepared.cache.save())

	_, got := analyzeCachedRoot(t, root, []rules.Rule{newProjectStubRule(), newIndexedFindingRule()})
	assert.Equal(t, fingerprint(found), fingerprint(got))
}

func TestTypedProjectLoadIsRequiredOnlyForAnalyzedFrontendFiles(t *testing.T) {
	t.Setenv("GLINT_CACHE_DIR", t.TempDir())
	goRoot := t.TempDir()
	writeModuleFile(t, goRoot, "go.mod", "module example.com/check\n\ngo 1.24\n")
	writeModuleFile(t, goRoot, "check.go", "package svc\n\nfunc Value() int { return 1 }\n")
	typedRule := &typedProjectStubRule{BaseRule: rules.NewBaseRule("typed-project-stub", "patterns", "test typed project rule", core.SeverityMedium)}
	list := []rules.Rule{typedRule}

	first, _ := analyzeCachedRoot(t, goRoot, list)
	assert.Nil(t, first.project)
	assert.Empty(t, first.enabledRules, "a Go-only root omits the typed file rule")
	second, _ := analyzeCachedRoot(t, goRoot, list)
	assert.Nil(t, second.project, "a Go-only root does not load a typed project")
	assert.Equal(t, []bool{false, false}, typedRule.requirements)

	frontendOnlyRoot := t.TempDir()
	writeModuleFile(t, frontendOnlyRoot, "go.mod", "module example.com/frontendonly\n\ngo 1.24\n")
	writeModuleFile(t, frontendOnlyRoot, "check.go", "package frontendonly\n\nfunc Value() int { return 1 }\n")
	writeModuleFile(t, frontendOnlyRoot, "app.ts", "export const value = 1\n")
	frontendOnlyRule := &typedProjectStubRule{BaseRule: rules.NewBaseRule("typed-project-stub", "patterns", "test typed project rule", core.SeverityMedium)}
	firstFrontendOnly, _ := analyzeCachedRoot(t, frontendOnlyRoot, []rules.Rule{frontendOnlyRule})
	assert.Nil(t, firstFrontendOnly.project)
	assert.Empty(t, firstFrontendOnly.enabledRules, "TypeScript without mux omits the typed file rule")
	secondFrontendOnly, _ := analyzeCachedRoot(t, frontendOnlyRoot, []rules.Rule{frontendOnlyRule})
	assert.Nil(t, secondFrontendOnly.project, "TypeScript without mux does not force a typed load")
	assert.Equal(t, []bool{false, false}, frontendOnlyRule.requirements)

	tsRoot := t.TempDir()
	writeModuleFile(t, tsRoot, "go.mod", "module example.com/typed\n\ngo 1.24\n\nrequire github.com/gorilla/mux v1.8.1\n")
	writeModuleFile(t, tsRoot, "vendor/modules.txt", "# github.com/gorilla/mux v1.8.1\n## explicit; go 1.24\ngithub.com/gorilla/mux\n")
	writeModuleFile(t, tsRoot, "vendor/github.com/gorilla/mux/mux.go", "package mux\ntype Router struct{}\nfunc (*Router) HandleFunc(string, any) {}\n")
	writeModuleFile(t, tsRoot, "router.go", "package typed\nimport \"github.com/gorilla/mux\"\nvar router *mux.Router\nfunc init() { router.HandleFunc(\"/api/known\", nil) }\n")
	writeModuleFile(t, tsRoot, "app.ts", "fetch('/api/missing')\n")
	tsRule := &typedProjectStubRule{BaseRule: rules.NewBaseRule("typed-project-stub", "patterns", "test typed project rule", core.SeverityMedium)}
	tsList := []rules.Rule{tsRule}
	tsFirst, _ := analyzeCachedRoot(t, tsRoot, tsList)
	require.NotNil(t, tsFirst.project)
	assert.Equal(t, []rules.Rule{tsRule}, tsFirst.enabledRules)
	tsSecond, _ := analyzeCachedRoot(t, tsRoot, tsList)
	assert.Nil(t, tsSecond.project, "a root with analyzed TypeScript reuses its typed findings")
	assert.Equal(t, []bool{true, true}, tsRule.requirements)
	assert.Equal(t, "1 cached, 0 rerun", tsSecond.cache.projectState())
}

func TestTSPathRoutesAreCachedAndInvalidatedByGoInputs(t *testing.T) {
	t.Setenv("GLINT_CACHE_DIR", t.TempDir())
	root := t.TempDir()
	writeModuleFile(t, root, "go.mod", "module example.com/routes\n\ngo 1.24\n\nrequire github.com/gorilla/mux v1.8.1\n")
	writeModuleFile(t, root, "vendor/modules.txt", "# github.com/gorilla/mux v1.8.1\n## explicit; go 1.24\ngithub.com/gorilla/mux\n")
	writeModuleFile(t, root, "vendor/github.com/gorilla/mux/mux.go", "package mux\ntype Router struct{}\nfunc (*Router) HandleFunc(string, any) {}\n")
	writeModuleFile(t, root, "backend/routes.go", "package backend\nimport \"github.com/gorilla/mux\"\nfunc Register(router *mux.Router) { router.HandleFunc(\"/api/known\", nil) }\n")
	writeModuleFile(t, root, "frontend/api.ts", "fetch('/api/known')\nfetch('/api/missing')\n")
	rule := frontendrules.NewTSPathNotRoutedRule()
	list := []rules.Rule{rule}

	first, firstFindings := analyzeCachedRoot(t, root, list)
	require.NotNil(t, first.project)
	assert.Len(t, firstFindings, 1)
	assert.Equal(t, "No backend route for /api/missing", firstFindings[0].Message)
	state, err := rule.CacheProjectFiles()
	require.NoError(t, err)
	assert.Contains(t, string(state), "/api/known", "cached route paths survive serialization")

	second, secondFindings := analyzeCachedRoot(t, root, list)
	assert.Nil(t, second.project, "cached routes avoid a typed load")
	assert.Equal(t, fingerprint(firstFindings), fingerprint(secondFindings))
	assert.Equal(t, "1 cached, 0 rerun", second.cache.projectState())

	writeModuleFile(t, root, "backend/routes.go", "package backend\nimport \"github.com/gorilla/mux\"\nfunc Register(router *mux.Router) { router.HandleFunc(\"/api/known\", nil); router.HandleFunc(\"/api/missing\", nil) }\n")
	third, thirdFindings := analyzeCachedRoot(t, root, list)
	assert.NotNil(t, third.project, "a Go route edit invalidates the route cache")
	assert.Empty(t, thirdFindings)
}

type typedProjectStubRule struct {
	*rules.BaseRule
	requirements []bool
}

func (r *typedProjectStubRule) NeedsTypedGoProject(files []*core.FileContext) bool {
	needed := false
	for _, file := range files {
		if file.IsGoFile() && slices.Contains(file.GoImports, "github.com/gorilla/mux") {
			needed = needed || frontendFilesPresent(files)
		}
	}
	r.requirements = append(r.requirements, needed)
	return needed
}

func (r *typedProjectStubRule) TypedGoProjectImports() []string {
	return []string{"github.com/gorilla/mux"}
}

func frontendFilesPresent(files []*core.FileContext) bool {
	for _, file := range files {
		if file.IsTypeScriptFile() || file.IsJavaScriptFile() {
			return true
		}
	}
	return false
}

func (r *typedProjectStubRule) AnalyzeFile(*core.FileContext) []*core.Violation { return nil }

// The project findings are those of the project rules that ran: a run with
// another rule selection (--rule) loads the project and runs its own rules
// instead of taking the other rule's findings.
func TestProjectCacheKeysOnTheProjectRulesThatRan(t *testing.T) {
	t.Setenv("GLINT_CACHE_DIR", t.TempDir())
	module := t.TempDir()
	writeModuleFile(t, module, "go.mod", "module example.com/check\n\ngo 1.24\n")
	writeModuleFile(t, module, "svc/check.go", "package svc\n\nfunc Value() int { return 1 }\n")
	root := filepath.Join(module, "svc")
	first := newProjectStubRule()
	first.findings = []*core.Violation{first.CreateViolation("check.go", 3, "first finding")}
	second := &projectStubRule{BaseRule: rules.NewBaseRule("project-stub-2", "patterns", "another project rule", core.SeverityMedium)}
	second.findings = []*core.Violation{second.CreateViolation("check.go", 3, "second finding")}

	analyzeCachedRoot(t, root, []rules.Rule{first})
	prepared, got := analyzeCachedRoot(t, root, []rules.Rule{second})
	assert.NotNil(t, prepared.project, "another rule selection loads the project")
	assert.Equal(t, 1, second.projectCalls)
	require.Len(t, got, 1)
	assert.Equal(t, "project-stub-2", got[0].Rule)

	analyzeCachedRoot(t, root, []rules.Rule{second})
	assert.Equal(t, 1, second.projectCalls, "the same selection reuses its findings")
}

// A root without a cache of its own, a fresh worktree, starts from the cache
// of the same root in the main worktree: its unchanged files are not analyzed
// again. It then keeps a cache of its own and leaves the main one as it was.
func TestResultCacheStartsFromTheMainWorktree(t *testing.T) {
	dir := t.TempDir()
	rule := newCountingRule("counting-local", false)
	contexts := []*core.FileContext{goContext(t, "a.go", "package a\n"), goContext(t, "b.go", "package b\n")}
	run := func(root string, seeds []string, stamp string, contexts []*core.FileContext) *resultCache {
		cache, err := openResultCache(dir, root, seeds, "build", stamp)
		require.NoError(t, err)
		_, err = analyzeFiles(contexts, []rules.Rule{rule}, core.DefaultConfig(), nil, cache)
		require.NoError(t, err)
		require.NoError(t, cache.save())
		return cache
	}

	run("/main", nil, "stamp", contexts)
	require.Equal(t, int32(2), rule.calls.Load())

	edited := []*core.FileContext{contexts[0], goContext(t, "b.go", "package b // edited\n")}
	cache := run("/wt", []string{"/main"}, "stamp", edited)
	assert.Equal(t, int32(3), rule.calls.Load(), "only the file the worktree changed is analyzed")
	assert.Equal(t, 1, cache.reused)

	run("/main", nil, "stamp", contexts)
	assert.Equal(t, int32(3), rule.calls.Load(), "the main worktree keeps its cache")

	run("/other", []string{"/main"}, "stamp-2", contexts)
	assert.Equal(t, int32(5), rule.calls.Load(), "a cache of another stamp is no start")
}

// Of the caches the other worktrees left, a fresh worktree starts from the one
// used last, unless it holds a fraction of what another does.
func TestResultCacheStartsFromTheLastCheckedWorktree(t *testing.T) {
	dir := t.TempDir()
	rule := newCountingRule("counting-local", false)
	run := func(root string, seeds []string, sources ...string) int {
		var contexts []*core.FileContext
		for i, source := range sources {
			contexts = append(contexts, goContext(t, string(rune('a'+i))+".go", source))
		}
		cache, err := openResultCache(dir, root, seeds, "build", "stamp")
		require.NoError(t, err)
		_, err = analyzeFiles(contexts, []rules.Rule{rule}, core.DefaultConfig(), nil, cache)
		require.NoError(t, err)
		require.NoError(t, cache.save())
		return cache.reused
	}
	used := func(root string, ago time.Duration) {
		at := time.Now().Add(-ago)
		require.NoError(t, os.Chtimes(stampedResultCachePath(dir, root, "build", "stamp"), at, at))
	}
	run("/old", nil, "package a // old\n", "package b // old\n")
	run("/new", nil, "package a\n", "package b\n")
	used("/old", 2*time.Hour)
	used("/new", time.Hour)

	assert.Equal(t, 2, run("/wt", []string{"/none", "/old", "/new"}, "package a\n", "package b\n"), "the cache used last")

	many := make([]string, 20)
	for i := range many {
		many[i] = "package a // many\n"
	}
	run("/many", nil, many...)
	used("/many", 3*time.Hour)
	assert.Equal(t, len(many), run("/wt2", []string{"/new", "/many"}, many...), "a cache of a few entries is passed over")

	broken := stampedResultCachePath(dir, "/broken", "build", "stamp")
	sound, err := os.Stat(stampedResultCachePath(dir, "/new", "build", "stamp"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(broken, bytes.Repeat([]byte("x"), 3*int(sound.Size())), 0o600))
	assert.Equal(t, 2, run("/wt3", []string{"/broken", "/new"}, "package a\n", "package b\n"), "a damaged cache is passed over")
}

// The key of a root in another worktree is the root and its scopes at the same
// place there; a scope outside the repository leaves nothing to start from.
func TestOtherWorktreeKeys(t *testing.T) {
	base := t.TempDir()
	at := func(path string) string { return filepath.Join(base, path) }
	for path, content := range map[string]string{
		"main/.git/HEAD":                   "ref: refs/heads/main\n",
		"main/.git/objects/.keep":          "",
		"main/.git/refs/.keep":             "",
		"main/.git/worktrees/wt/HEAD":      "ref: refs/heads/main\n",
		"main/.git/worktrees/wt/commondir": "../..\n",
		"main/.git/worktrees/wt/gitdir":    at("wt/.git") + "\n",
		"wt/.git":                          "gitdir: " + at("main/.git/worktrees/wt") + "\n",
		"plain/app.go":                     "package app\n",
	} {
		require.NoError(t, os.MkdirAll(filepath.Dir(at(path)), 0o755))
		require.NoError(t, os.WriteFile(at(path), []byte(content), 0o600))
	}

	keys, err := otherWorktreeKeys(at("wt"), []string{at("wt/cmd"), at("wt/pkg")})
	require.NoError(t, err)
	assert.Equal(t, []string{at("main") + "\n" + at("main/cmd") + "\n" + at("main/pkg")}, keys)

	keys, err = otherWorktreeKeys(at("main"), nil)
	require.NoError(t, err)
	assert.Equal(t, []string{at("wt")}, keys)

	keys, err = otherWorktreeKeys(at("wt"), []string{at("plain")})
	require.NoError(t, err)
	assert.Empty(t, keys)
}

type inputCountingRule struct {
	*rules.BaseRule
	calls int
}

func (*inputCountingRule) ReadsOtherFiles() bool { return true }
func (*inputCountingRule) CacheInputs(root string) (string, error) {
	data, err := os.ReadFile(filepath.Join(root, "schema.txt"))
	return string(data), err
}
func (r *inputCountingRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	r.calls++
	data, err := os.ReadFile(filepath.Join(ctx.ProjectRoot, "schema.txt"))
	if err != nil {
		return nil
	}
	return []*core.Violation{r.CreateViolation(ctx.RelPath, 1, string(data))}
}

func TestJSEnvCacheInputsInvalidatesFileFindings(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	path := filepath.Join(root, ".env")
	ctx := core.NewFileContext(filepath.Join(root, "api.test.ts"), root, []byte("test('x', async () => {\n  test.skip(!process.env.LIVE, 'live')\n  await fetch('https://api.ratesbank.io/data')\n})\n"), core.DefaultConfig())
	key := func() string {
		value, err := qarules.NewJSTestExternalServiceRule().CacheInputs(root)
		require.NoError(t, err)
		return value
	}
	empty := key()
	first, _ := runCached(t, dir, "stamp", []*core.FileContext{ctx}, []rules.Rule{qarules.NewJSTestExternalServiceRule()})
	require.Empty(t, first)
	second, _ := runCached(t, dir, "stamp", []*core.FileContext{ctx}, []rules.Rule{qarules.NewJSTestExternalServiceRule()})
	require.Empty(t, second)
	require.NoError(t, os.WriteFile(path, []byte("LIVE=1\n"), 0o600))
	added := key()
	assert.NotEqual(t, empty, added)
	third, _ := runCached(t, dir, "stamp", []*core.FileContext{ctx}, []rules.Rule{qarules.NewJSTestExternalServiceRule()})
	require.Len(t, third, 1)
	uncached, err := analyzeFiles([]*core.FileContext{ctx}, []rules.Rule{qarules.NewJSTestExternalServiceRule()}, core.DefaultConfig(), nil, nil)
	require.NoError(t, err)
	assert.Equal(t, fingerprint(uncached), fingerprint(third))
	require.NoError(t, os.WriteFile(path, []byte("LIVE=2\n"), 0o600))
	changed := key()
	assert.NotEqual(t, added, changed)
	require.NoError(t, os.Rename(path, filepath.Join(root, ".env.test")))
	assert.NotEqual(t, changed, key())
	require.NoError(t, os.Remove(filepath.Join(root, ".env.test")))
	assert.Equal(t, empty, key())
}

func TestModelCacheInputsInvalidatesFileFindings(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	path := filepath.Join(root, "approved")
	write := func(text string) { require.NoError(t, os.WriteFile(path, []byte(text), 0o600)) }
	newRule := func() *shellrules.ModelNotApprovedRule {
		rule := shellrules.NewModelNotApprovedRule()
		require.NoError(t, rule.Configure(map[string]any{"approved_file": path}))
		return rule
	}
	ctx := core.NewFileContext(filepath.Join(root, "run.sh"), root, []byte("claude --model sonnet\n"), core.DefaultConfig())
	write("sonnet claude-sonnet\n")
	firstRule := newRule()
	firstKey, err := firstRule.CacheInputs(root)
	require.NoError(t, err)
	first, _ := runCached(t, dir, "stamp", []*core.FileContext{ctx}, []rules.Rule{firstRule})
	require.Empty(t, first)
	second, _ := runCached(t, dir, "stamp", []*core.FileContext{ctx}, []rules.Rule{newRule()})
	require.Empty(t, second)
	write("opus claude-opus\n")
	changed := newRule()
	changedKey, err := changed.CacheInputs(root)
	require.NoError(t, err)
	assert.NotEqual(t, firstKey, changedKey)
	third, _ := runCached(t, dir, "stamp", []*core.FileContext{ctx}, []rules.Rule{changed})
	require.Len(t, third, 1)
	uncached, err := analyzeFiles([]*core.FileContext{ctx}, []rules.Rule{newRule()}, core.DefaultConfig(), nil, nil)
	require.NoError(t, err)
	assert.Equal(t, fingerprint(uncached), fingerprint(third))
	write("opus claude-opus\n# comment\n")
	commentKey, err := newRule().CacheInputs(root)
	require.NoError(t, err)
	assert.NotEqual(t, changedKey, commentKey)
	require.NoError(t, os.Remove(path))
	_, err = newRule().CacheInputs(root)
	require.Error(t, err)
}

func TestCacheInputsInvalidatesFileFindings(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	path := filepath.Join(root, "schema.txt")
	require.NoError(t, os.WriteFile(path, []byte("old"), 0o600))
	ctx := core.NewFileContext(filepath.Join(root, "a.go"), root, []byte("package a\n"), core.DefaultConfig())
	rule := &inputCountingRule{BaseRule: rules.NewBaseRule("input-counting", "patterns", "test", core.SeverityMedium)}
	list := []rules.Rule{rule}
	first, _ := runCached(t, dir, "stamp", []*core.FileContext{ctx}, list)
	second, _ := runCached(t, dir, "stamp", []*core.FileContext{ctx}, list)
	assert.Equal(t, 1, rule.calls)
	assert.Equal(t, fingerprint(first), fingerprint(second))
	require.NoError(t, os.WriteFile(path, []byte("new"), 0o600))
	third, _ := runCached(t, dir, "stamp", []*core.FileContext{ctx}, list)
	assert.Equal(t, 2, rule.calls)
	assert.NotEqual(t, fingerprint(first), fingerprint(third))
	uncached, err := analyzeFiles([]*core.FileContext{ctx}, list, core.DefaultConfig(), nil, nil)
	require.NoError(t, err)
	assert.Equal(t, fingerprint(uncached), fingerprint(third))
}

type indexedInputCountingRule struct {
	*indexedFindingRule
	inputCalls int
}

func (*indexedInputCountingRule) ReadsOtherFiles() bool { return true }
func (r *indexedInputCountingRule) CacheInputs(string) (string, error) {
	r.inputCalls++
	return "input", nil
}

func TestCacheInputsDoesNotCacheProjectFilesRule(t *testing.T) {
	dir := t.TempDir()
	rule := &indexedInputCountingRule{indexedFindingRule: newIndexedFindingRule()}
	contexts := []*core.FileContext{goContext(t, "a.go", "package a\n")}
	list := []rules.Rule{rule}
	runCached(t, dir, "stamp", contexts, list)
	runCached(t, dir, "stamp", contexts, list)
	assert.Equal(t, 2, rule.fileCalls)
	assert.Zero(t, rule.inputCalls)
}

type projectInputCountingRule struct {
	*inputCountingRule
	inputCalls int
}

func (r *projectInputCountingRule) CacheInputs(string) (string, error) {
	r.inputCalls++
	return "input", nil
}
func (*projectInputCountingRule) AnalyzeGoProject(*core.GoProjectContext) ([]*core.Violation, error) {
	return nil, nil
}
func (*projectInputCountingRule) RequiresSSA() bool { return false }

func TestCacheInputsDoesNotCacheGoProjectRule(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "schema.txt"), []byte("value"), 0o600))
	ctx := core.NewFileContext(filepath.Join(root, "a.go"), root, []byte("package a\n"), core.DefaultConfig())
	rule := &projectInputCountingRule{inputCountingRule: &inputCountingRule{BaseRule: rules.NewBaseRule("project-input", "patterns", "test", core.SeverityMedium)}}
	list := []rules.Rule{rule}
	runCached(t, dir, "stamp", []*core.FileContext{ctx}, list)
	runCached(t, dir, "stamp", []*core.FileContext{ctx}, list)
	assert.Equal(t, 2, rule.calls)
	assert.Zero(t, rule.inputCalls)
}
