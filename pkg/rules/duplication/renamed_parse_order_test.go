package duplication

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/tools/go/packages"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
)

// go/packages parses the files of a package in parallel, so the positions the
// file set gives the files follow no fixed order. The findings must not.

// findingsInParseOrder loads files with the file set filled in the given
// parse order and returns the findings of the rule.
func findingsInParseOrder(t *testing.T, files map[string]string, order []string) []string {
	t.Helper()
	root, contexts := rulestest.Module(t, files)
	list := func(cfg *packages.Config, patterns ...string) ([]*packages.Package, error) {
		for _, rel := range order {
			abs := filepath.Join(root, rel)
			src, err := os.ReadFile(abs)
			if err != nil {
				return nil, err
			}
			if _, err := cfg.ParseFile(cfg.Fset, abs, src); err != nil {
				return nil, err
			}
		}
		return rulestest.ListPackages(cfg, patterns...)
	}
	project, err := core.LoadGoProject(root, contexts, core.GoProjectOptions{ListPackages: list})
	require.NoError(t, err)
	violations, err := NewRenamedDuplicateBlockRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	var found []string
	for _, v := range violations {
		found = append(found, v.File+":"+strconv.Itoa(v.Line)+" -> "+
			v.Context["original_file"].(string)+":"+strconv.Itoa(v.Context["original_line"].(int))+" "+v.Context["original_func"].(string))
	}
	return found
}

// parseOrders is every order of items.
func parseOrders(items []string) [][]string {
	if len(items) <= 1 {
		return [][]string{slices.Clone(items)}
	}
	var out [][]string
	for i := range items {
		rest := append(slices.Clone(items[:i]), items[i+1:]...)
		for _, p := range parseOrders(rest) {
			out = append(out, append([]string{items[i]}, p...))
		}
	}
	return out
}

// requireSameFindingsInEveryParseOrder loads files in every parse order and
// requires one set of findings, not empty.
func requireSameFindingsInEveryParseOrder(t *testing.T, files map[string]string) {
	t.Helper()
	orders := parseOrders(slices.Sorted(maps.Keys(files)))
	first := findingsInParseOrder(t, files, orders[0])
	require.NotEmpty(t, first)
	// The first load has compared the loaders; the order is of cfg.ParseFile
	// calls, which no loader changes, so the rest need no go command.
	t.Setenv("RULESTEST_LOADER", "")
	for _, order := range orders[1:] {
		require.Equal(t, first, findingsInParseOrder(t, files, order), "order %v vs %v", orders[0], order)
	}
}

// Two copies of one prologue in two files of the package, the original in a
// third file.
func TestRenamedDuplicateSequenceCopiesInTwoFilesAnyParseOrder(t *testing.T) {
	files := renamedSequenceFiles(renamedSequenceHint)
	files["plan/zeta.go"] = strings.ReplaceAll(renamedSequenceHint, "forceHint", "forceZeta")
	requireSameFindingsInEveryParseOrder(t, files)
}

// Two copies of one loop in two files of a package, the original in another
// package.
func TestRenamedDuplicateBlockCopiesInTwoFilesAnyParseOrder(t *testing.T) {
	second := renamedBlockWatchCopy
	second = strings.ReplaceAll(second, "Tracker", "Tracker2")
	second = strings.ReplaceAll(second, "type Input struct", "type Input2 struct")
	second = strings.ReplaceAll(second, "in Input)", "in Input2)")
	second = strings.ReplaceAll(second, "enterRange", "enterRange2")
	second = strings.ReplaceAll(second, "leaveRange", "leaveRange2")
	requireSameFindingsInEveryParseOrder(t, map[string]string{
		"geo/geo.go":      renamedBlockGeo,
		"zone/zone.go":    renamedBlockZone,
		"watch/watch.go":  renamedBlockWatchCopy,
		"watch/zwatch.go": second,
	})
}

// Two copies of the prologue in files sorting on both sides of the original.
func TestRenamedDuplicateSequenceOriginalBetweenCopiesAnyParseOrder(t *testing.T) {
	files := renamedSequenceFiles(renamedSequenceHint)
	files["plan/a_hint.go"] = strings.ReplaceAll(renamedSequenceHint, "forceHint", "aHint")
	files["plan/zz_hint.go"] = strings.ReplaceAll(renamedSequenceHint, "forceHint", "zzHint")
	delete(files, "plan/hint.go")
	requireSameFindingsInEveryParseOrder(t, files)
}
