package crossrules

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const patternsPrefix = "github.com/aiseeq/glint/pkg/rules/patterns/"

// A test that needs the rules of another package lives here: an edit of a
// rule package then recompiles and reruns this package, not its neighbors.
func TestRulePackagesDoNotImportOtherRulePackagesFromTests(t *testing.T) {
	files, err := filepath.Glob("../*/*.go")
	if err != nil {
		t.Fatal(err)
	}
	imports := make(map[string]map[string]bool) // directory: rule packages its non-test files import
	var tests []string
	for _, file := range files {
		dir := filepath.Dir(file)
		if filepath.Base(dir) == "crossrules" {
			continue
		}
		if strings.HasSuffix(file, "_test.go") {
			tests = append(tests, file)
			continue
		}
		if imports[dir] == nil {
			imports[dir] = map[string]bool{patternsPrefix + filepath.Base(dir): true} // an external test imports its own package
		}
		for _, path := range rulePackageImports(t, file) {
			imports[dir][path] = true
		}
	}
	if len(tests) == 0 {
		t.Fatal("no tests of rule packages found")
	}
	for _, file := range tests {
		for _, path := range rulePackageImports(t, file) {
			if !imports[filepath.Dir(file)][path] {
				t.Errorf("%s imports the rule package %s: move the test to crossrules", file, path)
			}
		}
	}
}

// rulePackageImports returns the rule packages a file imports, without the
// shared helpers under internal.
func rulePackageImports(t *testing.T, file string) []string {
	t.Helper()
	parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, spec := range parsed.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(path, patternsPrefix) && !strings.HasPrefix(path, patternsPrefix+"internal/") {
			paths = append(paths, path)
		}
	}
	return paths
}
