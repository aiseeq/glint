package buildmanifest

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEmbeddedResourceChangesOnlyItsRuleFingerprint(t *testing.T) {
	root := fixtureModule(t)
	write(t, root, "pkg/rules/check/rule.go", "package check\nimport (\n _ \"embed\"\n _ \"example.com/fixture/pkg/core\"\n)\n//go:embed names.txt\nvar names string\n")
	write(t, root, "pkg/rules/check/names.txt", "first\n")
	before := capture(t, root)
	write(t, root, "pkg/rules/check/names.txt", "first\nsecond\n")
	after := capture(t, root)
	require.NotEqual(t, before.Manifest.Packages["example.com/fixture/pkg/rules/check"], after.Manifest.Packages["example.com/fixture/pkg/rules/check"])
	require.Equal(t, before.Manifest.Core, after.Manifest.Core)
}

func TestLocalReplaceChangeUpdatesRuleFingerprint(t *testing.T) {
	root := fixtureModule(t)
	write(t, root, "go.mod", "module example.com/fixture\n\ngo 1.24\n\nrequire example.com/dep v0.0.0\nreplace example.com/dep => ./dep\n")
	write(t, root, "dep/go.mod", "module example.com/dep\n\ngo 1.24\n")
	write(t, root, "dep/dep.go", "package dep\nfunc Value() int { return 1 }\n")
	write(t, root, "pkg/rules/check/rule.go", "package check\nimport \"example.com/dep\"\nvar value = dep.Value()\n")
	before := capture(t, root)
	write(t, root, "dep/dep.go", "package dep\nfunc Value() int { return 2 }\n")
	after := capture(t, root)
	require.NotEqual(t, before.Manifest.Packages["example.com/fixture/pkg/rules/check"], after.Manifest.Packages["example.com/fixture/pkg/rules/check"])
	require.Equal(t, before.Manifest.Core, after.Manifest.Core)
}

// A raised dependency whose used package kept its text leaves every
// fingerprint; a changed text or language version changes them, however deep
// the package is.
func TestDependencyVersionLeavesTheFingerprints(t *testing.T) {
	proxy := t.TempDir()
	dependency := func(version, value, language string) {
		dir := "example.com/dep@" + version + "/"
		var archive bytes.Buffer
		files := zip.NewWriter(&archive)
		for name, content := range map[string]string{
			"go.mod":       "module example.com/dep\n\ngo " + language + "\n",
			"dep.go":       "package dep\nfunc Value() int { return " + value + " }\n",
			"new/other.go": "package other\nconst Version = \"" + version + "\"\n",
		} {
			file, err := files.Create(dir + name)
			require.NoError(t, err)
			_, err = file.Write([]byte(content))
			require.NoError(t, err)
		}
		require.NoError(t, files.Close())
		write(t, proxy, "example.com/dep/@v/"+version+".info", `{"Version":"`+version+`"}`)
		write(t, proxy, "example.com/dep/@v/"+version+".mod", "module example.com/dep\n\ngo "+language+"\n")
		write(t, proxy, "example.com/dep/@v/"+version+".zip", archive.String())
	}
	dependency("v1.0.0", "1", "1.24")
	dependency("v1.1.0", "1", "1.24")
	dependency("v1.2.0", "2", "1.24")
	dependency("v1.3.0", "1", "1.21")
	t.Setenv("GOPROXY", "file://"+filepath.ToSlash(proxy))
	t.Setenv("GOFLAGS", "-mod=mod -modcacherw")
	t.Setenv("GOSUMDB", "off")
	t.Setenv("GOMODCACHE", t.TempDir())

	root := fixtureModule(t)
	write(t, root, "cmd/glint/main.go", "package main\nimport _ \"example.com/fixture/pkg/core\"\nfunc main() {}\n")
	write(t, root, "pkg/core/core.go", "package core\nimport \"example.com/dep\"\nvar Value = dep.Value()\n")
	write(t, root, "pkg/rules/check/rule.go", "package check\nimport _ \"example.com/fixture/pkg/core\"\n")
	with := func(version string) Manifest {
		write(t, root, "go.mod", "module example.com/fixture\n\ngo 1.24\n\nrequire example.com/dep "+version+"\n")
		return capture(t, root).Manifest
	}
	before := with("v1.0.0")
	require.Equal(t, before, with("v1.1.0"), "the same text under another version")
	for version, changed := range map[string]string{"v1.2.0": "another text", "v1.3.0": "another language version"} {
		after := with(version)
		require.NotEqual(t, before.Core, after.Core, changed)
		require.NotEqual(t, before.Packages, after.Packages, changed)
	}
}

// A package whose listed sources do not tell all of it goes by its BuildID:
// assembly includes headers go list does not name, an object file is linked
// as it is.
func TestPackageWithUnlistedInputsGoesByItsBuildID(t *testing.T) {
	require.False(t, listedPackage{GoFiles: []string{"a.go"}, EmbedFiles: []string{"names.txt"}}.opaque())
	for _, listed := range []listedPackage{
		{Standard: true}, {CgoFiles: []string{"a.go"}}, {SFiles: []string{"a.s"}}, {SysoFiles: []string{"a.syso"}},
	} {
		require.True(t, listed.opaque(), "%+v", listed)
	}
	id := func(buildID string) string {
		contents := contentIDs{packages: map[string]Package{"p": {ImportPath: "p", BuildID: buildID, Opaque: true}}, ids: map[string]string{}}
		id, err := contents.of("p")
		require.NoError(t, err)
		return id
	}
	require.NotEqual(t, id("first"), id("second"))
}

func TestBuildTagsChangeRuleFingerprint(t *testing.T) {
	root := fixtureModule(t)
	write(t, root, "pkg/rules/check/blue.go", "//go:build blue\n\npackage check\nconst Value = 1\n")
	write(t, root, "pkg/rules/check/red.go", "//go:build red\n\npackage check\nconst Value = 2\n")
	t.Setenv("GOFLAGS", "-tags=blue")
	blue := capture(t, root)
	t.Setenv("GOFLAGS", "-tags=red")
	red := capture(t, root)
	require.NotEqual(t, blue.Manifest.Packages["example.com/fixture/pkg/rules/check"], red.Manifest.Packages["example.com/fixture/pkg/rules/check"])
}

// The same source in two directories is one build: a new worktree takes the
// compiled packages of another one.
func TestDirectoryLeavesTheBuildIDs(t *testing.T) {
	var manifests []Manifest
	for range 2 {
		root := fixtureModule(t)
		write(t, root, "pkg/rules/check/rule.go", "package check\nimport _ \"example.com/fixture/pkg/core\"\n")
		manifests = append(manifests, capture(t, root).Manifest)
	}
	require.NotEmpty(t, manifests[0].Packages)
	require.Equal(t, manifests[0], manifests[1])
}

func TestVerifyStableRejectsChangedBuildID(t *testing.T) {
	before := Snapshot{Packages: map[string]Package{"example.com/fixture/pkg/rules/check": {BuildID: "before"}}}
	after := Snapshot{Packages: map[string]Package{"example.com/fixture/pkg/rules/check": {BuildID: "after"}}}
	err := VerifyStable(before, after)
	require.ErrorContains(t, err, "BuildIDs changed during the graft build")
	require.ErrorContains(t, err, "example.com/fixture/pkg/rules/check")
}

func fixtureModule(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/fixture\n\ngo 1.24\n")
	write(t, root, "cmd/glint/main.go", "package main\nfunc main() {}\n")
	write(t, root, "pkg/core/core.go", "package core\nconst Value = 1\n")
	return root
}

func capture(t *testing.T, root string) Snapshot {
	t.Helper()
	snapshot, err := Capture(context.Background(), root)
	require.NoError(t, err)
	return snapshot
}

func write(t *testing.T, root, name, content string) {
	t.Helper()
	path := filepath.Join(root, name)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

func TestPackageOutsideTheBinaryLeavesTheCoreFingerprint(t *testing.T) {
	root := fixtureModule(t)
	write(t, root, "cmd/glint/main.go", "package main\nimport _ \"example.com/fixture/pkg/core\"\nfunc main() {}\n")
	write(t, root, "tools/perf/perf.go", "package perf\nconst Value = 1\n")
	before := capture(t, root)
	write(t, root, "tools/perf/perf.go", "package perf\nconst Value = 2\n")
	after := capture(t, root)
	require.Equal(t, before.Manifest.Core, after.Manifest.Core, "a package the binary does not link")
	write(t, root, "pkg/core/core.go", "package core\nconst Value = 2\n")
	changed := capture(t, root)
	require.NotEqual(t, after.Manifest.Core, changed.Manifest.Core, "a package the binary links")
}
