package qarules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildColdGoCache(t *testing.T) {
	const imports = `package sample
import ("testing"; "os"; "os/exec")
var _ = os.Environ
`
	cases := map[string]map[string]string{
		"main": {"sample_test.go": imports + `
func TestMain(m *testing.M) { os.Setenv("HOME", "/tmp/home"); os.Exit(m.Run()) }
func TestBuild(t *testing.T) { cmd := exec.Command("go", "build", "."); cmd.Env = append(os.Environ(), "GOPROXY=off"); _ = cmd.Run() }
`},
		"helper and subtest": {"sample_test.go": imports + `
func setup() { os.Setenv("HOME", "/tmp/home") }
func TestMain(m *testing.M) { setup(); os.Exit(m.Run()) }
func build(t *testing.T) { _ = exec.Command("go", "run", ".").Run() }
func TestBuild(t *testing.T) { t.Run("child", build) }
`},
		"test setenv": {"sample_test.go": imports + `
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); _ = exec.Command("go", "test", ".").Run() }
`},
		"temporary xdg": {"sample_test.go": imports + `
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); t.Setenv("XDG_CACHE_HOME", t.TempDir()); _ = exec.Command("go", "build", ".").Run() }
`},
		"main calls suite in helper": {"sample_test.go": imports + `
func isolated(m *testing.M) int { os.Setenv("HOME", "/tmp/home"); return m.Run() }
func TestMain(m *testing.M) { os.Exit(isolated(m)) }
func TestBuild(t *testing.T) { _ = exec.Command("go", "build", ".").Run() }
`},
		"cache after build": {"sample_test.go": imports + `
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); _ = exec.Command("go", "build", ".").Run(); t.Setenv("GOCACHE", "/cache") }
`},
		"temporary xdg in command": {"sample_test.go": imports + `
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); cmd := exec.Command("go", "build", "."); cmd.Env = append(os.Environ(), "XDG_CACHE_HOME=/tmp/cache"); _ = cmd.Run() }
`},
		"empty cache": {"sample_test.go": imports + `
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); t.Setenv("GOCACHE", ""); _ = exec.Command("go", "build", ".").Run() }
`},
		"changed xdg passed to command": {"sample_test.go": imports + `
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); t.Setenv("XDG_CACHE_HOME", t.TempDir()); cmd := exec.Command("go", "build", "."); cmd.Env = append(os.Environ(), "XDG_CACHE_HOME=" + os.Getenv("XDG_CACHE_HOME")); _ = cmd.Run() }
`},
		"assertions between": {"sample_test.go": `package sample
import ("testing"; "os/exec"; "github.com/stretchr/testify/require")
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); require.True(t, true); require.NoError(t, exec.Command("go", "build", ".").Run()) }
`},
		"build in closure": {"sample_test.go": imports + `
func TestBuild(t *testing.T) { build := func() { _ = exec.Command("go", "build", ".").Run() }; t.Setenv("HOME", t.TempDir()); build(); build() }
`},
		"command run by helper": {"sample_test.go": imports + `
func run(t *testing.T, cmd *exec.Cmd) { if err := cmd.Run(); err != nil { t.Fatal(err) } }
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); cmd := exec.Command("go", "build", "."); run(t, cmd) }
`},
		"cache named only when absent": {"sample_test.go": imports + `
func TestMain(m *testing.M) { os.Setenv("HOME", "/tmp/home"); if os.Getenv("GOCACHE") == "" { os.Setenv("GOCACHE", "/cache") }; os.Exit(m.Run()) }
func TestBuild(t *testing.T) { _ = exec.Command("go", "build", ".").Run() }
`},
		"cache set by helper of command": {"sample_test.go": imports + `
func run(t *testing.T, cmd *exec.Cmd) { cmd.Env = append(os.Environ(), "GOCACHE=/cache"); _ = cmd.Run() }
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); cmd := exec.Command("go", "build", "."); run(t, cmd) }
`},
		"environment of a helper": {"sample_test.go": imports + `
func env() []string { return []string{"GOCACHE=/cache"} }
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); cmd := exec.Command("go", "build", "."); cmd.Env = env(); _ = cmd.Run() }
`},
		"real home in command": {"sample_test.go": imports + `
var home = os.Getenv("HOME")
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); cmd := exec.Command("go", "build", "."); cmd.Env = append(os.Environ(), "HOME=" + home); _ = cmd.Run() }
`},
		"returned command": {"sample_test.go": imports + `
func goBuild() *exec.Cmd { cmd := exec.Command("go", "build", "."); return cmd }
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); cmd := goBuild(); cmd.Env = append(os.Environ(), "GOCACHE=/cache"); _ = cmd.Run() }
`},
		"cache in main helper": {"sample_test.go": imports + `
func setup() { os.Setenv("HOME", "/tmp/home"); os.Setenv("GOCACHE", "/cache") }
func TestMain(m *testing.M) { setup(); os.Exit(m.Run()) }
func TestBuild(t *testing.T) { _ = exec.Command("go", "build", ".").Run() }
`},
		"cache in external helper": {
			"sample_test.go": `package sample
import ("testing"; "os"; "os/exec"; "example.com/rulestest/isolate")
func TestMain(m *testing.M) { isolate.Setup(); os.Exit(m.Run()) }
func TestBuild(t *testing.T) { _ = exec.Command("go", "build", ".").Run() }
`,
			"isolate/isolate.go": `package isolate
import "os"
func Setup() { os.Setenv("HOME", "/tmp/home"); for _, name := range []string{"GOCACHE", "GOPATH"} { os.Setenv(name, "/cache") } }
`,
		},
		"cache in test helper": {"sample_test.go": imports + `
func cache(t *testing.T) { t.Setenv("GOCACHE", "/cache") }
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); cache(t); _ = exec.Command("go", "build", ".").Run() }
`},
		"cache in test": {"sample_test.go": imports + `
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); t.Setenv("GOCACHE", "/cache"); _ = exec.Command("go", "build", ".").Run() }
`},
		"cache expression in command": {"sample_test.go": imports + `
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); cache := "/cache"; cmd := exec.Command("go", "build", "."); cmd.Env = append(os.Environ(), "GOCACHE=" + cache); _ = cmd.Run() }
`},
		"cache in command": {"sample_test.go": imports + `
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); cmd := exec.Command("go", "build", "."); cmd.Env = append(os.Environ(), "GOCACHE=/cache"); _ = cmd.Run() }
`},
		"real xdg in command": {"sample_test.go": imports + `
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); cmd := exec.Command("go", "build", "."); cmd.Env = append(os.Environ(), "XDG_CACHE_HOME=" + os.Getenv("XDG_CACHE_HOME")); _ = cmd.Run() }
`},
		"unknown helper": {"sample_test.go": imports + `
func TestMain(m *testing.M) { os.Setenv("HOME", "/tmp/home"); unknownSetup(); os.Exit(m.Run()) }
func TestBuild(t *testing.T) { _ = exec.Command("go", "build", ".").Run() }
`},
		"unknown imported helper": {"sample_test.go": `package sample
import ("testing"; "os"; "os/exec"; "example.com/missing/setup")
func TestMain(m *testing.M) { os.Setenv("HOME", "/tmp/home"); setup.Isolate(); os.Exit(m.Run()) }
func TestBuild(t *testing.T) { _ = exec.Command("go", "build", ".").Run() }
`},
		"unrelated setenv": {"sample_test.go": imports + `
type settings struct{}
func (settings) Setenv(string, string) {}
func TestBuild(t *testing.T) { var s settings; s.Setenv("HOME", "/tmp/home"); _ = exec.Command("go", "build", ".").Run() }
`},
		"home after build": {"sample_test.go": imports + `
func TestBuild(t *testing.T) { _ = exec.Command("go", "build", ".").Run(); t.Setenv("HOME", t.TempDir()) }
`},
		"no home": {"sample_test.go": imports + `
func TestBuild(t *testing.T) { _ = exec.Command("go", "build", ".").Run() }
`},
		"other command": {"sample_test.go": imports + `
func TestBuild(t *testing.T) { cmd := exec.Command("other"); cmd.Env = append(os.Environ(), "HOME=/tmp/home"); _ = exec.Command("go", "build", ".").Run() }
`},
	}
	rule, ok := rules.Get("test-build-cold-gocache")
	require.True(t, ok, "rule registered")
	found := rulestest.RunRuleOnCases(t, rule, nil, cases)
	for _, name := range []string{"main", "helper and subtest", "test setenv", "temporary xdg", "main calls suite in helper", "cache after build", "temporary xdg in command", "empty cache", "changed xdg passed to command", "assertions between", "build in closure", "command run by helper"} {
		assert.Len(t, found[name], 1, name)
	}
	for _, name := range []string{"cache in main helper", "cache in external helper", "cache in test helper", "cache in test", "cache in command", "cache expression in command", "real xdg in command", "unknown helper", "unknown imported helper", "unrelated setenv", "home after build", "no home", "other command", "cache named only when absent", "cache set by helper of command", "environment of a helper", "real home in command", "returned command"} {
		assert.Empty(t, found[name], name)
	}
}
