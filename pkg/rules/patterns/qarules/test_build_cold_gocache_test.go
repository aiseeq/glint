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
	const isolateSource = `package isolate
import ("fmt"; "os")
func Pin() { os.Setenv("GOCACHE", "/cache") }
func Each() { for _, f := range []func(){Pin} { f() } }
func Print() { fmt.Println("GOCACHE") }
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
		"context command": {"sample_test.go": `package sample
import ("testing"; "os/exec")
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); _ = exec.CommandContext(t.Context(), "go", "build", ".").Run() }
`},
		"helper called by two tests": {"sample_test.go": `package sample
import ("testing"; "os/exec")
func isolate(t *testing.T) { t.Setenv("HOME", t.TempDir()) }
func TestFirst(t *testing.T) { isolate(t) }
func TestBuild(t *testing.T) { isolate(t); _ = exec.Command("go", "build", ".").Run() }
`},
		"helper returns early": {"sample_test.go": `package sample
import ("testing"; "os/exec")
func isolate(t *testing.T, on bool) { if on { t.Setenv("HOME", t.TempDir()); return }; panic("off") }
func TestBuild(t *testing.T) { isolate(t, true); _ = exec.Command("go", "build", ".").Run() }
`},
		"literal called at once": {"sample_test.go": `package sample
import ("testing"; "os/exec")
func TestBuild(t *testing.T) { func() { t.Setenv("HOME", t.TempDir()) }(); _ = exec.Command("go", "build", ".").Run() }
`},
		"literal passed to a call": {"sample_test.go": `package sample
import ("testing"; "os/exec"; "sync")
var once sync.Once
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); once.Do(func() { _ = exec.Command("go", "build", ".").Run() }) }
`},
		"closure of the test in a subtest": {"sample_test.go": `package sample
import ("testing"; "os/exec")
func TestBuild(t *testing.T) { build := func() { _ = exec.Command("go", "build", ".").Run() }; t.Setenv("HOME", t.TempDir()); t.Run("x", func(t *testing.T) { build() }) }
`},
		"home from a variable": {"sample_test.go": `package sample
import ("testing"; "os/exec"; "os"; "path/filepath")
func TestMain(m *testing.M) { home, _ := os.MkdirTemp("", "home-"); os.Setenv("HOME", filepath.Join(home, "x")); os.Exit(m.Run()) }
func TestBuild(t *testing.T) { _ = exec.Command("go", "build", ".").Run() }
`},
		"cache named in another function of the program": {"sample_test.go": `package sample
import ("testing"; "os/exec"; "example.com/rulestest/isolate")
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); isolate.Print(); _ = exec.Command("go", "build", ".").Run() }
`,
			"isolate/isolate.go": isolateSource,
		},
		"real xdg kept": {"sample_test.go": `package sample
import ("testing"; "os/exec"; "os")
func TestMain(m *testing.M) { cache, _ := os.UserCacheDir(); os.Setenv("XDG_CACHE_HOME", cache); os.Setenv("HOME", "/tmp/home"); os.Exit(m.Run()) }
func TestBuild(t *testing.T) { _ = exec.Command("go", "build", ".").Run() }
`},
		"home put back": {"sample_test.go": `package sample
import ("testing"; "os/exec"; "os")
func TestBuild(t *testing.T) { old := os.Getenv("HOME"); os.Setenv("HOME", t.TempDir()); os.Setenv("HOME", old); _ = exec.Command("go", "build", ".").Run() }
`},
		"home put back at the end": {"sample_test.go": `package sample
import ("testing"; "os/exec"; "os")
func TestBuild(t *testing.T) { old := os.Getenv("HOME"); defer os.Setenv("HOME", old); _ = exec.Command("go", "build", ".").Run() }
`},
		"child mode ends": {"sample_test.go": `package sample
import ("testing"; "os/exec"; "os")
func TestMain(m *testing.M) { if os.Getenv("CHILD") == "1" { os.Setenv("HOME", "/tmp/home"); os.Exit(0) }; os.Exit(m.Run()) }
func TestBuild(t *testing.T) { _ = exec.Command("go", "build", ".").Run() }
`},
		"skipped branch": {"sample_test.go": `package sample
import ("testing"; "os/exec")
func TestBuild(t *testing.T) { if testing.Short() { t.Setenv("HOME", t.TempDir()); t.Skip() }; _ = exec.Command("go", "build", ".").Run() }
`},
		"home of a subtest": {"sample_test.go": `package sample
import ("testing"; "os/exec")
func TestBuild(t *testing.T) { t.Run("x", func(t *testing.T) { t.Setenv("HOME", t.TempDir()) }); _ = exec.Command("go", "build", ".").Run() }
`},
		"cache in a table of functions": {"sample_test.go": `package sample
import ("testing"; "os/exec")
func TestBuild(t *testing.T) { for _, tc := range []struct{ setup func(t *testing.T) }{{func(t *testing.T) { t.Setenv("GOCACHE", "/cache") }}} { t.Setenv("HOME", t.TempDir()); tc.setup(t); _ = exec.Command("go", "build", ".").Run() } }
`},
		"cache by a function passed on": {"sample_test.go": `package sample
import ("testing"; "os/exec"; "example.com/rulestest/isolate")
func apply(f func()) { f() }
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); apply(isolate.Pin); _ = exec.Command("go", "build", ".").Run() }
`,
			"isolate/isolate.go": isolateSource,
		},
		"cache of a command passed to a helper": {"sample_test.go": `package sample
import ("testing"; "os/exec"; "os")
func run(cmd *exec.Cmd, home string) { cmd.Env = append(os.Environ(), "HOME="+home); _ = cmd.Run() }
func TestBuild(t *testing.T) { real := os.Getenv("HOME"); t.Setenv("HOME", t.TempDir()); run(exec.Command("go", "build", "."), real) }
`},
		"method of several types": {"sample_test.go": `package sample
import ("testing"; "os/exec")
type a struct{}
type b struct{}
func (a) set(t *testing.T) { t.Setenv("HOME", t.TempDir()) }
func (b) set(t *testing.T) {}
type setter interface{ set(*testing.T) }
func all() []setter { return []setter{b{}} }
func TestBuild(t *testing.T) { for _, s := range all() { s.set(t) }; _ = exec.Command("go", "build", ".").Run() }
`},
		"xdg unset": {"sample_test.go": `package sample
import ("testing"; "os/exec"; "os")
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); os.Unsetenv("XDG_CACHE_HOME"); _ = exec.Command("go", "build", ".").Run() }
`},
		"home under a temporary directory": {"sample_test.go": `package sample
import ("testing"; "os/exec")
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()+"/home"); _ = exec.Command("go", "build", ".").Run() }
`},
		"conversion between": {"sample_test.go": `package sample
import ("testing"; "os/exec")
type kind string
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); t.Log(kind("x")); _ = exec.Command("go", "build", ".").Run() }
`},
		"package variable called": {"sample_test.go": `package sample
import ("testing"; "os/exec")
var hook = func() {}
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); hook(); _ = exec.Command("go", "build", ".").Run() }
`},
		"home replaced at the end": {"sample_test.go": `package sample
import ("testing"; "os/exec"; "os")
func TestBuild(t *testing.T) { defer func() { os.Setenv("HOME", "/tmp/home") }(); _ = exec.Command("go", "build", ".").Run() }
`},
		"another command gets its own environment": {"sample_test.go": `package sample
import ("testing"; "os/exec"; "os")
func TestBuild(t *testing.T) { dir := t.TempDir(); t.Setenv("HOME", dir); build := exec.Command("go", "build", "."); build.Env = append(os.Environ(), "GOPROXY=off"); _ = build.Run(); cmd := exec.Command("./tool"); cmd.Env = []string{"HOME=" + dir, "PATH=" + os.Getenv("PATH")}; _ = cmd.Run() }
`},
		"variables added to the environment of the command": {"sample_test.go": `package sample
import ("testing"; "os/exec"; "runtime")
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); cmd := exec.Command("go", "build", "."); cmd.Env = append(cmd.Environ(), "GOOS=" + runtime.GOOS); _ = cmd.Run() }
`},
		"real home of another test": {"sample_test.go": `package sample
import ("testing"; "os/exec")
type env struct{ home string }
func TestOther(t *testing.T) { e := env{home: "/home/u"}; t.Setenv("HOME", e.home) }
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); _ = exec.Command("go", "build", ".").Run() }
`},
		"cache name in a constant of a package": {"sample_test.go": `package sample
import ("testing"; "os/exec")
const cacheName = "GOCACHE"
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); t.Setenv(cacheName, "/real"); _ = exec.Command("go", "build", ".").Run() }
`},
		"home of the process replaced only when absent": {"sample_test.go": `package sample
import ("testing"; "os/exec"; "os")
func TestBuild(t *testing.T) { if os.Getenv("HOME") == "" { os.Setenv("HOME", t.TempDir()) }; _ = exec.Command("go", "build", ".").Run() }
`},
		"home a helper puts back": {"sample_test.go": `package sample
import ("testing"; "os/exec")
var realHome string
func back(t *testing.T) { t.Setenv("HOME", realHome) }
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); back(t); _ = exec.Command("go", "build", ".").Run() }
`},
		"home put back by a deferred call": {"sample_test.go": `package sample
import ("testing"; "os/exec"; "os")
var realHome = os.Getenv("HOME")
func prepare(t *testing.T) { defer os.Setenv("HOME", realHome); os.Setenv("HOME", t.TempDir()) }
func TestBuild(t *testing.T) { prepare(t); _ = exec.Command("go", "build", ".").Run() }
`},
		"environment of the process before the change": {"sample_test.go": `package sample
import ("testing"; "os/exec"; "os")
var realEnv = os.Environ()
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); cmd := exec.Command("go", "build", "."); cmd.Env = realEnv; _ = cmd.Run() }
`},
		"environment made by another module": {"sample_test.go": `package sample
import ("testing"; "os/exec"; "ext.example/envkit")
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); cmd := exec.Command("go", "build", "."); cmd.Env = envkit.Env(); _ = cmd.Run() }
`},
		"command given to another module": {"sample_test.go": `package sample
import ("testing"; "os/exec"; "ext.example/envkit")
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); cmd := exec.Command("go", "build", "."); envkit.Run(cmd) }
`},
		"command given to a helper with its own environment": {"sample_test.go": `package sample
import ("testing"; "os/exec")
var kept []string
func run(cmd *exec.Cmd) { cmd.Env = kept; _ = cmd.Run() }
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); run(exec.Command("go", "build", ".")) }
`},
		"home added to the environment": {"sample_test.go": `package sample
import ("testing"; "os/exec"; "os")
var realHome = os.Getenv("HOME")
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); cmd := exec.Command("go", "build", "."); cmd.Env = append(os.Environ(), "HOME=" + realHome); _ = cmd.Run() }
`},
		"home at a path that is not temporary": {"sample_test.go": `package sample
import ("testing"; "os/exec")
func TestBuild(t *testing.T) { t.Setenv("HOME", "/home/builder"); _ = exec.Command("go", "build", ".").Run() }
`},
		"another command in the variable": {"sample_test.go": `package sample
import ("testing"; "os/exec")
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); cmd := exec.Command("go", "build", "."); cmd = exec.Command("true"); _ = cmd.Run() }
`},
		"command returned to the caller": {"sample_test.go": `package sample
import ("testing"; "os/exec")
var kept []string
func build() *exec.Cmd { return exec.Command("go", "build", ".") }
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); cmd := build(); cmd.Env = kept; _ = cmd.Run() }
`},
		"home replaced only when absent": {"sample_test.go": `package sample
import ("testing"; "os/exec"; "os")
func TestBuild(t *testing.T) { home := os.Getenv("HOME"); if home == "" { home = t.TempDir() }; t.Setenv("HOME", home); _ = exec.Command("go", "build", ".").Run() }
`},
		"cache by a function in a list": {"sample_test.go": `package sample
import ("testing"; "os/exec"; "example.com/rulestest/isolate")
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); isolate.Each(); _ = exec.Command("go", "build", ".").Run() }
`,
			"isolate/isolate.go": isolateSource,
		},
		"suite run by a shared helper": {
			"suite/suite.go": `package suite
import ("os"; "testing")
func Run(m *testing.M) { os.Setenv("HOME", "/tmp/home"); os.Exit(m.Run()) }
`,
			"a/a_test.go": `package a
import ("testing"; "example.com/rulestest/suite")
func TestMain(m *testing.M) { suite.Run(m) }
func TestNothing(t *testing.T) {}
`,
			"b/b_test.go": `package b
import ("testing"; "os/exec"; "example.com/rulestest/suite")
func TestMain(m *testing.M) { suite.Run(m) }
func TestBuild(t *testing.T) { _ = exec.Command("go", "build", ".").Run() }
`,
		},
		"home of another command": {"sample_test.go": imports + `
func TestBuild(t *testing.T) { t.Setenv("HOME", t.TempDir()); build := exec.Command("go", "build", "."); build.Env = append(os.Environ(), "GOPROXY=off"); _ = build.Run(); run := exec.Command("./tool"); run.Env = append(os.Environ(), "HOME="+t.TempDir()); _ = run.Run() }
`},
		"name used twice": {"sample_test.go": imports + `
func TestMain(m *testing.M) { if dir := os.Getenv("CHILD"); dir != "" { os.Exit(m.Run()) }; dir, _ := os.MkdirTemp("", "home-"); os.Setenv("HOME", dir); os.Exit(m.Run()) }
func TestBuild(t *testing.T) { _ = exec.Command("go", "build", ".").Run() }
`},
		"real home through a variable": {"sample_test.go": imports + `
func TestBuild(t *testing.T) { real := os.Getenv("HOME"); t.Setenv("HOME", t.TempDir()); cmd := exec.Command("go", "build", "."); env := append(os.Environ(), "HOME="+real); cmd.Env = env; _ = cmd.Run() }
`},
		"real home by a function": {"sample_test.go": imports + `
func clean(home string) []string { return []string{"HOME=" + home} }
func TestBuild(t *testing.T) { real := os.Getenv("HOME"); t.Setenv("HOME", t.TempDir()); cmd := exec.Command("go", "build", "."); cmd.Env = clean(real); _ = cmd.Run() }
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
	for _, name := range []string{
		"main",
		"home of another command",
		"name used twice",
		"xdg unset",
		"home under a temporary directory",
		"conversion between",
		"package variable called",
		"suite run by a shared helper",
		"helper and subtest",
		"test setenv",
		"temporary xdg",
		"main calls suite in helper",
		"assertions between",
		"build in closure",
		"command run by helper",
		"context command",
		"helper called by two tests",
		"helper returns early",
		"literal called at once",
		"literal passed to a call",
		"closure of the test in a subtest",
		"home from a variable",
		"another command gets its own environment",
		"variables added to the environment of the command",
		"real home of another test",
	} {
		assert.Len(t, found[name], 1, name)
	}
	// A cache named anywhere in the test package counts.
	for _, name := range []string{
		"cache named in another function of the program",
		"cache name in a constant of a package",
		"home replaced at the end",
		"home replaced only when absent",
		"home of the process replaced only when absent",
		"home a helper puts back",
		"home put back by a deferred call",
		"environment of the process before the change",
		"environment made by another module",
		"command given to another module",
		"command given to a helper with its own environment",
		"home added to the environment",
		"home at a path that is not temporary",
		"another command in the variable",
		"command returned to the caller",
		"cache by a function in a list",
		"real home through a variable",
		"real home by a function",
		"cache in main helper",
		"cache in external helper",
		"cache in test helper",
		"cache in test",
		"cache in command",
		"cache expression in command",
		"real xdg in command",
		"unknown helper",
		"unknown imported helper",
		"unrelated setenv",
		"home after build",
		"no home",
		"other command",
		"cache named only when absent",
		"cache set by helper of command",
		"environment of a helper",
		"real home in command",
		"returned command",
		"cache after build",
		"temporary xdg in command",
		"empty cache",
		"changed xdg passed to command",
		"real xdg kept",
		"home put back",
		"home put back at the end",
		"child mode ends",
		"skipped branch",
		"home of a subtest",
		"cache in a table of functions",
		"cache by a function passed on",
		"cache of a command passed to a helper",
		"method of several types",
	} {
		assert.Empty(t, found[name], name)
	}
}
