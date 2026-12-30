package qarules

import (
	"fmt"
	"strings"
	"testing"
)

// selfExecAnsweredBy builds a package whose TestMain is given, with a test
// that starts the own binary with APP_CHILD=1 added to the environment.
func selfExecAnsweredBy(testMain, more, mark string) map[string]string {
	return map[string]string{"app/app.go": "package app\n" + more, "app/app_test.go": `package app

import (
	"os"
	"os/exec"
	"testing"
)

` + testMain + `

func TestStart(t *testing.T) {
	cmd := exec.Command(os.Args[0])` + mark + `
	cmd.Env = append(os.Environ(), "APP_CHILD=1")
	_ = cmd.Run()
}
`}
}

// selfExecInitAnswers builds a package with the given init and a TestMain
// that runs the tests: the init answers the child only where every path
// of it exits.
func selfExecInitAnswers(init, mark string) map[string]string {
	return selfExecAnsweredBy(`func init() {
`+init+`
	if os.Getenv("APP_CHILD") == "1" {
		os.Exit(0)
	}
}

func TestMain(m *testing.M) { os.Exit(m.Run()) }`, "", mark)
}

// An init answers the child only where no path of it returns before the
// answer: a return in a loop, in a range, under a guard the run does not
// tell, in a case another falls through to or in a case of a value the run
// does not tell lets the tests run.
func TestSelfExecInTestRule_InitReturnsOnSomePath(t *testing.T) {
	selfExecCases(t, map[string]map[string]string{
		"answer": selfExecInitAnswers("", ""),
		"return in a loop": selfExecInitAnswers(`	for i := 0; i < 1; i++ {
		if os.Getenv("APP_SKIP") != "" {
			return
		}
	}`, " // boom"),
		"return in a range": selfExecInitAnswers(`	for _, name := range []string{"APP_SKIP"} {
		if os.Getenv(name) != "" {
			return
		}
	}`, " // boom"),
		"return under a guard the run does not tell": selfExecInitAnswers(`	if os.Getenv("APP_SKIP") == "1" {
		return
	}`, " // boom"),
		"case that falls through to a return": selfExecInitAnswers(`	switch os.Getenv("APP_CHILD") {
	case "1":
		fallthrough
	case "2":
		return
	}`, " // boom"),
		"case of a value the run does not tell": selfExecInitAnswers(`	switch os.Getenv("APP_MODE") {
	case "plain":
		return
	}`, " // boom"),
	})
}

// A switch in TestMain answers the child where the case the child takes
// exits; a case of another value, or one the run may not reach, does not.
func TestSelfExecInTestRule_TestMainSwitch(t *testing.T) {
	main := func(tag, value string) string {
		return `func TestMain(m *testing.M) {
	switch os.Getenv("` + tag + `") {
	case "` + value + `":
		os.Exit(0)
	}
	os.Exit(m.Run())
}`
	}
	selfExecCases(t, map[string]map[string]string{
		"case of the child":         selfExecAnsweredBy(main("APP_CHILD", "1"), "", ""),
		"case of another value":     selfExecAnsweredBy(main("APP_CHILD", "2"), "", " // boom"),
		"case the run may not take": selfExecAnsweredBy(main("APP_MODE", "child"), "", " // boom"),
	})
}

// A function TestMain asks answers the child where every return the run
// may reach gives the same value; a path that exits gives none; a loop or
// a switch that falls through with a return in it leaves the value unknown.
func TestSelfExecInTestRule_PredicateOfTheChild(t *testing.T) {
	asks := func(cond string) string {
		return `func TestMain(m *testing.M) {
	if ` + cond + ` {
		os.Exit(0)
	}
	os.Exit(m.Run())
}`
	}
	selfExecCases(t, map[string]map[string]string{
		"same value on every path": selfExecAnsweredBy(asks("isChild()"), `
import "os"

func isChild() bool {
	if os.Getenv("APP_MODE") == "1" {
		return os.Getenv("APP_CHILD") == "1"
	}
	return os.Getenv("APP_CHILD") == "1"
}
`, ""),
		"values that differ": selfExecAnsweredBy(asks("isChild()"), `
import "os"

func isChild() bool {
	if os.Getenv("APP_MODE") == "1" {
		return true
	}
	return false
}
`, " // boom"),
		"a string with an end the run does not tell": {
			"app/app.go": `package app

import "os"

func role() string {
	if os.Getenv("APP_MODE") == "1" {
		return "child"
	}
	return os.Getenv("APP_ROLE")
}
`,
			"app/app_test.go": `package app

import (
	"os"
	"os/exec"
	"testing"
)

func TestMain(m *testing.M) {
	if role() == "child" {
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestStart(t *testing.T) {
	cmd := exec.Command(os.Args[0]) // boom
	cmd.Env = append(os.Environ(), "APP_ROLE=child"+os.Getenv("APP_SUFFIX"))
	_ = cmd.Run()
}
`,
		},
		"a count of arguments the run does not tell": {
			"app/app.go": `package app

import "os"

func count() int {
	if os.Getenv("APP_MODE") == "1" {
		return 2
	}
	return len(os.Args)
}
`,
			"app/app_test.go": `package app

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if count() == 2 {
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestStart(t *testing.T) {
	cmd := exec.Command(os.Args[0], append([]string{"child"}, strings.Fields(os.Getenv("APP_ARGS"))...)...) // boom
	_ = cmd.Run()
}
`,
		},
		"a predicate that exits in the child": selfExecAnsweredBy(asks("isChild()"), `
import "os"

func exitInChild() bool {
	if os.Getenv("APP_CHILD") == "1" {
		os.Exit(0)
	}
	return false
}

func isChild() bool {
	if exitInChild() {
		return true
	}
	return false
}
`, ""),
		"a switch that falls through to a return": selfExecAnsweredBy(asks("isChild()"), `
import "os"

func isChild() bool {
	switch os.Getenv("APP_MODE") {
	case "a":
		fallthrough
	case "b":
		return false
	}
	return os.Getenv("APP_CHILD") == "1"
}
`, " // boom"),
		"a loop with a return": selfExecAnsweredBy(asks("isChild()"), `
import "os"

func isChild() bool {
	for i := 0; i < 1; i++ {
		if os.Getenv("APP_MODE") == "a" {
			return false
		}
	}
	return os.Getenv("APP_CHILD") == "1"
}
`, " // boom"),
	})
}

// The child TestMain answers runs the inits before it: a start an init
// makes in the child is followed like any other, and one that starts the
// child again is reported.
func TestSelfExecInTestRule_InitOfTheAnsweredChild(t *testing.T) {
	selfExecExpect(t, map[string]string{"app/app.go": "package app\n", "app/app_test.go": `package app

import (
	"os"
	"os/exec"
	"testing"
)

func init() {
	if os.Getenv("APP_CHILD") == "1" {
		spawn()
	}
}

func spawn() {
	cmd := exec.Command(os.Args[0]) // boom
	cmd.Env = append(os.Environ(), "APP_CHILD=1")
	_ = cmd.Run()
}

func TestMain(m *testing.M) {
	if os.Getenv("APP_CHILD") == "1" {
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestStart(t *testing.T) { spawn() }
`})
}

// selfExecLaunchers builds a package with the given launchers and a TestMain
// with the given head, and a test that makes the call.
func selfExecLaunchers(launchers, head, call string) map[string]string {
	return map[string]string{
		"app/app.go": "package app\n\nimport (\n\t\"os\"\n\t\"os/exec\"\n)\n" + launchers,
		"app/app_test.go": `package app

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
` + head + `
	os.Exit(m.Run())
}

func self(t *testing.T) string {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return bin
}

func TestRun(t *testing.T) {
	` + call + `
}
`}
}

// What a launch passes the child is told through every launcher on the way
// to it, so TestMain answers a child started two or three calls away as it
// answers one started by the test; a child it does not answer, answers
// without an exit or may not answer is still reported.
func TestSelfExecInTestRule_AnswerThroughLaunchers(t *testing.T) {
	const (
		fixed = `
func Run(bin string, command ...string) error {
	if err := start(bin); err != nil {
		return err
	}
	return exec.Command(command[0], command[1:]...).Run()
}

func start(bin string) error {
	cmd := exec.Command(bin, "server")
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
`
		passed = `
func Run(bin, mode string) error { return start(bin, "--quiet", mode) }

func start(path, flag, name string) error { return launch(name, flag, path) }

func launch(mode, flag, bin string) error {
	cmd := exec.Command(bin, mode, flag)
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
`
		env = `
func Run(bin string) error { return start(bin, "server") }

func start(bin, role string) error {
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(), "APP_ROLE="+role)
	return cmd.Run()
}
`
		either = `
func Run(bin string, worker bool) error {
	if worker {
		return start(bin, "worker")
	}
	return start(bin, "server")
}

func start(bin, mode string) error {
	cmd := exec.Command(bin, mode)
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
`
		answers = `	if len(os.Args) > 1 && os.Args[1] == "server" {
		os.Exit(1)
	}`
		answersEnv = `	if os.Getenv("APP_ROLE") == "server" {
		os.Exit(1)
	}`
		goesOn = `	if len(os.Args) > 1 && os.Args[1] == "server" {
		println("server")
	}`
		runFixed = `_ = Run(self(t), "sh", "-c", "exit 1")`
	)
	selfExecCases(t, map[string]map[string]string{
		"argument of the last launcher":              selfExecLaunchers(fixed, answers, runFixed),
		"no answer":                                  selfExecLaunchers(fixed, "", runFixed+" // boom"),
		"answer without an exit":                     selfExecLaunchers(fixed, goesOn, runFixed+" // boom"),
		"argument passed through three launchers":    selfExecLaunchers(passed, answers, `_ = Run(self(t), "server")`),
		"another argument passed through three":      selfExecLaunchers(passed, answers, `_ = Run(self(t), "worker") // boom`),
		"environment set by the last launcher":       selfExecLaunchers(env, answersEnv, `_ = Run(self(t))`),
		"environment TestMain does not answer":       selfExecLaunchers(env, answers, `_ = Run(self(t)) // boom`),
		"a launcher that passes one of two commands": selfExecLaunchers(either, answers, `_ = Run(self(t), false) // boom`),
	})
}

// A parameter a launcher assigns again passes the child what it was assigned,
// not only what the call gave it: TestMain answers the child where it answers
// both.
func TestSelfExecInTestRule_LauncherAssignsItsParameter(t *testing.T) {
	const run = `
func Run(bin string) error { return start(bin, "server") }
`
	start := func(assign string) string {
		return `
func start(bin, mode string) error {
	` + assign + `
	return exec.Command(bin, mode).Run()
}
`
	}
	const answers = `	if len(os.Args) > 1 && os.Args[1] == "server" {
		os.Exit(1)
	}`
	inTest := func(launcher, call string) map[string]string {
		return map[string]string{"app/app.go": "package app\n", "app/app_test.go": `package app

import (
	"os"
	"os/exec"
	"testing"
)

func TestMain(m *testing.M) {
` + answers + `
	os.Exit(m.Run())
}
` + launcher + `
func TestRun(t *testing.T) {
	` + call + `
}
`}
	}
	other := run + start(`mode = "worker"`)
	same := run + start(`if mode == "" {
		mode = "server"
	}`)
	shadow := run + start(`if bin == "" {
		mode := "worker"
		println(mode)
	}`)
	const libImports = "\nvar _ = os.Stderr\n"
	selfExecCases(t, map[string]map[string]string{
		"another value":                       selfExecLaunchers(libImports+other, answers, `_ = Run(self(t)) // boom`),
		"the same value":                      selfExecLaunchers(libImports+same, answers, `_ = Run(self(t))`),
		"another variable of the name":        selfExecLaunchers(libImports+shadow, answers, `_ = Run(self(t))`),
		"another value, one launcher":         selfExecLaunchers(libImports+start(`mode = "worker"`), answers, `_ = start(self(t), "server") // boom`),
		"test file: another value":            inTest(other, `_ = Run(os.Args[0]) // boom`),
		"test file: the same value":           inTest(same, `_ = Run(os.Args[0])`),
		"test file: another variable of name": inTest(shadow, `_ = Run(os.Args[0])`),
	})
}

// A launcher of a test file that calls another does not hand it its own rest
// of arguments because the other names a variable of its own the same.
func TestSelfExecInTestRule_RestNamedAsAnotherLaunchersVariable(t *testing.T) {
	selfExecExpect(t, map[string]string{"app/app.go": "package app\n", "app/app_test.go": `package app

import (
	"os"
	"os/exec"
	"testing"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "server" {
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func run(bin string, args ...string) error {
	if len(args) == 0 {
		return nil
	}
	return start(bin)
}

func start(bin string) error {
	args := []string{"worker"}
	return exec.Command(bin, args...).Run()
}

func TestRun(t *testing.T) {
	_ = run(os.Args[0], "server") // boom
}
`})
}

// A launch at the end of a long chain of launchers is told in the time the
// chain takes to walk, from whichever launcher the test enters it.
func TestSelfExecInTestRule_AnswerThroughLongChain(t *testing.T) {
	const n = 60
	var src, tests strings.Builder
	src.WriteString("package app\n\nimport \"os/exec\"\n\n")
	tests.WriteString("package app\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nfunc TestMain(m *testing.M) {\n\tif len(os.Args) > 1 && os.Args[1] == \"server\" {\n\t\tos.Exit(1)\n\t}\n\tos.Exit(m.Run())\n}\n\n")
	for i := 1; i < n; i++ {
		fmt.Fprintf(&src, "func f%d(bin, mode string) error { return f%d(bin, mode) }\n\n", i, i+1)
	}
	fmt.Fprintf(&src, "func f%d(bin, mode string) error { return exec.Command(bin, mode).Run() }\n", n)
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&tests, "func TestF%d(t *testing.T) { _ = f%d(os.Args[0], \"server\") }\n", i, i)
	}
	places := selfExecWithin(t, map[string]string{"app/app.go": src.String(), "app/app_test.go": tests.String()}, "a chain of 60 launchers")
	if len(places) != 0 {
		t.Fatalf("places %q, want none: TestMain answers every child", places)
	}
}
