package qarules

import (
	"maps"
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// A function is proven by its calls until it is used as a value. The name
// of a variable, a field, a type or a function of another package says
// nothing of it; the function itself, taken in its package, in a test of it
// or through an import, does: whoever holds it may pass it anything. A test
// has no types, so any use of the name in a test of the package counts.
func TestSelfExecInTestRule_ValueUseIsOfTheFunction(t *testing.T) {
	app := map[string]string{
		"app/app.go": `package app

import (
	"os"
	"os/exec"
)

func Start() error { return Spawn("child:" + os.Getenv("HOME")) }

func Spawn(mode string) error {
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "APP_CHILD="+mode)
	return cmd.Start()
}
`,
		"app/main_test.go": `package app

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	if os.Getenv("APP_CHILD") != "" {
		os.Exit(0)
	}
	os.Exit(m.Run())
}
`,
		"app/app_test.go": "package app\n\nimport \"testing\"\n\nfunc TestStart(t *testing.T) { _ = Start() }\n",
	}
	tests := map[string]struct {
		path, source string
		reported     bool
	}{
		"a variable of another package": {path: "other/other.go", source: "package other\n\nfunc Count() int {\n\tSpawn := 1\n\treturn Spawn\n}\n"},
		"a field of another package":    {path: "other/other.go", source: "package other\n\ntype Limits struct{ Spawn int }\n\nfunc Of(l Limits) Limits { return Limits{Spawn: l.Spawn + 1} }\n"},
		"a function of another package taken as a value": {path: "other/other.go",
			source: "package other\n\nfunc Spawn(mode string) error { return nil }\n\nvar Launch = Spawn\n"},
		"a variable of a type switch": {path: "other/other.go",
			source: "package other\n\nfunc Of(v any) any {\n\tswitch Spawn := v.(type) {\n\tcase int:\n\t\treturn Spawn\n\t}\n\treturn nil\n}\n"},
		"a variable of the package":      {path: "app/more.go", source: "package app\n\nfunc Count() int {\n\tSpawn := 1\n\treturn Spawn\n}\n"},
		"a variable of a test elsewhere": {path: "other/other_test.go", source: "package other\n\nimport \"testing\"\n\nfunc TestCount(t *testing.T) {\n\tSpawn := 1\n\tt.Log(Spawn)\n}\n"},
		"a function of a test elsewhere": {path: "other/other_test.go", source: "package other\n\nimport \"testing\"\n\nfunc Spawn() {}\n\nfunc TestCount(t *testing.T) { t.Cleanup(Spawn) }\n"},

		"taken in the package": {reported: true, path: "app/more.go", source: "package app\n\nvar Launch = Spawn\n"},
		"taken in a body of the package": {reported: true, path: "app/more.go",
			source: "package app\n\nfunc Launcher() func(string) error { return Spawn }\n"},
		"taken through an import": {reported: true, path: "other/other.go", source: "package other\n\nimport \"example.com/rulestest/app\"\n\nvar Launch = app.Spawn\n"},
		"taken in a test of it": {reported: true, path: "app/more_test.go",
			source: "package app\n\nimport \"testing\"\n\nfunc TestLaunch(t *testing.T) {\n\trun := Spawn\n\t_ = run\n}\n"},
		"taken in a test before a variable of the name": {reported: true, path: "app/more_test.go",
			source: "package app\n\nimport \"testing\"\n\nfunc TestLaunch(t *testing.T) {\n\tSpawn := Spawn\n\t_ = Spawn\n}\n"},
		"taken as a value of a table of a test": {reported: true, path: "app/more_test.go",
			source: "package app\n\nimport \"testing\"\n\ntype hooks struct{ Spawn func(string) error }\n\nfunc TestLaunch(t *testing.T) { t.Log(hooks{Spawn: Spawn}) }\n"},
		"taken by a package variable of a test": {reported: true, path: "app/more_test.go", source: "package app\n\nvar launch = Spawn\n"},
		"taken through an import of a test": {reported: true, path: "app/more_test.go",
			source: "package app_test\n\nimport (\n\t\"testing\"\n\n\t\"example.com/rulestest/app\"\n)\n\nfunc TestLaunch(t *testing.T) { t.Log(app.Spawn) }\n"},
		"taken through an import of a test elsewhere": {reported: true, path: "other/other_test.go",
			source: "package other\n\nimport (\n\t\"testing\"\n\n\t\"example.com/rulestest/app\"\n)\n\nfunc TestLaunch(t *testing.T) { t.Log(app.Spawn) }\n"},
		"taken through a dot import of a test": {reported: true, path: "app/more_test.go",
			source: "package app_test\n\nimport (\n\t\"testing\"\n\n\t. \"example.com/rulestest/app\"\n)\n\nfunc TestLaunch(t *testing.T) { t.Log(Spawn) }\n"},
	}
	cases := make(map[string]map[string]string, len(tests))
	for name, tc := range tests {
		files := maps.Clone(app)
		files[tc.path] = tc.source
		cases[name] = files
	}
	found := rulestest.RunRuleOnCases(t, NewSelfExecInTestRule(), nil, cases)
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			places := rulestest.ViolationPlaces(found[name])
			if tc.reported {
				assert.Equal(t, []string{"app/app.go:11"}, places)
			} else {
				assert.Empty(t, places)
			}
		})
	}
}

// A call of the function is no use of it as a value however the call names
// it, and what the call passes counts.
func TestSelfExecInTestRule_CallNamesTheFunction(t *testing.T) {
	const head = "\n\nimport (\n\t\"testing\"\n\n\t"
	const launcher = ` {
	cmd := exec.Command(os.Args[0]) // boom
	cmd.Env = append(os.Environ(), "APP_CHILD="+mode)
	return cmd.Start()
}
`
	const imports = "package app\n\nimport (\n\t\"os\"\n\t\"os/exec\"\n)\n"
	const start = "\nfunc Start() error { return Spawn(\"child:\" + os.Getenv(\"HOME\")) }\n"
	plain := imports + start + "\nfunc Spawn(mode string) error" + launcher
	generic := imports + "\nfunc Start() error { return Spawn(\"child:\"+os.Getenv(\"HOME\"), 1) }\n\nfunc Spawn[T any](mode string, v T) error" + launcher
	// The launcher is in a file only the tests of the package see.
	const exported = "package app\n\nfunc Start() error { return nil }\n"
	cases := map[string]map[string]string{}
	add := func(name, app, path, source string, more map[string]string, reported bool) {
		files := map[string]string{
			"app/app.go": app,
			"app/main_test.go": `package app

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	if os.Getenv("APP_CHILD") != "" {
		os.Exit(0)
	}
	os.Exit(m.Run())
}
`,
			"app/app_test.go": "package app\n\nimport \"testing\"\n\nfunc TestStart(t *testing.T) { _ = Start() }\n",
			path:              source,
		}
		maps.Copy(files, more)
		if !reported {
			for path := range files {
				files[path] = strings.ReplaceAll(files[path], " // boom", "")
			}
		}
		cases[name] = files
	}
	const internal = "package app\n\nimport \"testing\"\n\nfunc TestMore(t *testing.T) "
	const external = "package app_test" + head + "\"example.com/rulestest/app\"\n)\n\nfunc TestMore(t *testing.T) "
	const dot = "package app_test" + head + ". \"example.com/rulestest/app\"\n)\n\nfunc TestMore(t *testing.T) "

	add("a call of another package", plain, "other/other.go", "package other\n\nimport \"example.com/rulestest/app\"\n\nfunc Run() error { return app.Spawn(\"other\") }\n", nil, false)
	add("a call of an external test", plain, "app/more_test.go", external+"{ _ = app.Spawn(\"other\") }\n", nil, false)
	add("an empty call of an external test", plain, "app/more_test.go", external+"{ _ = app.Spawn(\"\") }\n", nil, true)
	add("a call through a dot import", plain, "app/more_test.go", dot+"{ _ = Spawn(\"other\") }\n", nil, false)
	add("an empty call with a type argument", generic, "app/more.go", "package app\n\nfunc Run() error { return Spawn[int](\"\", 1) }\n\nfunc Again() error { return Run() }\n",
		map[string]string{"app/more_test.go": internal + "{ _ = Run() }\n"}, true)
	add("an empty call with a type argument in a test", generic, "app/more_test.go", internal+"{ _ = Spawn[int](\"\", 1) }\n", nil, true)
	add("an instance taken as a value in the package", generic, "app/more.go", "package app\n\nvar run = Spawn[int]\n", nil, true)
	add("an instance taken as a value", generic, "app/more_test.go", internal+"{ t.Log(Spawn[int]) }\n", nil, true)

	add("taken in a package variable of a test", plain, "app/more_test.go", "package app\n\nvar get = func() func(string) error { return Spawn }\n", nil, true)
	add("an element of a field of a test", imports+"\nfunc Start() error { return nil }\n\ntype Server struct{}\n\nfunc (Server) Launch() error { return Spawn(\"\") }\n\nfunc Spawn(mode string) error"+launcher,
		"app/more_test.go", internal+"{\n\tfor _, r := range rows() {\n\t\t_ = r.Launch[0]()\n\t}\n}\n\ntype row struct{ Launch []func() error }\n\nfunc rows() []row { return nil }\n", nil, false)
	add("a method taken as a value", plain, "app/more.go", "package app\n\ntype hook struct{}\n\nfunc (hook) Spawn() {}\n\nvar run = hook{}.Spawn\n", nil, false)

	export := map[string]string{
		"app/export_test.go": imports + "\nfunc Spawn(mode string) error" + launcher,
		"app/app_test.go":    "package app\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nfunc TestStart(t *testing.T) { _ = Spawn(\"child:\" + os.Getenv(\"HOME\")) }\n",
	}
	add("exported to tests and called", exported, "app/more_test.go", external+"{ _ = app.Spawn(\"other\") }\n", export, false)
	add("exported to tests, taken in the package", exported, "app/more_test.go", internal+"{ t.Log(Spawn) }\n", export, true)
	add("exported to tests, taken by an external test", exported, "app/more_test.go", external+"{ t.Log(app.Spawn) }\n", export, true)
	add("exported to tests, taken through a dot import", exported, "app/more_test.go", dot+"{ t.Log(Spawn) }\n", export, true)
	add("exported to tests, taken by a variable", exported, "app/more_test.go", "package app_test\n\nimport \"example.com/rulestest/app\"\n\nvar run = app.Spawn\n", export, true)
	generated := maps.Clone(export)
	generated["app/zgen_test.go"] = "//go:build ignore\n\npackage main\n\nfunc main() {}\n"
	add("exported to tests beside a program", exported, "app/more_test.go", external+"{ t.Log(app.Spawn) }\n", generated, true)
	add("a constant exported to tests", exported, "app/more_test.go", external+"{ _ = app.Spawn(app.Child) }\n",
		map[string]string{"app/export_test.go": export["app/export_test.go"] + "\nconst Child = \"child\"\n", "app/app_test.go": export["app/app_test.go"]}, false)
	add("exported to tests of a directory of tests", exported, "app/more_test.go", external+"{ t.Log(app.Spawn) }\n", export, true)
	alone := cases["exported to tests of a directory of tests"]
	delete(alone, "app/app.go")
	add("a constant through a dot import", plain, "app/more_test.go", dot+"{ _ = Spawn(Child) }\n",
		map[string]string{"app/child.go": "package app\n\nconst Child = \"child\"\n"}, false)
	genericExport := map[string]string{
		"app/export_test.go": imports + "\nfunc Spawn[T any](mode string, v T) error" + launcher,
		"app/app_test.go":    "package app\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nfunc TestStart(t *testing.T) { _ = Spawn(\"child:\"+os.Getenv(\"HOME\"), 1) }\n",
	}
	add("exported to tests, an empty call with a type argument", exported, "app/more_test.go", external+"{ _ = app.Spawn[int](\"\", 1) }\n", genericExport, true)
	add("exported to tests, an empty call with a type argument through a dot import", exported, "app/more_test.go", dot+"{ _ = Spawn[int](\"\", 1) }\n", genericExport, true)
	selfExecCases(t, cases)
}

// A project that names no executable of its own is left at once. The cases of
// the other tests share a module, where a neighbour names it.
func TestSelfExecInTestRule_ProjectNamesItselfInOnePlace(t *testing.T) {
	test := "package app\n\nimport \"testing\"\n\nfunc TestStart(t *testing.T) { _ = Start() }\n"
	for name, source := range map[string]string{
		"a path of the process": "package app\n\nimport \"os/exec\"\n\nfunc Start() error {\n\treturn exec.Command(\"/proc/self/exe\").Start()\n}\n",
		"a package variable":    "package app\n\nimport (\n\t\"os\"\n\t\"os/exec\"\n)\n\nvar self = os.Args[0]\n\nfunc Start() error { return exec.Command(self).Start() }\n",
		"a body":                "package app\n\nimport (\n\t\"os\"\n\t\"os/exec\"\n)\n\nfunc Start() error { return exec.Command(os.Args[0]).Start() }\n",
	} {
		t.Run(name, func(t *testing.T) {
			assert.Len(t, selfExecPlaces(t, map[string]string{"app/app.go": source, "app/app_test.go": test}), 1)
		})
	}
}

// Each module of a repository is loaded with objects of its own.
func TestSelfExecInTestRule_ValueUseInAnotherModule(t *testing.T) {
	module := "module example.com/tool\n\ngo 1.24\n\nrequire example.com/rulestest v0.0.0\n\nreplace example.com/rulestest => ../\n"
	app := "package app\n\nimport (\n\t\"os\"\n\t\"os/exec\"\n)\n\nfunc Start() error { return Spawn(\"child:\" + os.Getenv(\"HOME\")) }\n" +
		"\nfunc Spawn(mode string) error {\n\tcmd := exec.Command(os.Args[0])\n\tcmd.Env = append(os.Environ(), \"APP_CHILD=\"+mode)\n\treturn cmd.Start()\n}\n"
	run := func(tool string) []string {
		return selfExecPlaces(t, map[string]string{
			"app/app.go":       app,
			"app/main_test.go": "package app\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nfunc TestMain(m *testing.M) {\n\tif os.Getenv(\"APP_CHILD\") != \"\" {\n\t\tos.Exit(0)\n\t}\n\tos.Exit(m.Run())\n}\n",
			"app/app_test.go":  "package app\n\nimport \"testing\"\n\nfunc TestStart(t *testing.T) { _ = Start() }\n",
			"tool/go.mod":      module,
			"tool/tool.go":     "package tool\n\nimport \"example.com/rulestest/app\"\n\n" + tool,
		})
	}
	assert.Equal(t, []string{"app/app.go:11"}, run("var Run = app.Spawn\n"))
	assert.Empty(t, run("func Run() error { return app.Spawn(\"other\") }\n"))
	assert.Empty(t, run("func Spawn() {}\n\nvar Run, Start = Spawn, app.Start\n"))
}

// What a launch passes the child is what the variable holds at the launch: a
// value it gets after it is another child's.
func TestSelfExecInTestRule_ArgumentAssignedAgain(t *testing.T) {
	launch := func(body string) map[string]string {
		return map[string]string{"app/app_test.go": `package app

import (
	"os"
	"os/exec"
	"testing"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "server" {
		os.Exit(0)
	}
	os.Exit(m.Run())
}

` + body}
	}
	selfExecCases(t, map[string]map[string]string{
		"after the launch": launch(`func TestStart(t *testing.T) {
	mode := "server"
	_ = exec.Command(os.Args[0], mode).Run()
	mode = "worker"
	t.Log(mode)
}
`),
		"before the launch": launch(`func TestStart(t *testing.T) {
	mode := "server"
	t.Log(mode)
	mode = "worker"
	_ = exec.Command(os.Args[0], mode).Run() // boom
}
`),
		"on one of the paths to the launch": launch(`func TestStart(t *testing.T) {
	mode := "server"
	if testing.Short() {
		mode = "worker"
	}
	_ = exec.Command(os.Args[0], mode).Run() // boom
}
`),
		"by a loop that comes back to the launch": launch(`func TestStart(t *testing.T) {
	mode := "server"
	for range 2 {
		_ = exec.Command(os.Args[0], mode).Run() // boom
		mode = "worker"
	}
}
`),
		"to the parameter of the function that launches, after it": launch(`func start(mode string) {
	_ = exec.Command(os.Args[0], mode).Run()
	mode = "worker"
	println(mode)
}

func TestStart(t *testing.T) { start("server") }
`),
		"to the list the launch is given, after it": launch(`func TestStart(t *testing.T) {
	args := []string{"server"}
	args = append(args, "-v")
	_ = exec.Command(os.Args[0], args...).Run()
	args = []string{"worker"}
	t.Log(args)
}
`),
	})
}
