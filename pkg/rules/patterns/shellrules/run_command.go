package shellrules

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/aiseeq/akit/v2/shellcmd"
)

// printingCommand is a command whose arguments are text, also when they read
// as a command: echo go test, warn go test failed.
var printingCommand = regexp.MustCompile(`^(?:echo|printf|git|grep|e?grep|rg|which|type|\[|\[\[|test)$|log|warn|info|say|fail|die|note|msg|err|usage`)

// goArgs returns the arguments of the go subcommand a call runs, its own or
// the one its last words start (pc_run host go test ./...), with the
// subcommand's name; "" for any other call. A command that sets GOFLAGS
// itself is read as the go call inside it.
func goArgs(call *shellcmd.Call) (sub string, args []string) {
	words := append([]string{call.Name}, call.Args...)
	if call.Name != "go" {
		if printingCommand.MatchString(call.Name) || slices.ContainsFunc(words, func(w string) bool { return strings.HasPrefix(w, "GOFLAGS=") }) {
			return "", nil
		}
		at := slices.IndexFunc(words, func(w string) bool { return path.Base(w) == "go" })
		if at < 0 || at+1 >= len(words) || words[at+1] != "test" {
			return "", nil
		}
		words = words[at:]
	}
	words = words[1:]
	for len(words) > 1 && strings.HasPrefix(words[0], "-") { // go -C dir test
		if words[0] == "-C" {
			words = words[1:]
		}
		words = words[1:]
	}
	if len(words) == 0 {
		return "", nil
	}
	return words[0], words[1:]
}

var (
	graftRun     = regexp.MustCompile(`^(?:gate|install|deploy|release|commit|merge|all|lint|(?:test|build|deploy|e2e|smoke|bench)(?:-.*)?|.*-(?:tests?|build|deploy))$`)
	packageRun   = regexp.MustCompile(`^(?:test|build|e2e|deploy)(?:[:-].*)?$`)
	makeRun      = regexp.MustCompile(`^(?:all|install|(?:test|build|deploy|release)(?:-.*)?)$`)
	runScript    = regexp.MustCompile(`(?:^|[-_])(?:deploy|rollout|release|build|tests?|e2e)(?:[-_.]|$)`)
	lookScript   = regexp.MustCompile(`(?:^|[-_])(?:status|wait|health|version|list|logs?|notify|state|history|report|probe|connection)(?:[-_.]|$)`)
	checkScript  = regexp.MustCompile(`(?:^|[-_])check(?:[-_.]|$)`)
	scriptSuffix = regexp.MustCompile(`\.(?:sh|bash)$`)
)

// runsWork reports a call that runs tests, a build or a deploy: work a stop
// in the middle throws away.
func runsWork(call *shellcmd.Call) bool {
	if sub, _ := goArgs(call); sub != "" {
		return slices.Contains([]string{"test", "build", "install", "vet"}, sub)
	}
	args := call.Args
	if slices.ContainsFunc(args, func(a string) bool { return a == "--version" || a == "--help" || a == "-h" }) {
		return false
	}
	first := func(skip ...string) string {
		for _, a := range args {
			if !strings.HasPrefix(a, "-") && !slices.Contains(skip, a) {
				return a
			}
		}
		return ""
	}
	switch call.Name {
	case "graft":
		task := first("run")
		return graftRun.MatchString(task) && !looks(task)
	case "npm", "pnpm", "yarn", "bun":
		return packageRun.MatchString(first("run"))
	case "jest", "vitest", "pytest", "tox", "ansible-playbook":
		return true
	case "playwright":
		return first() == "test"
	case "npx", "bunx":
		return slices.Contains([]string{"jest", "vitest"}, first()) || first() == "playwright" && first("playwright") == "test"
	case "next", "vite":
		return first() == "build"
	case "cargo":
		return slices.Contains([]string{"test", "build"}, first())
	case "make":
		return slices.ContainsFunc(args, makeRun.MatchString)
	case "docker", "podman", "docker-compose":
		return first("compose", "buildx", "image") == "build" || slices.Contains(args, "buildx") && slices.Contains(args, "bake")
	}
	return isRunScript(path.Base(calledScript(call)))
}

// calledScript returns the path of the shell script a call runs, by its
// name or as the argument of a shell; "" for any other call.
func calledScript(call *shellcmd.Call) string {
	if scriptSuffix.MatchString(call.Name) {
		return call.Name
	}
	if !shellcmd.IsShell(call.Name) {
		return ""
	}
	source, _, script := shellcmd.ShellScript(call.Name, call.Args)
	if script = strings.Trim(script, `"'`); source != shellcmd.ScriptFile || !scriptSuffix.MatchString(script) {
		return ""
	}
	return script
}

func isRunScript(name string) bool {
	return name != "" && runScript.MatchString(name) && !looks(name)
}

// looks reports the name of a task or a script that looks at something or
// waits for it.
func looks(name string) bool {
	return lookScript.MatchString(name) || checkScript.MatchString(name)
}

// onlyLooks leaves out a check with a word of work in its name: check-build.sh
// may look at a build or build by itself, and the name does not tell which.
func onlyLooks(name string) bool {
	return lookScript.MatchString(name) || checkScript.MatchString(name) && !runScript.MatchString(name)
}

var testDir = regexp.MustCompile(`(?:^|/)tests?/`)

// testScript is a script that tests other scripts: it runs them under a
// deadline to see how they behave. A deploy-test.sh deploys to a test host.
var testScript = regexp.MustCompile(`(?:_test\.sh|\.bats)$`)
