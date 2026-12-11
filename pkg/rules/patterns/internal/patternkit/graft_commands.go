package patternkit

import (
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"gopkg.in/yaml.v3"
)

// GraftCommand is one command of a .graft.yaml file as shell text: a step
// written as a string, as a list of arguments or as sh:.
type GraftCommand struct {
	Text string
	// GoFlags is the GOFLAGS the task sets for its steps.
	GoFlags string
	node    *yaml.Node
}

// LineAt returns the line of the file that holds a 1-based line of Text.
func (c GraftCommand) LineAt(line int) int {
	if c.node.Style&yaml.LiteralStyle != 0 {
		return c.node.Line + line
	}
	return c.node.Line
}

// ReadGraftCommands returns the commands of the tasks, the gate, the deploy
// targets and the services of a .graft.yaml file; false for any other file.
func ReadGraftCommands(ctx *core.FileContext) ([]GraftCommand, bool) {
	if !ctx.IsGraftConfig() {
		return nil, false
	}
	var doc yaml.Node
	if yaml.Unmarshal(ctx.Content, &doc) != nil || len(doc.Content) == 0 {
		return nil, true
	}
	root := doc.Content[0]
	out := graftSteps(nil, mappingValue(root, "gate"), "")
	for _, task := range mappingValues(mappingValue(root, "tasks")) {
		goFlags := ""
		if v := mappingValue(mappingValue(task, "env"), "GOFLAGS"); v != nil {
			goFlags = v.Value
		}
		out = graftSteps(out, mappingValue(task, "run"), goFlags)
	}
	targets := mappingValues(mappingValue(mappingValue(root, "deploy"), "targets"))
	for _, owner := range append(targets, mappingValues(mappingValue(root, "services"))...) {
		out = graftStep(out, mappingValue(owner, "run"), "")
	}
	return out, true
}

func graftSteps(out []GraftCommand, steps *yaml.Node, goFlags string) []GraftCommand {
	steps = resolveAlias(steps)
	if steps == nil || steps.Kind != yaml.SequenceNode {
		return out
	}
	for _, step := range steps.Content {
		out = graftStep(out, step, goFlags)
	}
	return out
}

func graftStep(out []GraftCommand, step *yaml.Node, goFlags string) []GraftCommand {
	step = resolveAlias(step)
	switch {
	case step == nil:
	case step.Kind == yaml.ScalarNode:
		out = append(out, GraftCommand{Text: step.Value, GoFlags: goFlags, node: step})
	case step.Kind == yaml.SequenceNode:
		out = append(out, GraftCommand{Text: shellText(step.Content), GoFlags: goFlags, node: step})
	case isGraftShellStep(step):
		out = append(out, GraftCommand{Text: step.Content[1].Value, GoFlags: goFlags, node: step.Content[1]})
	}
	return out
}

// shellText writes a list of arguments as the shell command that gives it.
func shellText(argv []*yaml.Node) string {
	words := make([]string, 0, len(argv))
	for _, arg := range argv {
		if arg = resolveAlias(arg); arg.Kind == yaml.ScalarNode {
			words = append(words, QuoteShellWord(arg.Value))
		}
	}
	return strings.Join(words, " ")
}

// QuoteShellWord writes a literal word as shell text; a word of plain
// characters stays as it is, so a command keeps its name readable.
func QuoteShellWord(word string) string {
	plain := func(r rune) bool {
		return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_-./=:,@%+", r)
	}
	if word != "" && strings.IndexFunc(word, func(r rune) bool { return !plain(r) }) < 0 {
		return word
	}
	return "'" + strings.ReplaceAll(word, "'", `'\''`) + "'"
}

func resolveAlias(n *yaml.Node) *yaml.Node {
	if n != nil && n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}

// mappingValues returns the values of a mapping in their order.
func mappingValues(n *yaml.Node) []*yaml.Node {
	if n = resolveAlias(n); n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	var out []*yaml.Node
	for i := 1; i < len(n.Content); i += 2 {
		out = append(out, resolveAlias(n.Content[i]))
	}
	return out
}
