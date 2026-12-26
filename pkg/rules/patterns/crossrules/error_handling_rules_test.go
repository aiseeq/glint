package crossrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/patterns/errrules"
	"github.com/aiseeq/glint/pkg/rules/patterns/gorules"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// errorHandlingRules lists the error-handling rules that share the helpers of
// error_vocabulary.go.
func errorHandlingRules() []rules.Rule {
	return []rules.Rule{
		errrules.NewReturnNilErrorRule(), errrules.NewErrorMaskingRule(), errrules.NewFallbackReturnRule(),
		errrules.NewSilentErrorHandlingRule(), errrules.NewIgnoredErrorRule(), gorules.NewEmptyStructReturnRule(),
		gorules.NewAnonInterfaceDegradationRule(), errrules.NewMainReturnAfterErrorRule(),
		gorules.NewRedundantCompatibilityRule(), errrules.NewSilentConfigErrorRule(), errrules.NewErrorStringCompareRule(),
		errrules.NewErrorStringRule(), errrules.NewErrorWrapRule(), errrules.NewErrorRebuiltFromTextRule(),
		errrules.NewErrorMaskedAsFalseBoolRule(), errrules.NewMaskedErrorOrConditionRule(), errrules.NewErrorCauseDroppedRule(),
		errrules.NewLogAndReturnZeroRule(), gorules.NewConstructorNilReturnRule(), gorules.NewConstructorSwallowsNilDepRule(),
		errrules.NewIgnoredDecisionResultRule(), errrules.NewErrorLengthCheckRule(),
	}
}

// A function implemented in assembly (or bound with go:linkname) has a
// declaration and no body. Every rule must pass over it instead of walking a
// nil body.
func TestErrorHandlingRules_FunctionWithoutBody(t *testing.T) {
	const source = `package main

// readCounter is implemented in assembly.
func readCounter() (*int, error)

// ReadCounter is implemented in assembly.
func ReadCounter() (int, error)

// GetValue is implemented in assembly.
func GetValue() (int, error)

// NewThing is implemented in assembly.
func NewThing(dep *int) *int

// IsReady is implemented in assembly.
func IsReady() bool

func main()
`
	project := rulestest.Project(t, map[string]string{
		"lib/asm.go":        source,
		"lib/asm_amd64.s":   "",
		"lib/asm_arm64.s":   "",
		"lib/asm_generic.s": "",
	})
	for _, rule := range errorHandlingRules() {
		t.Run(rule.Name(), func(t *testing.T) {
			ctx := rulestest.GoFile(t, "lib/asm.go", source)
			assert.NotPanics(t, func() { rule.AnalyzeFile(ctx) })
			assert.NotPanics(t, func() { rulestest.RunRuleOnProject(t, rule, project) })
		})
	}
}
