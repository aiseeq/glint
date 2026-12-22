package rules

import "github.com/aiseeq/glint/pkg/rules/helpers"

// thresholdRules report a size or a complexity that crosses a threshold. A
// marker or an exception of such a finding is needed on one side of the
// threshold and idle on the other, so it is not judged stale and lends no
// severity.
var thresholdRules = helpers.StringSet([]string{
	"cyclomatic-complexity", "instruction-size", "long-function", "shell-script-size", "solid-isp",
})

// messageRules report form, style and process: where code lives, what it is
// called, how it is documented, whether it repeats other code, how the
// configuration is kept, where code may avoid an allocation, a copy or a
// square root. Their findings are messages. A rule whose finding is a plain
// defect (a request without a timeout, a broken link) stays out.
var messageRules = helpers.StringSet([]string{
	// architecture and structure
	"import-direction", "layer-violation", "python-file", "response-type-in-function", "scattered-construction",
	// documentation and comments
	"decl-group-trailing-comment", "deprecated-comment", "doc-links", "doc-missing", "doc-stale-reference",
	"doc-wrong-subject", "empty-section-banner", "legacy-comment-marker", "legacy-identifier", "md-frontmatter",
	"md-line-break", "md-list-after-label", "mirror-comment-copy", "package-doc-name", "tech-debt", "todo-comment",
	"tombstone-comment",
	// style and names
	"any-in-public-contract", "bool-compare", "business-constant-in-code", "context-background", "context-first",
	"deprecated-ioutil", "deterministic-uuid", "empty-block", "error-string", "error-wrap", "financial-constants",
	"format-before-branch", "go-modern", "interface-any", "magic-number", "map-key-built-by-format",
	"mock-identifier", "naming-convention", "nil-di", "nil-slice", "non-canonical-logger",
	"redundant-compatibility", "return-nil-error", "shadow-variable", "slog-default-not-set", "status-literal",
	"string-concat", "variadic-as-optional-param",
	// copies and dead code
	"const-family-duplicate-value", "cross-file-duplicate", "duplicate-block", "duplicate-const-across-packages",
	"duplicate-func-across-packages", "duplicate-func-of-library", "duplicate-type-across-packages",
	"empty-decl-group", "empty-go-file", "forwarding-wrapper-func", "go-filter-copies-sql-predicate",
	"helper-outside-type-package", "near-duplicate-func", "nil-return-stub", "orphaned-interface",
	"receiver-wrapper-duplicates-call", "reimplemented-stdlib", "renamed-duplicate-block",
	"sql-concept-table-outside-owner", "sql-runtime-ddl", "stub-method", "ts-constant-copies-go-constant",
	"unused-field", "unused-internal-export", "unused-param", "unused-symbol", "value-set-drift",
	// the form of tests
	"go-test-without-parallel-limit", "skipped-test", "test-gate-count-threshold-instead-of-allowlist",
	"test-without-parallel", "ts-test-outside-typecheck",
	// avoidable allocations, copies and square roots: no measured slowdown
	"allocation-in-hot-function", "hot-function-without-alloc-guard", "large-value-copied-per-element",
	"nil-dst-in-loop", "reflect-in-hot-function", "small-constant-map-in-hot-function",
	"sqrt-compared-to-threshold",
	// suppressions and exceptions
	"broad-exclusion", "dead-config-exception", "exception-ticket-closed", "stale-suppression",
	"suppression-without-reason",
})

// IsAdvisory reports whether the findings of the rule are messages: shown
// apart from the issues, never counted as issues and never failing a check,
// whatever their severity.
func IsAdvisory(r Rule) bool {
	return r != nil && (messageRules[r.Name()] || thresholdRules[r.Name()])
}

// HasSizeThreshold reports whether the rule's findings come and go with the
// size or the complexity of the code.
func HasSizeThreshold(r Rule) bool {
	return r != nil && thresholdRules[r.Name()]
}
