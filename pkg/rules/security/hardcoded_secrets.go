package security

import (
	"go/ast"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/aiseeq/akit/v2/secretmask"
	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
)

func init() {
	rules.Register(NewHardcodedSecretsRule())
}

// HardcodedSecretsRule detects hardcoded passwords, API keys, and tokens
type HardcodedSecretsRule struct {
	*rules.BaseRule
	patterns []*secretPattern
}

type secretPattern struct {
	name  string
	regex *regexp.Regexp
	// needles are lower-case texts one of which every match contains: a line
	// holding none of them is skipped without running the regexp, whose
	// leading \b or (?i) alternation rules out a fast literal-prefix scan.
	needles []string
	// afterDigit asks for a digit right before the needle: the colon of a
	// Telegram token follows the id of the bot, and most lines have a colon.
	afterDigit     bool
	message        string
	highConfidence bool
	// kind is set for the shape of a known kind of keys: a key of it can be a
	// placeholder, while the shapes of the other patterns take in the text
	// around the value.
	kind bool
}

// mayMatch reports whether the lower-cased line holds one of the needles.
func (p *secretPattern) mayMatch(lowerLine string) bool {
	if !p.afterDigit {
		return helpers.ContainsAny(lowerLine, p.needles)
	}
	for _, needle := range p.needles {
		for rest := lowerLine; ; {
			at := strings.Index(rest, needle)
			if at < 0 {
				break
			}
			if at > 0 && rest[at-1] >= '0' && rest[at-1] <= '9' {
				return true
			}
			rest = rest[at+len(needle):]
		}
	}
	return false
}

// NewHardcodedSecretsRule creates the rule
func NewHardcodedSecretsRule() *HardcodedSecretsRule {
	return &HardcodedSecretsRule{
		BaseRule: rules.NewBaseRule(
			"hardcoded-secret",
			"security",
			"Detects hardcoded passwords, API keys, tokens, and other secrets",
			core.SeverityCritical,
		),
		patterns: append(secretKindPatterns(), []*secretPattern{
			{
				name:           "pgpassword",
				regex:          regexp.MustCompile(`\bPGPASSWORD=\S{20,}`),
				needles:        []string{"pgpassword="},
				message:        "Hardcoded PostgreSQL password detected",
				highConfidence: true,
			},
			{
				name:    "password",
				needles: []string{"pass", "pwd"},
				regex:   regexp.MustCompile(`(?i)` + nameAlternation(passwordNames) + `\s*(?::=|[:=])\s*["'\x60][^"'\x60]{4,}["'\x60]`),
				message: "Hardcoded password detected",
			},
			{
				name:    "api_key",
				needles: []string{"api"},
				regex:   regexp.MustCompile(`(?i)\b` + nameAlternation(apiKeyNames) + `\s*(?::=|[:=])\s*["'\x60][A-Za-z0-9_\-]{16,}["'\x60]`),
				message: "Hardcoded API key detected",
			},
			{
				name:    "secret",
				needles: []string{"secret", "private"},
				regex:   regexp.MustCompile(`(?i)` + nameAlternation(secretNames) + `\s*(?::=|[:=])\s*["'\x60][^"'\x60]{8,}["'\x60]`),
				message: "Hardcoded secret detected",
			},
			{
				name:    "token",
				needles: []string{"token", "bearer"},
				regex:   regexp.MustCompile(`(?i)` + nameAlternation(tokenNames, []string{`bearer`}) + `\s*(?::=|[:=])\s*["'\x60][A-Za-z0-9_\-\.]{20,}["'\x60]`),
				message: "Hardcoded token detected",
			},
		}...),
	}
}

// secretKindPatterns adapts the shared key shapes to the rule's stable context
// names and messages.
func secretKindPatterns() []*secretPattern {
	name := map[string]string{
		"private-key": "private_key", "aws": "aws_key", "stripe": "stripe_key",
		"google-oauth": "google_oauth_secret", "resend": "resend_key",
	}
	message := map[string]string{
		"private-key": "Private key detected in source code", "aws": "AWS access key detected",
		"stripe": "Stripe secret key detected", "google-oauth": "Google OAuth client secret detected",
		"resend": "Resend API key detected", "jwt": "JWT token detected in source code",
		"github": "GitHub token detected", "gitlab": "GitLab token detected", "openai": "OpenAI API key detected",
	}
	patterns := make([]*secretPattern, 0, len(secretmask.Kinds()))
	for _, kind := range secretmask.Kinds() {
		patternName := kind.Name
		if alias := name[kind.Name]; alias != "" {
			patternName = alias
		}
		needles := make([]string, len(kind.Needles))
		for i, needle := range kind.Needles {
			needles[i] = strings.ToLower(needle)
		}
		text := message[kind.Name]
		if text == "" {
			text = strings.ToUpper(kind.Name[:1]) + kind.Name[1:] + " key detected"
		}
		patterns = append(patterns, &secretPattern{
			name: patternName, regex: kind.Loose, needles: needles, message: text,
			highConfidence: kind.Name != "jwt", kind: true, afterDigit: kind.Name == "telegram",
		})
	}
	return patterns
}

// truncatedPEMBlock is a whole PEM block on one line with a body too short to be
// a key: test fixtures write them to exercise the parsing.
var truncatedPEMBlock = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----(?:\\n|\s)*[A-Za-z0-9+/=\\n]{0,120}-----END [A-Z ]*PRIVATE KEY-----`)

// codeOfLine returns the line with leading /* … */ comments blanked out, byte
// offsets kept, and false for a line that is comment only: a // line, a #
// line of an env template, or either of them after a leading /* … */. Code
// after a closing */ is scanned like any other code.
func codeOfLine(line string, envTemplate bool) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "//") || (envTemplate && strings.HasPrefix(trimmed, "#")) {
		return "", false
	}
	if !strings.HasPrefix(trimmed, "/*") {
		return line, true
	}
	// An unclosed /* leaves nothing after it: the whole line is blank. What
	// follows a closed one is judged again: another comment, or code.
	_, after, _ := strings.Cut(line[strings.Index(line, "/*")+2:], "*/")
	return codeOfLine(strings.Repeat(" ", len(line)-len(after))+after, envTemplate)
}

// AnalyzeFile checks for hardcoded secrets
func (r *HardcodedSecretsRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	var violations []*core.Violation
	patternLiterals := regexpPatternLiterals(ctx)
	contentAt := stringContents(ctx)
	testData := ctx.IsTestFile() || isTestConfigPath(ctx.RelPath)
	envTemplate := ctx.IsEnvTemplate()
	// Most files hold no needle of most patterns: the whole text is asked once,
	// its lines about the rest alone.
	text := strings.ToLower(string(ctx.Content))
	var patterns []*secretPattern
	for _, pattern := range r.patterns {
		if (pattern.highConfidence || !testData) && pattern.mayMatch(text) {
			patterns = append(patterns, pattern)
		}
	}

	for lineNum, raw := range ctx.Lines {
		line, ok := codeOfLine(raw, envTemplate)
		if !ok {
			continue
		}
		if credential := credentialInLine(line, envTemplate); credential != "" {
			if !ctx.IsSuppressed(lineNum+1, r.Name()) {
				v := r.CreateViolation(ctx.RelPath, lineNum+1, "Hardcoded credential: a real-looking password in a URL's userinfo or a secret value in an env template")
				v.WithCode(r.maskSecretMatches(strings.ReplaceAll(raw, credential, "[REDACTED]")))
				v.WithSuggestion("Read the credential from the environment or a secrets manager; leave a placeholder (user:password@) in templates")
				v.WithContext("pattern", "url_userinfo")
				violations = append(violations, v)
			}
			continue
		}
		if len(patterns) == 0 {
			continue
		}
		lower := strings.ToLower(line)

		for _, pattern := range patterns {
			if !pattern.mayMatch(lower) {
				continue
			}
			if testData && pattern.name == "private_key" && truncatedPEMBlock.MatchString(line) {
				continue // a test's truncated PEM: a real key body is far longer
			}
			var notSecret func(key, value string) bool
			if !pattern.highConfidence {
				notSecret = isNotSecretValue
			}
			judged := line
			if pattern.kind {
				judged = blankPlaceholderKeys(pattern.regex, line)
			}
			if hasLiteralSecret(pattern.regex, judged, lineNum+1, secretContext{patternLiterals, contentAt, !ctx.IsGoFile()}, notSecret) {
				if ctx.IsSuppressed(lineNum+1, r.Name()) {
					break
				}
				v := r.CreateViolation(ctx.RelPath, lineNum+1, pattern.message)
				v.WithCode(r.maskSecretMatches(raw))
				v.WithSuggestion("Use environment variables or a secrets manager")
				v.WithContext("pattern", pattern.name)
				violations = append(violations, v)
				break // Only report one match per line
			}
		}
	}
	if !testData {
		violations = append(violations, r.defaultTagSecrets(ctx)...)
	}

	return violations
}

// defaultTagSecrets reports a credential written as the default of a struct
// field (Password string `env:"DB_PASSWORD" default:"..."`): whenever the
// environment sets nothing, the binary's own copy is the password.
func (r *HardcodedSecretsRule) defaultTagSecrets(ctx *core.FileContext) []*core.Violation {
	if ctx.GoAST == nil {
		return nil
	}
	var violations []*core.Violation
	ast.Inspect(ctx.GoAST, func(n ast.Node) bool {
		field, ok := n.(*ast.Field)
		if !ok || field.Tag == nil || len(field.Names) != 1 || !secretFieldName.MatchString(field.Names[0].Name) {
			return true
		}
		value, ok := helpers.FieldTag(field).Lookup("default")
		if !ok || value == "" || isNotSecretValue(field.Names[0].Name, value) {
			return true
		}
		line := ctx.LineFor(field)
		if ctx.IsSuppressed(line, r.Name()) {
			return true
		}
		v := r.CreateViolation(ctx.RelPath, line, "Hardcoded secret as the default value of a configuration field")
		masked := defaultTagValue.ReplaceAllString(ctx.GetLine(line), `default:"***"`)
		v.WithCode(r.maskSecretMatches(strings.ReplaceAll(masked, value, "***")))
		v.WithSuggestion("Leave the default empty and fail at startup when the environment does not set it")
		v.WithContext("pattern", "default_tag")
		violations = append(violations, v)
		return true
	})
	return violations
}

// secretContext is what the file tells about the strings of a line.
type secretContext struct {
	patternLiterals []regexpPatternLiteral
	contentAt       stringContentAt
	// regexpShapes is set for a file whose regexp patterns are not known
	// (regexpPatternLiterals reads Go only): there a value written as a
	// regular expression is the shape a scanner searches for, no secret.
	regexpShapes bool
}

// hasLiteralSecret reports whether a line carries a literal value of the
// secret pattern. A match inside a regexp pattern counts only when the pattern's
// fixed text holds the secret by itself: the rest describes a shape. A match
// whose "quoted value" is code between two literals holds no value at all.
// notSecret, when set, judges the matched value and the text before it (the
// key): a placeholder, an environment variable name or a sentence is no secret.
func hasLiteralSecret(secret *regexp.Regexp, line string, lineNum int, file secretContext, notSecret func(key, value string) bool) bool {
	for _, loc := range secret.FindAllStringIndex(line, -1) {
		match := line[loc[0]:loc[1]]
		if isDynamicSecretMatch(match) || quotedValueIsCode(match, loc[0], lineNum, file.contentAt) {
			continue
		}
		if file.regexpShapes && helpers.LooksLikeRegexpShape(match) {
			continue
		}
		if notSecret != nil {
			valueStart, value := matchedValue(match)
			if notSecret(line[:loc[0]+valueStart], value) {
				continue
			}
		}
		if literal, ok := regexpPatternAt(file.patternLiterals, lineNum, loc[0]+1); ok && literal.exempts(secret) {
			continue
		}
		return true
	}
	return false
}

func isDynamicSecretMatch(match string) bool {
	_, after, ok := strings.Cut(match, "=")
	if !ok {
		return false
	}
	value := strings.TrimSpace(after)
	// Кавычка перед $ не делает значение литералом: PGPASSWORD="$DB_PASSWORD"
	// — та же подстановка переменной, что и без кавычек.
	value = strings.TrimLeft(value, "\"'`")
	return strings.HasPrefix(value, "$")
}

func isTestConfigPath(path string) bool {
	lower := strings.ToLower(filepath.ToSlash(path))
	return strings.Contains(lower, "test-config") ||
		strings.Contains(lower, "test_config") ||
		strings.Contains(lower, "/testing/")
}

// matchedValue returns the value of a key = "value" match and its offset in
// the match: the text between the first quote after the separator and the
// closing quote that ends the match. A match without a quoted value (a bare
// token) is its own value.
func matchedValue(match string) (int, string) {
	separator := strings.IndexAny(match, ":=")
	if separator < 0 {
		return 0, match
	}
	open := strings.IndexAny(match[separator:], "\"'`")
	if open < 0 {
		return 0, match
	}
	start := separator + open + 1
	end := len(match)
	if end > start && strings.ContainsRune("\"'`", rune(match[end-1])) {
		end--
	}
	return start, match[start:end]
}

// placeholderMarkers are the fragments of a value that is written to be
// replaced: your_password_here, example_api_key, ${DB_PASSWORD}.
var placeholderMarkers = []string{
	"xxx", "your_", "example", "placeholder", "<your",
	"todo", "fixme", "change_me", "replace_with",
	"test_", "dummy", "sample", "demo", "${",
	"process.env", "os.getenv", "os.lookupenv",
}

// blankPlaceholderKeys blanks the keys of a kind that are written to be
// replaced, again while there are any: a key takes the separator before the
// next one.
func blankPlaceholderKeys(kind *regexp.Regexp, line string) string {
	for blanked := ""; blanked != line; {
		blanked = line
		line = kind.ReplaceAllStringFunc(line, func(match string) string {
			if !isPlaceholderKey(match) {
				return match
			}
			return strings.Repeat(" ", len(match))
		})
	}
	return line
}

// isPlaceholderKey reports a key of a known shape written by hand to be
// replaced: one character over and over (ghp_xxxxxxxx) or a phrase
// (sk-ant-api03-your-key).
func isPlaceholderKey(key string) bool {
	run := 1
	for i := 1; i < len(key); i++ {
		if key[i] != key[i-1] || key[i] == '-' {
			run = 1
			continue
		}
		if run++; run == placeholderKeyRun {
			return true
		}
	}
	return strings.Contains(strings.ToLower(key), "your-")
}

// placeholderKeyRun is a run of one character no random key has.
const placeholderKeyRun = 12

// testConfigMarkers are key fragments of explicit testing configuration
// (Testing.Security.*, testConfig.*).
var testConfigMarkers = []string{"testing.security", "testsecurity", "testconfig"}

// envVarName is the shape of an environment variable name: DB_PASSWORD.
var envVarName = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$`)

// urlPath is the shape of a route: /auth/reset-password.
var urlPath = regexp.MustCompile(`^/[A-Za-z0-9._~:{}/-]*$`)

var (
	// psqlInterpolation is the end of a key before a psql variable: PASSWORD
	// :'pass' (a space, then the colon right before the quote).
	psqlInterpolation = regexp.MustCompile(`\s:["']$`)
	// psqlVariableName is the name psql interpolates.
	psqlVariableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// isNotSecretValue reports whether a matched value holds no secret: a
// placeholder, the name of an environment variable, a URL path, a phrase with
// spaces, a psql variable (:'pass') or a value under an explicit
// testing-configuration key. Markers
// count only in the value (and the key for test configuration), never in a
// trailing comment.
func isNotSecretValue(key, value string) bool {
	lower := strings.ToLower(value)
	for _, marker := range placeholderMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	lowerKey := strings.ToLower(key)
	for _, marker := range testConfigMarkers {
		if strings.Contains(lowerKey, marker) {
			return true
		}
	}
	if psqlInterpolation.MatchString(key) && psqlVariableName.MatchString(value) {
		return true
	}
	return envVarName.MatchString(value) || urlPath.MatchString(value) || strings.ContainsAny(strings.TrimSpace(value), " \t") ||
		spellsNameEnding(key, value)
}

var (
	// codeWords is a value written as lower-case words: bad_password.
	codeWords = regexp.MustCompile(`^[a-z]+(?:[_-][a-z]+)+$`)
	// trailingIdentifier is the name a key ends with, before = or :.
	trailingIdentifier = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)["'\x60]?\s*(?::=|[:=])\s*["'\x60]?$`)
)

// spellsNameEnding reports a value that spells the last words of the name it
// is assigned to, and not the whole name: LoginResultBadPassword =
// "bad_password" is an enumeration code, the words after the family prefix.
func spellsNameEnding(key, value string) bool {
	if !codeWords.MatchString(value) {
		return false
	}
	m := trailingIdentifier.FindStringSubmatch(key)
	if m == nil {
		return false
	}
	name := helpers.IdentifierWords(m[1])
	words := strings.FieldsFunc(value, func(r rune) bool { return r == '_' || r == '-' })
	return len(name) > len(words) && slices.Equal(name[len(name)-len(words):], words)
}

var (
	// pemBody is a private key written on one line, to its end or to the end of
	// the line.
	pemBody = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`)
	// userinfoToMask is the password of a URL to its last @: one inside the
	// password does not end it.
	userinfoToMask = regexp.MustCompile(`(://[^\s:/@"'\x60]*:)[^\s/"'\x60]+@`)
	// defaultTagValue is the default value in a struct tag.
	defaultTagValue = regexp.MustCompile(`default:"(?:[^"\\]|\\.)*"`)
	// sharedMaskNote is what secretmask writes in place of a value.
	sharedMaskNote = regexp.MustCompile(`\[скрыто:[^\]]*\]`)
)

// maskSecretMatches hides every secret of a reported line, those the finding is
// not about too: the line goes to terminals and logs.
func (r *HardcodedSecretsRule) maskSecretMatches(line string) string {
	line = pemBody.ReplaceAllString(line, "[REDACTED]")
	line = userinfoToMask.ReplaceAllString(line, "$1[REDACTED]@")
	for _, pattern := range r.patterns {
		// A pattern takes the character on each side of the key, so of two keys
		// with one character between them a pass sees the first alone.
		for masked := ""; masked != line; {
			masked = line
			line = maskWholeValues(pattern.regex, line)
		}
	}
	line, _ = secretmask.Mask(line)
	return sharedMaskNote.ReplaceAllString(line, "[REDACTED]")
}

// maskWholeValues hides the matches of a pattern. A pattern ends a value at any
// quote; the value goes on to the quote that opened it.
func maskWholeValues(pattern *regexp.Regexp, line string) string {
	var out strings.Builder
	end := 0
	for _, loc := range pattern.FindAllStringIndex(line, -1) {
		if loc[0] < end {
			continue // inside a value already hidden
		}
		out.WriteString(line[end:loc[0]])
		out.WriteString("[REDACTED]")
		end = loc[1]
		if start, _ := matchedValue(line[loc[0]:loc[1]]); start > 0 {
			end = max(end, closingQuote(line, loc[0]+start))
		}
	}
	out.WriteString(line[end:])
	return out.String()
}

// closingQuote returns the offset after the quote that closes the value
// starting at start, right after its opening quote; 0 without one.
func closingQuote(line string, start int) int {
	quote := line[start-1]
	for i := start; i < len(line); i++ {
		switch {
		case line[i] == '\\' && quote != '`':
			i++
		case line[i] == quote:
			return i + 1
		}
	}
	return 0
}
