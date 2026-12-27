package security

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
)

func TestHardcodedSecretsRule(t *testing.T) {
	tests := []struct {
		name           string
		code           string
		wantViolations int
		wantPattern    string // expected pattern name in context
	}{
		{
			name: "no secrets",
			code: `package main

var name = "John"
var count = 42`,
			wantViolations: 0,
		},
		{
			name: "hardcoded password",
			code: `package main

var password = "supersecret123"`,
			wantViolations: 1,
			wantPattern:    "password",
		},
		{
			// Кавычки вокруг подстановки переменной: PGPASSWORD="$DB_PASSWORD" в
			// доке/скрипте — не литеральный пароль. Репро: CLAUDE.md projectB.
			name:           "quoted shell variable is not a hardcoded password",
			code:           `PGPASSWORD="$PROJECTB_DB_PASSWORD" psql -U "$PROJECTB_DB_USER"`,
			wantViolations: 0,
		},
		{
			name: "hardcoded password via short variable declaration",
			code: `package main

func f() string {
	password := "hunter2secret"
	return password
}`,
			wantViolations: 1,
			wantPattern:    "password",
		},
		{
			name: "hardcoded api key via short variable declaration",
			code: `package main

func f() string {
	apiKey := "AbCdEfGhIjKlMnOpQrStUvWx"
	return apiKey
}`,
			wantViolations: 1,
			wantPattern:    "api_key",
		},
		{
			name: "hardcoded passwd",
			code: `package main

const passwd = "mypassword"`,
			wantViolations: 1,
			wantPattern:    "password",
		},
		{
			name: "hardcoded api key",
			code: `package main

var apiKey = "sk_live_abcdefghijklmnop"`,
			wantViolations: 1,
			wantPattern:    "api_key",
		},
		{
			name: "hardcoded api-key with hyphen",
			code: `package main

var api_key = "abcdefghijklmnopqrstuvwx"`,
			wantViolations: 1,
			wantPattern:    "api_key",
		},
		{
			name: "hardcoded secret",
			code: `package main

var secret = "very_secret_value_here"`,
			wantViolations: 1,
			wantPattern:    "secret",
		},
		{
			name: "hardcoded private key",
			code: `package main

var privateKey = "my_private_key_value"`,
			wantViolations: 1,
			wantPattern:    "secret",
		},
		{
			name: "hardcoded auth token",
			code: `package main

var authToken = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9_token_here"`,
			wantViolations: 1,
			wantPattern:    "token",
		},
		{
			name: "AWS access key",
			code: `package main

var awsKey = "AKIAIOSFODNN7REALKEY"`,
			wantViolations: 1,
			wantPattern:    "aws_key",
		},
		{
			name: "PEM private key header",
			code: `package main

var key = "-----BEGIN RSA PRIVATE KEY-----"`,
			wantViolations: 1,
			wantPattern:    "private_key",
		},
		{
			name: "JWT token",
			code: `package main

var jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"`,
			wantViolations: 1,
			wantPattern:    "jwt",
		},
		{
			name: "placeholder value - should skip",
			code: `package main

var password = "your_password_here"`,
			wantViolations: 0,
		},
		{
			name: "example value - should skip",
			code: `package main

var apiKey = "example_api_key_12345678"`,
			wantViolations: 0,
		},
		{
			name: "TODO comment - should skip",
			code: `package main

var password = "TODO: replace with real password"`,
			wantViolations: 0,
		},
		{
			name: "test_ prefix - should skip",
			code: `package main

var apiKey = "test_key_for_development"`,
			wantViolations: 0,
		},
		{
			name: "comment line - should skip",
			code: `package main

// password = "secret123"
var x = 1`,
			wantViolations: 0,
		},
		{
			name: "short password - should skip",
			code: `package main

var pwd = "abc"`,
			wantViolations: 0,
		},
		{
			name: "code after a block comment on the same line is scanned",
			code: `package main

/* fallback */ var apiKey = "AbCdEfGhIjKlMnOpQrStUvWx"`,
			wantViolations: 1,
			wantPattern:    "api_key",
		},
		{
			name: "a secret inside a one-line block comment is comment text",
			code: `package main

/* apiKey = "AbCdEfGhIjKlMnOpQrStUvWx" */ var count = 42`,
			wantViolations: 0,
		},
		{
			name: "a line comment after a leading block comment is comment text",
			code: `package main

/* fallback */ // var apiKey = "AbCdEfGhIjKlMnOpQrStUvWx"`,
			wantViolations: 0,
		},
		{
			name: "code after two leading block comments is scanned",
			code: `package main

/* a */ /* b */ var apiKey = "AbCdEfGhIjKlMnOpQrStUvWx"`,
			wantViolations: 1,
			wantPattern:    "api_key",
		},
		{
			name: "an unclosed block comment opening a line is comment text",
			code: `package main

/* apiKey = "AbCdEfGhIjKlMnOpQrStUvWx"
*/`,
			wantViolations: 0,
		},
		{
			name: "environment variable reference - ok",
			code: `package main

import "os"

var password = os.Getenv("PASSWORD")`,
			wantViolations: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := NewHardcodedSecretsRule()

			ctx := core.NewFileContext("/src/config.go", "/src", []byte(tt.code), core.DefaultConfig())

			violations := rule.AnalyzeFile(ctx)

			assert.Len(t, violations, tt.wantViolations, "Code:\n%s", tt.code)

			if tt.wantPattern != "" && len(violations) > 0 {
				ctx := violations[0].Context
				assert.Equal(t, tt.wantPattern, ctx["pattern"],
					"Expected pattern '%s' but got '%s'", tt.wantPattern, ctx["pattern"])
			}
		})
	}
}

func TestHardcodedSecretsScansSecuritySensitiveLocations(t *testing.T) {
	tests := []struct {
		name        string
		path        string
		code        string
		wantPattern string
	}{
		{
			name:        "provider credential in test helper",
			path:        "/src/e2e/credential_helper_test.go",
			code:        `package e2e; const key = "` + strings.Join([]string{"re", "_1234567890abcdefghijklmnop"}, "") + `"`,
			wantPattern: "resend_key",
		},
		{
			name:        "password in config package",
			path:        "/src/config/loader.go",
			code:        `package config; const password = "real-password-value"`,
			wantPattern: "password",
		},
		{
			name:        "password embedded in shell command",
			path:        "/src/tools/database.go",
			code:        `package tools; const command = "` + strings.Join([]string{"PGPASSWORD", "=1234567890abcdefghijkl psql"}, "") + `"`,
			wantPattern: "pgpassword",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := NewHardcodedSecretsRule()
			ctx := core.NewFileContext(tt.path, "/src", []byte(tt.code), core.DefaultConfig())
			violations := rule.AnalyzeFile(ctx)
			if assert.Len(t, violations, 1) {
				assert.Equal(t, tt.wantPattern, violations[0].Context["pattern"])
			}
		})
	}
}

func TestHardcodedSecretsStripePrefixes(t *testing.T) {
	for _, prefix := range []string{"sk_live_", "sk_test_", "rk_live_", "rk_test_"} {
		ctx := core.NewFileContext("/src/config.sh", "/src", []byte("KEY="+prefix+"1234567890abcdefghijkl"), core.DefaultConfig())
		violations := NewHardcodedSecretsRule().AnalyzeFile(ctx)
		if assert.Len(t, violations, 1, prefix) {
			assert.Equal(t, "Stripe secret key detected", violations[0].Message, prefix)
		}
	}
}

// Text that only starts like a key of a known kind is none.
func TestHardcodedSecretsIgnoresTextWithKeyPrefix(t *testing.T) {
	for _, text := range []string{
		"AKIA prefix", "sk_test_ keys", "rk_live_short", "ghp_ and github_pat_ tokens", "sk-ant-", "sk-proj-demo",
		"sk-button-primary-hover-state", "xoxb-token", "at 12:30:45 123456789:short", "AIza...", "GOCSPX-", "re_render", "glpat-", "eyJ.eyJ",
	} {
		ctx := core.NewFileContext("/src/notes.sh", "/src", []byte("echo "+text), core.DefaultConfig())
		assert.Empty(t, NewHardcodedSecretsRule().AnalyzeFile(ctx), text)
	}
}

// keyBody is the random part of a made-up key.
func keyBody(length int) string {
	return strings.Repeat("a1B2c3D4e5", length/10+1)[:length]
}

func TestHardcodedSecretsUsesSecretmaskKinds(t *testing.T) {
	keys := map[string]string{
		"aws_key":             strings.Join([]string{"AK", "IA", "1234567890ABCDEF"}, ""),
		"stripe_key":          strings.Join([]string{"sk_test_", "1234567890abcdefghijkl"}, ""),
		"github":              strings.Join([]string{"ghp_", keyBody(36)}, ""),
		"anthropic":           strings.Join([]string{"sk-ant-", keyBody(40)}, ""),
		"openai":              strings.Join([]string{"sk-proj-", keyBody(40)}, ""),
		"slack":               strings.Join([]string{"xoxb-12345-", keyBody(20)}, ""),
		"telegram":            "123456789:" + keyBody(35),
		"google":              strings.Join([]string{"AIza", keyBody(35)}, ""),
		"google_oauth_secret": strings.Join([]string{"GOCSPX-", keyBody(20)}, ""),
		"resend_key":          strings.Join([]string{"re_", keyBody(20)}, ""),
		"jwt":                 strings.Join([]string{"eyJ", keyBody(18), ".eyJ", keyBody(18), ".", keyBody(18)}, ""),
		"gitlab":              strings.Join([]string{"glpat-", keyBody(20)}, ""),
	}
	inTests := map[string]bool{"jwt": false} // a token of a fixture
	for pattern, key := range keys {
		t.Run(pattern, func(t *testing.T) {
			ctx := core.NewFileContext("/src/config.env", "/src", []byte("VALUE="+key), core.DefaultConfig())
			violations := NewHardcodedSecretsRule().AnalyzeFile(ctx)
			if assert.Len(t, violations, 1) {
				assert.Equal(t, pattern, violations[0].Context["pattern"])
				assert.Regexp(t, `^[A-Z][A-Za-z0-9 ]+ detected( in source code)?$`, violations[0].Message)
			}
			want, listed := inTests[pattern]
			ctx = core.NewFileContext("/src/config_test.go", "/src", []byte("package config\n\nconst value = \""+key+"\"\n"), core.DefaultConfig())
			assert.Equal(t, want || !listed, len(NewHardcodedSecretsRule().AnalyzeFile(ctx)) == 1, "in a test file")
		})
	}
}

// Keys side by side share the character between them: none may reach the output.
func TestHardcodedSecretsMasksKeysSideBySide(t *testing.T) {
	first, second, third := "123456789:"+keyBody(35), "987654321:Z"+keyBody(34), "555555555:Y"+keyBody(34)
	for _, file := range []string{"config.go", "config.sh", ".env.example"} {
		code := "BOTS=\"" + first + "," + second + "," + third + "\""
		if file == "config.go" {
			code = "package config\n\nvar " + code
		}
		ctx := core.NewFileContext("/src/"+file, "/src", []byte(code), core.DefaultConfig())
		violations := NewHardcodedSecretsRule().AnalyzeFile(ctx)
		if assert.Len(t, violations, 1, file) {
			for _, key := range []string{first, second, third} {
				assert.NotContains(t, violations[0].Code, key[10:], file)
			}
		}
	}
}

// The line of a finding holds no other secret either, whatever finding it is.
func TestHardcodedSecretsMasksTheWholeLine(t *testing.T) {
	github := "ghp_" + keyBody(36)
	for name, tt := range map[string]struct {
		file, code string
		hidden     []string
	}{
		"key on one line":            {"a.ts", `const K = "-----BEGIN RSA PRIVATE KEY-----\nMIIEabc123` + keyBody(150) + `";`, []string{"MIIEabc123"}},
		"key on one line to its end": {"a.ts", `const K = "-----BEGIN PRIVATE KEY-----\nMIIEabc123` + keyBody(150) + `\n-----END PRIVATE KEY-----"; use(K)`, []string{"MIIEabc123"}},
		"two URLs":                   {"a.sh", "A=postgres://u:Zk39fjs8Dk2@h B=postgres://u:Qw81mnb7Vc4@h2", []string{"Zk39fjs8Dk2", "Qw81mnb7Vc4"}},
		"other quote inside":         {"a.ts", `const password = "ab12'cdEF34ghIJ56kl78", next = 1`, []string{"ab12", "cdEF34"}},
		"escaped quote inside":       {"a.ts", `const password = "ab12\"cdEF34ghIJ56kl78"`, []string{"ab12", "cdEF34"}},
		"URL password with @":        {"a.sh", "A=postgres://u:Zk39fjs8@Dk2Qw81mm@h/db", []string{"Zk39fjs8", "Dk2Qw81mm"}},
		"URL and a key":              {"a.sh", "A=postgres://u:Zk39fjs8Dk2@h B=" + github, []string{"Zk39fjs8Dk2", github}},
		"default and an example": {"a.go", "package a\n\ntype C struct {\n\tPassword string `default:\"Zk39fjs8Dk2\" example:\"Zk39fjs8Dk2\"`\n}",
			[]string{"Zk39fjs8Dk2"}},
		"default with a quote": {"a.go", "package a\n\ntype C struct {\n\tPassword string `default:\"Zk39\\\"fjs8Dk2\"`\n}", []string{"Zk39", "fjs8Dk2"}},
		"defaults of two fields": {"a.go", "package a\n\ntype C struct { Password string `default:\"Zk39fjs8Dk2\"`; Secret string `default:\"Qw81mnb7Vc4\"` }",
			[]string{"Zk39fjs8Dk2", "Qw81mnb7Vc4"}},
	} {
		ctx := core.NewFileContext("/src/"+tt.file, "/src", []byte(tt.code), core.DefaultConfig())
		if strings.HasSuffix(tt.file, ".go") {
			ctx = rulestest.InMemoryFileContext(t, "/src/"+tt.file, tt.code)
		}
		violations := NewHardcodedSecretsRule().AnalyzeFile(ctx)
		assert.NotEmpty(t, violations, name)
		for _, v := range violations {
			for _, secret := range tt.hidden {
				assert.NotContains(t, v.Code, secret, name)
			}
		}
	}
}

// A placeholder hides no key beside it, and only a key of a known kind is one:
// a password is judged by the text around it otherwise.
func TestHardcodedSecretsFindsKeysBesidePlaceholders(t *testing.T) {
	stub := "123456789:" + strings.Repeat("x", 35)
	for _, code := range []string{
		`BOTS="` + stub + "," + stub + ",987654321:" + keyBody(35) + `"`,
		`BOTS="` + stub + " 987654321:" + keyBody(35) + `"`,
		`const env = ["PGPASSWORD=Zk39fjs8Dk2ls0aQ","PGHOST=db.your-company.com"];`,
		"PGPASSWORD=Tell-your-friends-9Kx2 psql",
	} {
		ctx := core.NewFileContext("/src/config.ts", "/src", []byte(code), core.DefaultConfig())
		assert.Len(t, NewHardcodedSecretsRule().AnalyzeFile(ctx), 1, code)
	}
}

// A key written to be replaced is no secret, whatever its kind.
func TestHardcodedSecretsIgnoresStubKeys(t *testing.T) {
	for _, stub := range []string{
		"ghp_" + strings.Repeat("x", 36), "sk_test_" + strings.Repeat("x", 24), "sk-ant-api03-your-key-goes-here-" + strings.Repeat("0", 11),
		"123456789:" + strings.Repeat("A", 35),
	} {
		ctx := core.NewFileContext("/src/config.sh", "/src", []byte("KEY="+stub), core.DefaultConfig())
		assert.Empty(t, NewHardcodedSecretsRule().AnalyzeFile(ctx), stub)
		ctx = core.NewFileContext("/src/config.ts", "/src", []byte(`const key = "`+stub+`"`), core.DefaultConfig())
		assert.Empty(t, NewHardcodedSecretsRule().AnalyzeFile(ctx), stub)
	}
}

func TestHardcodedSecretsRejectsOrdinaryKindPrefixes(t *testing.T) {
	for _, value := range []string{
		"ghp_release_notes", "sk-ant-documentation", "sk-proj-documentation",
		"xoxb-12345-build-42", "123456789:release_notes", "AIzaProjectName",
		"glpat-release_notes", "sk_test_projectName",
	} {
		ctx := core.NewFileContext("/src/config.env", "/src", []byte("VALUE="+value), core.DefaultConfig())
		assert.Empty(t, NewHardcodedSecretsRule().AnalyzeFile(ctx), value)
	}
}

func TestHardcodedSecretsFindsEveryStripePrefix(t *testing.T) {
	for _, prefix := range []string{"sk_live_", "sk_test_", "rk_live_", "rk_test_"} {
		key := prefix + keyBody(20)
		ctx := core.NewFileContext("/src/config.env", "/src", []byte("VALUE="+key), core.DefaultConfig())
		violations := NewHardcodedSecretsRule().AnalyzeFile(ctx)
		if assert.Len(t, violations, 1, prefix) {
			assert.Equal(t, "stripe_key", violations[0].Context["pattern"])
		}
		ctx = core.NewFileContext("/src/config.env", "/src", []byte("VALUE="+prefix+"release_notes"), core.DefaultConfig())
		assert.Empty(t, NewHardcodedSecretsRule().AnalyzeFile(ctx), prefix)
	}
}

func TestHardcodedSecretsAllowsExplicitPlaceholders(t *testing.T) {
	rule := NewHardcodedSecretsRule()
	code := `package config
var password = "${DB_PASSWORD}"
var key = process.env.RESEND_API_KEY`
	ctx := core.NewFileContext("/src/config/loader.go", "/src", []byte(code), core.DefaultConfig())
	assert.Empty(t, rule.AnalyzeFile(ctx))
}

func TestHardcodedSecretsAllowsDynamicPGPassword(t *testing.T) {
	rule := NewHardcodedSecretsRule()
	code := "const remote = `PGPASSWORD=${shellQuote(dbPassword)} psql -h 127.0.0.1`"
	ctx := core.NewFileContext("/src/e2e/deploy.ts", "/src", []byte(code), core.DefaultConfig())
	assert.Empty(t, rule.AnalyzeFile(ctx))
}

func TestHardcodedSecretsAllowsGenericCredentialsInTestConfig(t *testing.T) {
	rule := NewHardcodedSecretsRule()
	code := `const config = { jwtSecret: "test-jwt-secret-32-characters-minimum" }`
	ctx := core.NewFileContext("/src/shared/config/test-config.ts", "/src", []byte(code), core.DefaultConfig())
	assert.Empty(t, rule.AnalyzeFile(ctx))
}

func TestHardcodedSecretsMasksOutput(t *testing.T) {
	tests := []struct {
		name      string
		code      string
		fullMatch string
		forbidden string
	}{
		{
			name:      "unquoted PGPASSWORD",
			code:      `PGPASSWORD=1234567890abcdefghijkl psql`,
			fullMatch: "PGPASSWORD=1234567890abcdefghijkl",
		},
		{
			name:      "unquoted PGPASSWORD with punctuation suffix",
			code:      `PGPASSWORD=1234567890abcdefghijkl@prod-secret:%more psql`,
			fullMatch: "PGPASSWORD=1234567890abcdefghijkl@prod-secret:%more",
			forbidden: "prod-secret",
		},
		{
			name:      "AWS access key",
			code:      `AWS_ACCESS_KEY_ID=AKIAIOSFODNN7REALKEY`,
			fullMatch: "AKIAIOSFODNN7REALKEY",
		},
		{
			name:      "JWT",
			code:      `token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U`,
			fullMatch: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		},
		{
			name:      "PEM private key header",
			code:      `-----BEGIN RSA PRIVATE KEY-----`,
			fullMatch: "-----BEGIN RSA PRIVATE KEY-----",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := NewHardcodedSecretsRule()
			ctx := core.NewFileContext("/src/config.go", "/src", []byte(tt.code), core.DefaultConfig())

			violations := rule.AnalyzeFile(ctx)

			if assert.Len(t, violations, 1) {
				assert.Contains(t, violations[0].Code, "[REDACTED]")
				assert.NotContains(t, violations[0].Code, tt.fullMatch, "full regexp match must not appear")
				if tt.forbidden != "" && strings.Contains(violations[0].Code, tt.forbidden) {
					t.Fatal("secret suffix must not appear in violation code")
				}
			}
		})
	}
}

func TestHardcodedSecretsShowsTheLineAsWrittenAfterABlockComment(t *testing.T) {
	code := "package main\n\n/* запасной */ var apiKey = \"AbCdEfGhIjKlMnOpQrStUvWx\"\n"
	ctx := core.NewFileContext("/src/config.go", "/src", []byte(code), core.DefaultConfig())

	violations := NewHardcodedSecretsRule().AnalyzeFile(ctx)

	if assert.Len(t, violations, 1) {
		assert.True(t, strings.HasPrefix(violations[0].Code, "/* запасной */ var "), "code: %q", violations[0].Code)
		assert.NotContains(t, violations[0].Code, "AbCdEfGhIjKlMnOpQrStUvWx")
	}
}

func TestHardcodedSecretsMasksEveryMatchOnReportedLine(t *testing.T) {
	const password = `password = "very-secret-password"`
	const awsKey = `AKIAIOSFODNN7REALKEY`
	const jwt = `eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U`
	code := `package config; var credentials = map[string]string{"db": "` + password + `", "aws": "` + awsKey + `", "jwt": "` + jwt + `"}`
	ctx := core.NewFileContext("/src/config.go", "/src", []byte(code), core.DefaultConfig())

	violations := NewHardcodedSecretsRule().AnalyzeFile(ctx)

	if assert.Len(t, violations, 1) {
		assert.NotContains(t, violations[0].Code, password)
		assert.NotContains(t, violations[0].Code, awsKey)
		assert.NotContains(t, violations[0].Code, jwt)
		assert.Equal(t, 3, strings.Count(violations[0].Code, "[REDACTED]"))
	}
}

// A secret scanner describes credential shapes with regular expressions. The
// pattern passed to regexp is not a credential: its tail is a character class
// and a repetition, not a value. Only the fixed text of the pattern can leak a
// secret, so a literal credential written as a regexp is still reported.
func TestHardcodedSecretsRegexpPatterns(t *testing.T) {
	pg := strings.Join([]string{"PGPASS", "WORD="}, "")
	tests := []struct {
		name           string
		code           string
		wantViolations int
	}{
		{
			name: "credential shape passed to regexp.MustCompile",
			code: "package scan\n\nimport \"regexp\"\n\n" +
				"var pgPassword = regexp.MustCompile(`" + pg + "[A-Za-z0-9_./+=-]{20,}`)\n",
		},
		{
			name: "credential shape passed to regexp.Compile under an alias",
			code: "package scan\n\nimport re \"regexp\"\n\n" +
				"func compile() (*re.Regexp, error) { return re.Compile(\"" + pg + `[A-Za-z0-9_./+=-]{20,}` + "\") }\n",
		},
		{
			name: "credential shape passed to regexp.MatchString",
			code: "package scan\n\nimport \"regexp\"\n\n" +
				"func has(s string) bool { ok, _ := regexp.MatchString(`" + pg + "[A-Za-z0-9_./+=-]{20,}`, s); return ok }\n",
		},
		{
			name: "multi-line raw pattern",
			code: "package scan\n\nimport \"regexp\"\n\n" +
				"var pgPassword = regexp.MustCompile(`(?m)\n^" + pg + "[A-Za-z0-9_./+=-]{20,}$`)\n",
		},
		{
			name: "literal credential written as a regexp is still a secret",
			code: "package scan\n\nimport \"regexp\"\n\n" +
				"var leaked = regexp.MustCompile(`" + pg + "abcdefghijklmnopqrstuvwxyz\\b`)\n",
			wantViolations: 1,
		},
		{
			name: "same text outside a regexp call is reported",
			code: "package scan\n\nimport \"strings\"\n\n" +
				"func has(s string) bool { return strings.Contains(s, `" + pg + "[A-Za-z0-9_./+=-]{20,}`) }\n",
			wantViolations: 1,
		},
		{
			name: "a type named regexp from another package is not the regexp package",
			code: "package scan\n\nimport regexp \"example.com/fake\"\n\n" +
				"var pgPassword = regexp.MustCompile(`" + pg + "[A-Za-z0-9_./+=-]{20,}`)\n",
			wantViolations: 1,
		},
		{
			name: "secret on the same line as a regexp pattern",
			code: "package scan\n\nimport \"regexp\"\n\n" +
				"var shape, cmd = regexp.MustCompile(`" + pg + "[A-Za-z0-9]{20,}`), \"" + pg + "abcdefghijklmnopqrstuvwxyz psql\"\n",
			wantViolations: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := rulestest.GoFile(t, "scan/patterns.go", tt.code)
			violations := NewHardcodedSecretsRule().AnalyzeFile(ctx)
			assert.Len(t, violations, tt.wantViolations, "Code:\n%s", tt.code)
		})
	}
}

// A literal that does not parse as a pattern describes no shape: its text is
// scanned like any other string.
func TestHardcodedSecretsInvalidRegexpPatternIsScanned(t *testing.T) {
	pg := strings.Join([]string{"PGPASS", "WORD="}, "")
	code := "package scan\n\nimport \"regexp\"\n\n" +
		"var broken = regexp.MustCompile(`" + pg + "[A-Za-z0-9_./+=-]{20,}(`)\n"
	ctx := rulestest.GoFile(t, "scan/patterns.go", code)
	assert.Len(t, NewHardcodedSecretsRule().AnalyzeFile(ctx), 1)
}

// An env entry built from a literal prefix and a value from configuration
// holds no secret: the pattern matched from the prefix's closing quote to the
// next literal's opening quote, and took the code in between for a quoted
// value.
func TestHardcodedSecretsIgnoresLiteralPrefixJoinedWithValue(t *testing.T) {
	tests := []struct {
		name string
		path string
		code string
	}{
		{
			name: "go env entries from config",
			path: "testdb/testdb.go",
			code: `package testdb

import (
	"os"
	"os/exec"
)

type Config struct{ User, Password, Database string }

func run(cfg Config) error {
	cmd := exec.Command("docker", "run")
	cmd.Env = append(os.Environ(), "POSTGRES_USER="+cfg.User, "POSTGRES_PASSWORD="+cfg.Password, "POSTGRES_DB="+cfg.Database)
	return cmd.Run()
}
`,
		},
		{
			name: "typescript env entries from config",
			path: "deploy/env.ts",
			code: `export function env(cfg: { password: string; name: string }): string[] {
  return ["DB_PASSWORD=" + cfg.password + "", "DB_NAME=" + cfg.name];
}
`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ctx *core.FileContext
			if strings.HasSuffix(tt.path, ".go") {
				ctx = rulestest.GoFile(t, tt.path, tt.code)
			} else {
				ctx = rulestest.TextFile(t, tt.path, tt.code)
			}
			assert.Empty(t, NewHardcodedSecretsRule().AnalyzeFile(ctx))
		})
	}
}

// A quoted literal value is still a secret, next to a concatenation, inside a
// config embedded in a Go raw string, and in TypeScript.
func TestHardcodedSecretsReportsQuotedValueNextToConcatenation(t *testing.T) {
	value := strings.Join([]string{"super", "secret", "123"}, "")
	tests := []struct {
		name string
		path string
		code string
	}{
		{
			name: "go literal after a concatenation",
			path: "cfg/cfg.go",
			code: "package cfg\n\nfunc f(user string) []string {\n\treturn []string{\"USER=\" + user, `password: \"" + value + "\"`}\n}\n",
		},
		{
			name: "go raw string with embedded config",
			path: "cfg/cfg.go",
			code: "package cfg\n\nconst config = `\ndb:\n  password: \"" + value + "\"\n`\n",
		},
		{
			name: "typescript literal",
			path: "cfg/cfg.ts",
			code: "export const password = \"" + value + "\";\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ctx *core.FileContext
			if strings.HasSuffix(tt.path, ".go") {
				ctx = rulestest.GoFile(t, tt.path, tt.code)
			} else {
				ctx = rulestest.TextFile(t, tt.path, tt.code)
			}
			assert.Len(t, NewHardcodedSecretsRule().AnalyzeFile(ctx), 1, "Code:\n%s", tt.code)
		})
	}
}
