package errrules

import (
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
)

func TestFallbackReturnRule(t *testing.T) {
	rule := NewFallbackReturnRule()

	tests := []struct {
		name      string
		code      string
		filename  string
		wantCount int
		wantMsg   string
	}{
		{
			name: "return testProvider on error",
			code: `package main

func GetProvider() Provider {
	provider, err := createProvider()
	if err != nil {
		return testProvider
	}
	return provider
}`,
			filename:  "provider.go",
			wantCount: 1,
			wantMsg:   "Fallback return",
		},
		{
			name: "return mockService on error",
			code: `package main

func GetService() Service {
	svc, err := initService()
	if err != nil {
		return mockService
	}
	return svc
}`,
			filename:  "service.go",
			wantCount: 1,
			wantMsg:   "Fallback return",
		},
		{
			name: "return fallbackConfig on error",
			code: `package main

func LoadConfig() *Config {
	cfg, err := readConfig()
	if err != nil {
		return fallbackConfig
	}
	return cfg
}`,
			filename:  "config_loader.go",
			wantCount: 1,
			wantMsg:   "Fallback return",
		},
		{
			name: "return fallbackHandler on nil",
			code: `package main

func GetHandler(h Handler) Handler {
	if h == nil {
		return fallbackHandler
	}
	return h
}`,
			filename:  "handler.go",
			wantCount: 1,
			wantMsg:   "Fallback return",
		},
		{
			name: "NewMockClient on error",
			code: `package main

func GetClient() Client {
	client, err := connectClient()
	if err != nil {
		return NewMockClient()
	}
	return client
}`,
			filename:  "client.go",
			wantCount: 1,
			wantMsg:   "Fallback return",
		},
		{
			name: "valid error return - should not flag",
			code: `package main

func GetProvider() (Provider, error) {
	provider, err := createProvider()
	if err != nil {
		return nil, err
	}
	return provider, nil
}`,
			filename:  "provider.go",
			wantCount: 0,
		},
		{
			name: "test file - should skip",
			code: `package main

func GetProvider() Provider {
	if err != nil {
		return testProvider
	}
	return provider
}`,
			filename:  "provider_test.go",
			wantCount: 0,
		},
		{
			name: "mock directory - should skip",
			code: `package mock

func GetProvider() Provider {
	return mockProvider
}`,
			filename:  "mock/provider.go",
			wantCount: 0,
		},
		{
			name: "no error context - should not flag",
			code: `package main

func GetProvider() Provider {
	return testProvider
}`,
			filename:  "provider.go",
			wantCount: 0,
		},
		{
			name: "assignment with fallback",
			code: `package main

func InitProvider() {
	provider, err := createProvider()
	if err != nil {
		provider = fallbackProvider // use fallback
	}
	use(provider)
}`,
			filename:  "provider.go",
			wantCount: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Go is analyzed on the syntax tree only, as in the check flow.
			ctx := rulestest.GoFile(t, tt.filename, tt.code)

			violations := rule.analyze(ctx, nil)

			if len(violations) != tt.wantCount {
				t.Errorf("got %d violations, want %d", len(violations), tt.wantCount)
				for _, v := range violations {
					t.Logf("  violation: %s at line %d", v.Message, v.Line)
				}
			}

			if tt.wantMsg != "" && len(violations) > 0 {
				found := false
				for _, v := range violations {
					if strings.Contains(v.Message, tt.wantMsg) {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("expected message containing %q, got %v", tt.wantMsg, violations)
				}
			}
		})
	}
}

func TestFallbackReturnRule_TypeScript(t *testing.T) {
	rule := NewFallbackReturnRule()

	tests := []struct {
		name      string
		code      string
		filename  string
		wantCount int
	}{
		{
			name: "return mockService on error in TS",
			code: `
function getService(): Service {
  const svc = initService();
  if (!svc) {
    return mockService;
  }
  return svc;
}`,
			filename:  "service.ts",
			wantCount: 1,
		},
		{
			name: "test file - should skip",
			code: `
function getService(): Service {
  if (!svc) {
    return mockService;
  }
  return svc;
}`,
			filename:  "service.test.ts",
			wantCount: 0,
		},
		{
			name: "nullish coalescing with fallback",
			code: `
function getConfig() {
  const cfg = loadConfig();
  if (!cfg) {
    return cfg ?? fallbackConfig;
  }
  return cfg;
}`,
			filename:  "config.ts",
			wantCount: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := core.NewFileContext(tt.filename, ".", []byte(tt.code), nil)

			violations := rule.analyze(ctx, nil)

			if len(violations) != tt.wantCount {
				t.Errorf("got %d violations, want %d", len(violations), tt.wantCount)
				for _, v := range violations {
					t.Logf("  violation: %s at line %d", v.Message, v.Line)
				}
			}
		})
	}
}

func TestFallbackReturnRule_ErrorIgnoringAssignment(t *testing.T) {
	rule := NewFallbackReturnRule()

	tests := []struct {
		name      string
		code      string
		filename  string
		wantCount int
		wantMsg   string
	}{
		{
			name: "type conversion on error - should flag",
			code: `package main

func decodeKey(encoded string) []byte {
	decoded, err := base64.DecodeString(encoded)
	if err != nil {
		decoded = []byte(encoded)
	}
	return decoded
}`,
			filename:  "crypto.go",
			wantCount: 1,
			wantMsg:   "Error caught but ignored",
		},
		{
			name: "literal fallback on error - should flag",
			code: `package main

func getValue() int {
	val, err := parseValue()
	if err != nil {
		val = 0
	}
	return val
}`,
			filename:  "parser.go",
			wantCount: 1,
			wantMsg:   "Error caught but ignored",
		},
		{
			name: "empty struct fallback on error - should flag",
			code: `package main

func getConfig() Config {
	cfg, err := loadConfig()
	if err != nil {
		cfg = Config{}
	}
	return cfg
}`,
			filename:  "config.go",
			wantCount: 1,
			wantMsg:   "Error caught but ignored",
		},
		{
			name: "error reassignment - should not flag",
			code: `package main

func process() error {
	_, err := doSomething()
	if err != nil {
		err = fmt.Errorf("wrapped: %w", err)
	}
	return err
}`,
			filename:  "handler.go",
			wantCount: 0,
		},
		{
			name: "legitimate comment - should not flag",
			code: `package main

func getTimeout() int {
	timeout, err := parseTimeout()
	// optional - use best effort value
	if err != nil {
		timeout = 30
	}
	return timeout
}`,
			filename:  "config.go",
			wantCount: 0,
		},
		{
			name: "proper error return - should not flag",
			code: `package main

func getValue() (int, error) {
	val, err := parseValue()
	if err != nil {
		return 0, err
	}
	return val, nil
}`,
			filename:  "parser.go",
			wantCount: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parser := core.NewParser()
			ctx := core.NewFileContext(tt.filename, ".", []byte(tt.code), nil)

			// Parse Go AST for precise detection
			fset, astFile, err := parser.ParseGoFile(tt.filename, []byte(tt.code))
			if err == nil {
				ctx.SetGoAST(fset, astFile)
			}

			violations := rule.analyze(ctx, nil)

			if len(violations) != tt.wantCount {
				t.Errorf("got %d violations, want %d", len(violations), tt.wantCount)
				for _, v := range violations {
					t.Logf("  violation: %s at line %d", v.Message, v.Line)
				}
			}

			if tt.wantMsg != "" && len(violations) > 0 {
				found := false
				for _, v := range violations {
					if strings.Contains(v.Message, tt.wantMsg) {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("expected message containing %q", tt.wantMsg)
					for _, v := range violations {
						t.Logf("  got message: %s", v.Message)
					}
				}
			}
		})
	}
}

// A log line in the error branch does not make a fallback explicit: the caller
// still gets the zero value as if the call had succeeded.
func TestFallbackReturnRule_LoggingDoesNotExcuseFallback(t *testing.T) {
	rule := NewFallbackReturnRule()

	tests := []struct {
		name      string
		code      string
		filename  string
		wantCount int
	}{
		{
			name: "fallback with logger.Warn - should flag",
			code: `package main

func getValue() int {
	val, err := parseValue()
	if err != nil {
		logger.Warn("failed to parse, using zero: %v", err)
		val = 0
	}
	return val
}`,
			filename:  "parser.go",
			wantCount: 1,
		},
		{
			name: "fallback with s.logger.Error - should flag",
			code: `package main

func (s *Service) getValue() int {
	val, err := s.parseValue()
	if err != nil {
		s.logger.Error("parse failed: %v", err)
		val = 0
	}
	return val
}`,
			filename:  "service.go",
			wantCount: 1,
		},
		{
			name: "fallback without logging - should flag",
			code: `package main

func getValue() int {
	val, err := parseValue()
	if err != nil {
		val = 0
	}
	return val
}`,
			filename:  "parser.go",
			wantCount: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parser := core.NewParser()
			ctx := core.NewFileContext(tt.filename, ".", []byte(tt.code), nil)

			fset, astFile, err := parser.ParseGoFile(tt.filename, []byte(tt.code))
			if err == nil {
				ctx.SetGoAST(fset, astFile)
			}

			violations := rule.analyze(ctx, nil)

			if len(violations) != tt.wantCount {
				t.Errorf("got %d violations, want %d", len(violations), tt.wantCount)
				for _, v := range violations {
					t.Logf("  violation: %s at line %d", v.Message, v.Line)
				}
			}
		})
	}
}

// Сравнение с не-nil идентификатором (mode == modeFake) — не проверка ошибки:
// возврат fakeClient в этой ветке — осознанный выбор режима, а не деградация.
func TestFallbackReturnRule_EqualityWithIdentIsNotErrorCondition(t *testing.T) {
	rule := NewFallbackReturnRule()
	code := `package main

func selectTransport(mode Mode) Transport {
	if mode == modeFake {
		return fakeTransport
	}
	return realTransport
}
`
	parser := core.NewParser()
	ctx := core.NewFileContext("client.go", ".", []byte(code), nil)
	fset, astFile, err := parser.ParseGoFile("client.go", []byte(code))
	if err != nil {
		t.Fatal(err)
	}
	ctx.SetGoAST(fset, astFile)

	violations := rule.analyze(ctx, nil)
	if len(violations) != 0 {
		t.Fatalf("выбор режима — не error-fallback, got: %+v", violations)
	}
}

// На строку fallback-возврата — ровно одна находка.
func TestFallbackReturnRule_SingleFindingPerLineWithAST(t *testing.T) {
	rule := NewFallbackReturnRule()
	code := `package main

func GetProvider() Provider {
	provider, err := createProvider()
	if err != nil {
		return testProvider
	}
	return provider
}
`
	parser := core.NewParser()
	ctx := core.NewFileContext("provider.go", ".", []byte(code), nil)
	fset, astFile, err := parser.ParseGoFile("provider.go", []byte(code))
	if err != nil {
		t.Fatal(err)
	}
	ctx.SetGoAST(fset, astFile)

	violations := rule.analyze(ctx, nil)
	if len(violations) != 1 {
		t.Fatalf("want ровно 1 находку на строку fallback-возврата, got %d: %+v", len(violations), violations)
	}
}

// Репро аудита 2026-07-02 (projectA frontend): классический TS-синглтон
// `return X.instance` внутри getInstance() флаговался как fallback.
func TestFallbackReturnRule_TSSingletonGetter(t *testing.T) {
	rule := NewFallbackReturnRule()
	code := `export class TestEnvironmentManager {
  private static instance: TestEnvironmentManager
  static getInstance(): TestEnvironmentManager {
    if (!TestEnvironmentManager.instance) {
      TestEnvironmentManager.instance = new TestEnvironmentManager();
    }
    return TestEnvironmentManager.instance;
  }
}
`
	ctx := core.NewFileContext("shared/config/test-environment.ts", ".", []byte(code), nil)
	violations := rule.analyze(ctx, nil)
	if len(violations) != 0 {
		t.Fatalf("singleton getter must not be flagged, got: %+v", violations)
	}
}

// Репро аудита 2026-07-02: PascalCase-классы тестовой инфраструктуры
// (TestEnvironmentSchemas — Zod-схемы) — не fallback-значения; fallback-значения
// именуются lowerCamel (testProvider) или UPPER_SNAKE (TEST_DEFAULT).
func TestFallbackReturnRule_TSPascalCaseClassIsNotFallback(t *testing.T) {
	rule := NewFallbackReturnRule()
	code := `function validate(data: Config) {
  const errors: string[] = [];
  if (errors.length > 0) {
    log.warn('validation issues');
  }
  const apiPortValidation = TestEnvironmentSchemas.port.safeParse(data.testingPorts.api);
  return apiPortValidation;
}
`
	ctx := core.NewFileContext("shared/config/test-environment.ts", ".", []byte(code), nil)
	violations := rule.analyze(ctx, nil)
	if len(violations) != 0 {
		t.Fatalf("PascalCase class access must not be flagged, got: %+v", violations)
	}
}

// /e2e/ — каталог тестовой инфраструктуры Playwright (как __tests__):
// осознанные тестовые константы не являются fallback-деградацией.
func TestFallbackReturnRule_E2EDirIsException(t *testing.T) {
	rule := NewFallbackReturnRule()
	code := `async function createUser() {
  const userData = await createTestUserWithBalanceAndToken(100, 'a@b.c');
  if (!userData) {
    throw new Error('no user');
  }
  const walletAddress = TEST_ACCOUNTS.USER1.address;
  return walletAddress;
}
`
	ctx := core.NewFileContext("e2e/utils/test-user-with-balance-helper.ts", ".", []byte(code), nil)
	violations := rule.analyze(ctx, nil)
	if len(violations) != 0 {
		t.Fatalf("/e2e/ dir must be exempt, got: %+v", violations)
	}
}

// fallbackReturnLines runs the rule over the syntax of one Go file, as the
// check does for a file without type information.
func fallbackReturnLines(t *testing.T, path, source string) []int {
	t.Helper()
	return rulestest.ViolationLines(NewFallbackReturnRule().analyze(rulestest.GoFile(t, path, source), nil))
}
