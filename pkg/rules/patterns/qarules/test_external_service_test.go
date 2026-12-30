package qarules

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"strconv"
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTestExternalServiceRule_Metadata(t *testing.T) {
	rule := NewTestExternalServiceRule()

	assert.Equal(t, "test-external-service", rule.Name())
	assert.Equal(t, "patterns", rule.Category())
	assert.Equal(t, core.SeverityHigh, rule.DefaultSeverity())
	assert.False(t, rule.RequiresSSA(), "правилу хватает типизированных пакетов")
}

// parseForRule разбирает исходник в *ast.File для проверок отдельных предикатов.
func parseForRule(t *testing.T, src string) *ast.File {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "sample.go", src, parser.ParseComments)
	require.NoError(t, err)
	return file
}

func typedFile(t *testing.T, src string) (*ast.File, *types.Info) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "sample.go", src, parser.ParseComments)
	require.NoError(t, err)

	info := &types.Info{
		Uses:       map[*ast.Ident]types.Object{},
		Selections: map[*ast.SelectorExpr]*types.Selection{},
		Types:      map[ast.Expr]types.TypeAndValue{},
	}
	conf := types.Config{Importer: patterntest.StdImporter}
	_, err = conf.Check("sample", fset, []*ast.File{file}, info)
	require.NoError(t, err)
	return file, info
}

// Признак «пакет реально отправляет запросы». Без него внешним считался бы любой
// пакет, где просто упомянут чужой адрес.
func TestTestExternalServiceRule_OutboundDetection(t *testing.T) {
	tests := []struct {
		name   string
		code   string
		expect bool
	}{
		{
			name: "клиент собирает и отправляет запрос",
			code: `package extvault

import "net/http"

type Client struct{ httpClient *http.Client }

func (c *Client) fetch(url string) error {
	req, _ := http.NewRequest("GET", url, nil)
	_, err := c.httpClient.Do(req)
	return err
}
`,
			expect: true,
		},
		{
			name: "http.Get напрямую",
			code: `package llama

import "net/http"

func Prices() { _, _ = http.Get("https://coins.llama.fi/prices") }
`,
			expect: true,
		},
		{
			name: "пакет только описывает конфиг",
			code: `package config

type Vendor struct {
	BaseURL string
}

func Defaults() Vendor { return Vendor{BaseURL: "https://api.provider.com"} }
`,
			expect: false,
		},
		{
			// Репро ложного срабатывания на ProjectA: sync.Once.Do помечал пакет config
			// как HTTP-клиент, и каждый тест, читающий конфиг, попадал в находки.
			name: "sync.Once.Do не является отправкой запроса",
			code: `package config

import "sync"

var once sync.Once

func Bootstrap() { once.Do(func() {}) }
`,
			expect: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file, info := typedFile(t, tt.code)
			assert.Equal(t, tt.expect, fileIssuesHTTPRequest(file, info))
		})
	}
}

func TestTestExternalServiceRule_RequestConstructionIsNotSending(t *testing.T) {
	file, info := typedFile(t, `package requestonly

import "net/http"

func prepare(url string) (*http.Request, error) {
	return http.NewRequest(http.MethodGet, url, nil)
}
`)
	assert.True(t, nodeIssuesHTTPRequest(file, info))
	assert.False(t, nodeSendsHTTPRequest(file, info))

	file, info = typedFile(t, `package requestonly

import "net/http"

func send(url string) error {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil { return err }
	_, err = http.DefaultClient.Do(req)
	return err
}
`)
	assert.True(t, nodeSendsHTTPRequest(file, info))
}

// Литерал URL в теге структуры не означает, что пакет туда ходит: на этом
// ProjectA-шный пакет config целиком считался внешним.
func TestTestExternalServiceRule_ExternalURLLiteral(t *testing.T) {
	rule := NewTestExternalServiceRule()

	tests := []struct {
		name   string
		code   string
		expect string
	}{
		{
			name: "константа с адресом вендора",
			code: `package extvault

const baseURL = "https://pro-openapi.extvault.com"
`,
			expect: "https://pro-openapi.extvault.com",
		},
		{
			name: "адрес только в теге структуры",
			code: `package config

type CryptoProvConfig struct {
	BaseURL string ` + "`yaml:\"base_url\" default:\"https://api.cryptoprov.com\"`" + `
}
`,
			expect: "",
		},
		{
			name: "локальный адрес внешним не считается",
			code: `package common

const baseURL = "http://localhost:8080"
`,
			expect: "",
		},
		{
			name: "домен .local внешним не считается",
			code: `package common

const adminURL = "https://admin.projectA.local"
`,
			expect: "",
		},
		{
			name: "хост из глагола формата — адрес не известен",
			code: `package auth

import "fmt"

func callbackURL(appDomain, query string) string {
	return fmt.Sprintf("https://%s/auth/callback/?%s", appDomain, query)
}
`,
			expect: "",
		},
		{
			name: "хост и порт из глаголов формата",
			code: `package auth

const addrFormat = "http://%s:%d/health"
`,
			expect: "",
		},
		{
			name: "домен из глагола формата под литеральным поддоменом",
			code: `package auth

const apiFormat = "https://api.%s/v1"
`,
			expect: "",
		},
		{
			name: "поддомен из глагола формата у литерального домена вендора",
			code: `package extvault

const regionFormat = "https://%s.extvault.com/v1"
`,
			expect: "https://%s.extvault.com/v1",
		},
		{
			name: "индексированный глагол хоста и порт из глагола",
			code: `package auth

const indexed = "https://%[1]s:%d/health"
const precision = "https://%[1].2s/health"
const userinfo = "https://user:%s@%s/health"
`,
			expect: "",
		},
		{
			name: "глагол в userinfo у литерального домена вендора",
			code: `package extvault

const withUser = "https://%s@extvault.com/v1"
`,
			expect: "https://%s@extvault.com/v1",
		},
		{
			name: "индексированный порт у литерального домена вендора",
			code: `package extvault

const withPort = "https://extvault.com:%[1]d/v1"
`,
			expect: "https://extvault.com:%[1]d/v1",
		},
		{
			name: "query сразу за литеральным доменом вендора",
			code: `package extvault

const withQuery = "https://extvault.com?key=%s"
`,
			expect: "https://extvault.com?key=%s",
		},
		{
			name: "локальный хост с портом из глагола",
			code: `package common

const local = "http://localhost:%d/health"
const loopback6 = "http://[::1]:%d/health"
`,
			expect: "",
		},
		{
			name: "глаголы с индексом, %v и глагол под зарезервированным доменом",
			code: `package common

const pair = "https://%[1]s.%[2]s/v1"
const value = "https://%v/v1"
const local = "https://%s.local:%d/v1"
`,
			expect: "",
		},
		{
			name: "%%s - литерал, а не глагол",
			code: `package common

const escapedVerb = "https://%%s.extvault.com/v1"
`,
			expect: "https://%%s.extvault.com/v1",
		},
		{
			name: "URL без хоста",
			code: `package common

const query = "https://?x=%s"
const fragment = "https://#fragment"
`,
			expect: "",
		},
		{
			name: "IPv6 с зоной - адрес, а не шаблон",
			code: `package common

const zoned = "http://[fe80::1%25eth0]/"
`,
			expect: "http://[fe80::1%25eth0]/",
		},
		{
			name: "экранированный %% - не глагол",
			code: `package common

const escaped = "https://extvault.co%%/v1"
`,
			expect: "https://extvault.co%%/v1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expect, rule.externalURLLiteral(parseForRule(t, tt.code)))
		})
	}
}

// Репро с реальных находок ProjectA (2026-07-30): оба vault-теста были помечены
// «ручными», но гейтились наличием ключа и выполнялись в каждом прогоне.
func TestTestExternalServiceRule_CredentialGate(t *testing.T) {
	rule := NewTestExternalServiceRule()

	tests := []struct {
		name        string
		code        string
		expectMatch bool
	}{
		{
			name: "гейт по наличию ключа через переменную",
			code: `package integration

func TestVaultSnapshot_GatherFresh(t *testing.T) {
	extvaultKey := os.Getenv("EXTVAULT_ACCESS_KEY")
	if extvaultKey == "" {
		t.Skip("EXTVAULT_ACCESS_KEY not set")
	}
}
`,
			expectMatch: true,
		},
		{
			name: "гейт по наличию ключа прямо в условии",
			code: `package integration

func TestPayments(t *testing.T) {
	if os.Getenv("STRIPE_SECRET") == "" {
		t.Skipf("no credentials")
	}
}
`,
			expectMatch: true,
		},
		{
			name: "явный переключатель, а не секрет",
			code: `package integration

func TestVaultSnapshot_GatherFresh(t *testing.T) {
	if os.Getenv("PROJECTA_LIVE_EXTERNAL") == "" {
		t.Skip("manual only")
	}
}
`,
			expectMatch: false,
		},
		{
			// KEY внутри KEYBOARD — не секрет: это переключатель набора тестов.
			name: "переключатель со словом KEY внутри другого слова",
			code: `package integration

func TestKeyboardOptIn(t *testing.T) {
	if os.Getenv("RUN_KEYBOARD_SUITE") == "" {
		t.Skip("opt-in")
	}
}
`,
			expectMatch: false,
		},
		{
			name: "слитное APIKEY — секрет",
			code: `package integration

func TestPayments(t *testing.T) {
	if os.Getenv("PAYPROV_APIKEY") == "" {
		t.Skip("no key")
	}
}
`,
			expectMatch: true,
		},
		{
			name: "skip по short-режиму не гейт секретом",
			code: `package integration

func TestHeavy(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
}
`,
			expectMatch: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := parseForRule(t, tt.code)
			ctx := rulestest.InMemoryFileContext(t, "live_test.go", tt.code)

			var found []*core.Violation
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok {
					continue
				}
				found = append(found, rule.credentialGates(ctx, fn, map[string]bool{
					"EXTVAULT_ACCESS_KEY": true, "STRIPE_SECRET": true, "PAYPROV_APIKEY": true,
					"PROJECTA_LIVE_EXTERNAL": true, "RUN_KEYBOARD_SUITE": true,
				})...)
			}

			if tt.expectMatch {
				require.NotEmpty(t, found, "ожидалась находка: %s", tt.name)
				assert.Equal(t, "test_external_service", found[0].Context["pattern"])
				assert.Equal(t, "credential_gate", found[0].Context["kind"])
			} else {
				assert.Empty(t, found, "находок быть не должно: %s", tt.name)
			}
		})
	}
}

// Репро из projectB: reference-тест гейтится ADMIN_TOKEN, но токен — наш
// собственный JWT, а ходит тест в http://localhost:8090.
func TestTestExternalServiceRule_LocalServerGateIsNotReported(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"integration/reference_test.go": `package integration

import (
	"os"
	"testing"
)

const defaultAPIURL = "http://localhost:8090"

func TestReferenceBalances(t *testing.T) {
	token := os.Getenv("ADMIN_TOKEN")
	if token == "" {
		t.Skip("ADMIN_TOKEN не задан")
	}
	_ = defaultAPIURL
}
`,
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	assert.Empty(t, violations, "тест против своего сервера находкой быть не должен: %v", messages(violations))
}

// Интеграционный тест против собственной локальной БД гейтится паролем этой
// БД: секрет наш, адрес локальный, но он записан не URL-ом, а DSN, склеенным
// из кусков вокруг пароля.
func TestTestExternalServiceRule_LocalDatabaseGateIsNotReported(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"pipeline/pipeline_integration_test.go": `package pipeline

import (
	"os"
	"testing"
)

func TestPipelineIntegration(t *testing.T) {
	dbPassword := os.Getenv("DB_PASSWORD")
	if dbPassword == "" {
		t.Skip("DB_PASSWORD not set, skipping integration test")
	}
	dsn := "postgres://app:" + dbPassword + "@127.0.0.1:5432/app?sslmode=disable"
	_ = dsn
}
`,
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	assert.Empty(t, violations, "тест против локальной БД находкой быть не должен: %v", messages(violations))
}

func TestTestExternalServiceRule_ConfigureGuards(t *testing.T) {
	rule := NewTestExternalServiceRule()

	require.NoError(t, rule.Configure(map[string]any{
		"guard_functions": []any{"tests.RequireLiveEndpoint"},
	}))

	guarded := parseForRule(t, `package integration

func TestCryptoProvAuthentication(t *testing.T) {
	tests.RequireLiveEndpoint(t, "cryptoprov TakeRoute")
	client := cryptoprov.NewHTTPClient(cfg, logger)
	_ = client
}
`)
	plain := parseForRule(t, `package integration

func TestCryptoProvAuthentication(t *testing.T) {
	client := cryptoprov.NewHTTPClient(cfg, logger)
	_ = client
}
`)

	assert.True(t, rule.hasGuard(guarded.Decls[0].(*ast.FuncDecl)), "опт-ин должен признаваться")
	assert.False(t, rule.hasGuard(plain.Decls[0].(*ast.FuncDecl)), "без опт-ина тест не защищён")

	require.Error(t, rule.Configure(map[string]any{"guard_functions": "не список"}))
	require.Error(t, rule.Configure(map[string]any{"guard_functions": []any{""}}))
}

// Сквозной репро с ProjectA: в одном пакете живут и подписывающий HTTP-клиент, и
// безобидный чтец конфигурации. Пока правило считало внешним пакет целиком, под
// раздачу попадал тест на пыль (cryptoprov_dust_deposit_test.go), который собирает
// сервис с nil-транспортом и проверяет записи в БД, — он не шлёт ничего.
func TestTestExternalServiceRule_EntryPointsAndNilTransport(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"provider/client.go": `package provider

import (
	"net/http"
	"time"
)

type Config struct {
	BaseURL   string
	PublicKey string
}

type HTTPClient struct {
	config Config
	http   *http.Client
}

func NewHTTPClient(cfg Config) *HTTPClient {
	return &HTTPClient{config: cfg, http: &http.Client{Timeout: time.Second}}
}

func (c *HTTPClient) TakeRoute(id string) error {
	req, err := http.NewRequest("POST", c.config.BaseURL+"/channel/"+id, nil)
	if err != nil {
		return err
	}
	_, err = c.http.Do(req)
	return err
}

type ConfigService struct {
	config Config
}

func NewRuntimeService(cfg Config) *ConfigService { return &ConfigService{config: cfg} }

func (s *ConfigService) BaseURL() string { return s.config.BaseURL }

type OrderService struct {
	client *HTTPClient
}

func NewOrderService(client *HTTPClient, cfg *ConfigService) *OrderService {
	_ = cfg
	return &OrderService{client: client}
}

func (s *OrderService) Allocate(id string) error { return s.client.TakeRoute(id) }

type Repo struct{}

type PositionService struct {
	repo Repo
	cfg  Config
}

func NewPositionService(repo Repo, cfg Config) *PositionService {
	return &PositionService{repo: repo, cfg: cfg}
}

func (s *PositionService) List() []string      { return nil }
func (s *PositionService) Get(id string) string { return id }
func (s *PositionService) Save(id string) error { return nil }
func (s *PositionService) Refresh(id string) error {
	return NewHTTPClient(s.cfg).TakeRoute(id)
}
`,
		"integration/provider_test.go": `package integration

import (
	"testing"

	"example.com/rulestest/provider"
)

func TestLiveClient(t *testing.T) {
	client := provider.NewHTTPClient(provider.Config{})
	_ = client.TakeRoute("42")
}

func TestConfigOnly(t *testing.T) {
	svc := provider.NewRuntimeService(provider.Config{})
	_ = svc.BaseURL()
}

func TestDepositWritesToDB(t *testing.T) {
	svc := provider.NewOrderService(nil, provider.NewRuntimeService(provider.Config{}))
	_ = svc
}

func TestPositionMath(t *testing.T) {
	svc := provider.NewPositionService(provider.Repo{}, provider.Config{})
	_ = svc.Get("id")
}
`,
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	require.Len(t, violations, 1, "ожидается ровно одна находка, получено: %v", messages(violations))
	assert.Contains(t, violations[0].Message, "TestLiveClient")
	assert.Contains(t, violations[0].Message, "NewHTTPClient")
	assert.Equal(t, "outbound_client", violations[0].Context["kind"])
}

func messages(violations []*core.Violation) []string {
	out := make([]string, 0, len(violations))
	for _, v := range violations {
		out = append(out, v.Message)
	}
	return out
}

// Гейт часто перечисляет два секрета через ||: ProjectA-шный cryptoprov-тест пропускался
// именно так, и правило его не видело — разбирался только одиночный `==`.
func TestTestExternalServiceRule_CredentialGateWithOrCondition(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"vendor/vendor_test.go": `package vendor

import (
	"os"
	"testing"
)

func TestLiveVendorAPI(t *testing.T) {
	if os.Getenv("VENDOR_PUBLIC_KEY") == "" || os.Getenv("VENDOR_PRIVATE_KEY") == "" {
		t.Skip("credentials not configured")
	}
}
`,
		".env.example": "VENDOR_PUBLIC_KEY=\nVENDOR_PRIVATE_KEY=\n",
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	require.Len(t, violations, 1, "%v", messages(violations))
	assert.Equal(t, "credential_gate", violations[0].Context["kind"])
	assert.Equal(t, "VENDOR_PUBLIC_KEY", violations[0].Context["env"])
}

// Тест внутри самого вендорского пакета зовёт клиента без квалификатора — по секции
// import такой вызов не находится, и живой тест cryptoprov оставался невидимым.
func TestTestExternalServiceRule_InPackageTestIsReported(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"provider/client.go": `package provider

import (
	"net/http"
	"time"
)

type Config struct {
	BaseURL   string
	PublicKey string
}

type HTTPClient struct {
	config Config
	http   *http.Client
}

func NewHTTPClient(cfg Config) *HTTPClient {
	return &HTTPClient{config: cfg, http: &http.Client{Timeout: time.Second}}
}

func (c *HTTPClient) TakeRoute(id string) error {
	req, err := http.NewRequest("POST", c.config.BaseURL+"/channel/"+id, nil)
	if err != nil {
		return err
	}
	_, err = c.http.Do(req)
	return err
}
`,
		"provider/client_live_test.go": `package provider

import "testing"

func TestLiveChannel(t *testing.T) {
	client := NewHTTPClient(Config{})
	_ = client.TakeRoute("42")
}
`,
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	require.Len(t, violations, 1, "%v", messages(violations))
	assert.Equal(t, "outbound_client", violations[0].Context["kind"])
	assert.Contains(t, violations[0].Message, "TestLiveChannel")
}

// nil гасит находку только на месте транспорта: nil вместо необязательных опций
// запрос не отменяет, и payprov.FetchItems(ctx, nil) уходит к провайдеру.
func TestTestExternalServiceRule_NilOptionsStillReachTheWire(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"payprov/client.go": `package payprov

import (
	"context"
	"net/http"
)

const baseURL = "https://api.payprov.io/v1"

type Opts struct{ Verbose bool }

func FetchItems(ctx context.Context, opts *Opts) (*http.Response, error) {
	_ = opts
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/rates", nil)
	if err != nil {
		return nil, err
	}
	return http.DefaultClient.Do(req)
}
`,
		"svc/svc_test.go": `package svc

import (
	"context"
	"testing"

	"example.com/rulestest/payprov"
)

func TestRatesLive(t *testing.T) {
	_, _ = payprov.FetchItems(context.Background(), nil)
}

func TestRatesLive2(t *testing.T) {
	_, _ = payprov.FetchItems(context.Background(), &payprov.Opts{})
}
`,
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	require.Len(t, violations, 2, "%v", messages(violations))
	assert.Contains(t, violations[0].Message, "TestRatesLive ")
	assert.Contains(t, violations[1].Message, "TestRatesLive2")
}

// nil на месте интерфейса, который реализует живой клиент пакета, — транспорта нет.
func TestTestExternalServiceRule_NilInterfaceTransportIsSilent(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"payprov/client.go": `package payprov

import "net/http"

type Doer interface {
	Take(id string) error
}

type Client struct{ http *http.Client }

func (c *Client) Take(id string) error {
	req, err := http.NewRequest("POST", "https://api.payprov.io/take/"+id, nil)
	if err != nil {
		return err
	}
	_, err = c.http.Do(req)
	return err
}

type Service struct{ doer Doer }

func NewService(doer Doer) *Service { return &Service{doer: doer} }

func (s *Service) Allocate(id string) error { return s.doer.Take(id) }

func Allocate(doer Doer, id string) error { return (&Client{}).Take(id) }
`,
		"svc/svc_test.go": `package svc

import (
	"testing"

	"example.com/rulestest/payprov"
)

func TestAllocateOffline(t *testing.T) {
	_ = payprov.Allocate(nil, "42")
}
`,
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	assert.Empty(t, violations, "%v", messages(violations))
}

// Пакет с версией в пути импорта называется по своему package, а не "v2".
func TestTestExternalServiceRule_VersionedImportPath(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"provider/v2/client.go": `package provider

import "net/http"

func Fetch() error {
	_, err := http.Get("https://api.provider.io/v2/things")
	return err
}
`,
		"svc/svc_test.go": `package svc

import (
	"testing"

	"example.com/rulestest/provider/v2"
)

func TestFetchLive(t *testing.T) {
	_ = provider.Fetch()
}

// Testdata is not a test function: a lower-case letter follows "Test".
func Testdata() {
	_ = provider.Fetch()
}
`,
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	require.Len(t, violations, 1, "%v", messages(violations))
	assert.Contains(t, violations[0].Message, "TestFetchLive")
}

// A gate on variables that no env file of the project names is a dedicated
// opt-in: the runner has nothing to export, and the test stays skipped.
func TestTestExternalServiceRule_CredentialGateOutsideEnvFilesIsNotReported(t *testing.T) {
	files := map[string]string{
		"vault/live_test.go": `package vault

import (
	"os"
	"testing"
)

func TestLiveVault(t *testing.T) {
	addr := os.Getenv("LIVE_VAULT_ADDR")
	token := os.Getenv("LIVE_VAULT_TOKEN")
	if addr == "" || token == "" {
		t.Skip("live vault check needs LIVE_VAULT_ADDR and LIVE_VAULT_TOKEN")
	}
}
`,
		".env": "DB_HOST=localhost\n",
	}
	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(rulestest.Project(t, files))
	require.NoError(t, err)
	assert.Empty(t, violations, "%v", messages(violations))

	files["deploy/.env.example"] = "LIVE_VAULT_TOKEN=\n"
	violations, err = NewTestExternalServiceRule().AnalyzeGoProject(rulestest.Project(t, files))
	require.NoError(t, err)
	require.Len(t, violations, 1, "%v", messages(violations))
	assert.Equal(t, "LIVE_VAULT_TOKEN", violations[0].Context["env"])
}

// ratesClient is a client with its production address built in: New takes
// no address, so a test that builds it with New reaches the live feed.
const ratesClient = `package rates

import (
	"context"
	"net/http"
)

const defaultURL = "https://feed.ratesbank.io/daily.xml"

type Client struct {
	url  string
	http *http.Client
}

func New() *Client { return NewAt(defaultURL) }

func NewAt(url string) *Client { return &Client{url: url, http: &http.Client{}} }

func (c *Client) Rate(ctx context.Context, code string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url+"?code="+code, nil)
	if err != nil {
		return nil, err
	}
	return c.http.Do(req)
}
`

// A file whose other tests serve a fake feed through httptest still holds a
// test that builds the client with its production address: the httptest
// import vouches for the tests that use the server, not for the whole file.
// The live test skipped only in -short mode reached the real feed on every
// full run.
func TestTestExternalServiceRule_LiveTestNextToHTTPTestIsReported(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"rates/client.go": ratesClient,
		"rates/server_test.go": `package rates

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

var feed = httptest.NewUnstartedServer(http.NotFoundHandler())

func feedURL(t *testing.T) string {
	t.Helper()
	return sharedFeed().URL
}

func sharedFeed() *httptest.Server { return feed }
`,
		"rates/client_test.go": `package rates

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func fakeFeed(t *testing.T) *Client {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	t.Cleanup(srv.Close)
	return NewAt(srv.URL)
}

func TestRateFromFakeFeed(t *testing.T) {
	_, _ = fakeFeed(t).Rate(context.Background(), "USD")
}

func TestRateFromInlineServer(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	_, _ = NewAt(srv.URL).Rate(context.Background(), "USD")
}

func TestRateFromSharedServer(t *testing.T) {
	_, _ = NewAt(feedURL(t)).Rate(context.Background(), "USD")
}

func TestRate_LiveFeed(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live feed in short mode")
	}
	_, _ = New().Rate(context.Background(), "USD")
}
`,
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	require.Len(t, violations, 1, "%v", messages(violations))
	assert.Contains(t, violations[0].Message, "TestRate_LiveFeed")
}

// A test that skips at once unless a dedicated env flag is set does not run
// in an ordinary go test: the live call behind it is an explicit opt-in and
// is not reported. The flag must be one no env file of the project sets and
// the skip must come before the call; a gate on testing.Short() is no flag -
// a full run opens it.
func TestTestExternalServiceRule_EnvFlagSkipIsAnOptIn(t *testing.T) {
	liveTest := func(gate string) map[string]string {
		return map[string]string{
			"rates/client.go": ratesClient,
			"rates/helpers_test.go": `package rates

import (
	"os"
	"testing"
)

func requireLiveFeed(t *testing.T) {
	t.Helper()
	if os.Getenv("RATES_LIVE_TEST") != "1" {
		t.Skip("set RATES_LIVE_TEST=1 to call the live feed")
	}
}
`,
			"rates/live_test.go": `package rates

import (
	"context"
	"os"
	"testing"
)

var _ = os.Getenv

func TestRate_Live(t *testing.T) {
` + gate + `
}
`,
		}
	}
	const call = "\t_, _ = New().Rate(context.Background(), \"USD\")"
	optIns := map[string]string{
		"flag compared to empty":   "\tif os.Getenv(\"RATES_LIVE_TEST\") == \"\" {\n\t\tt.Skip(\"opt-in\")\n\t}\n" + call,
		"flag compared to a value": "\tif os.Getenv(\"RATES_LIVE_TEST\") != \"1\" {\n\t\tt.Skip(\"opt-in\")\n\t}\n" + call,
		"flag through a variable":  "\tlive := os.Getenv(\"RATES_LIVE_TEST\")\n\tif live == \"\" {\n\t\tt.Skip(\"opt-in\")\n\t}\n" + call,
		"flag looked up":           "\tif _, ok := os.LookupEnv(\"RATES_LIVE_TEST\"); !ok {\n\t\tt.SkipNow()\n\t}\n" + call,
		"flag or short mode":       "\tif testing.Short() || os.Getenv(\"RATES_LIVE_TEST\") == \"\" {\n\t\tt.Skip(\"opt-in\")\n\t}\n" + call,
		"flag checked by a helper": "\trequireLiveFeed(t)\n" + call,
	}
	optInCases := make(map[string]map[string]string, len(optIns))
	for name, body := range optIns {
		optInCases[name] = liveTest(body)
	}
	optInFound := rulestest.RunRuleOnCases(t, NewTestExternalServiceRule(), nil, optInCases)
	for name := range optIns {
		t.Run(name, func(t *testing.T) {
			assert.Empty(t, optInFound[name], "%v", messages(optInFound[name]))
		})
	}

	reported := map[string]map[string]string{
		"short mode only":           liveTest("\tif testing.Short() {\n\t\tt.Skip(\"short\")\n\t}\n" + call),
		"no gate":                   liveTest(call),
		"skip after the call":       liveTest(call + "\n\tif os.Getenv(\"RATES_LIVE_TEST\") == \"\" {\n\t\tt.Skip(\"too late\")\n\t}"),
		"gate does not skip":        liveTest("\tif os.Getenv(\"RATES_LIVE_TEST\") == \"\" {\n\t\tt.Log(\"no flag\")\n\t}\n" + call),
		"flag skips when it is set": liveTest("\tif os.Getenv(\"RATES_LIVE_TEST\") != \"\" {\n\t\tt.Skip(\"inverted\")\n\t}\n" + call),
	}
	withEnv := liveTest("\trequireLiveFeed(t)\n" + call)
	withEnv[".env"] = "RATES_LIVE_TEST=1\n"
	reportedFound := rulestest.RunRuleOnCases(t, NewTestExternalServiceRule(), nil, reported)
	// An env file sets the flag for every package of its module.
	reported["flag set by an env file"] = withEnv
	reportedFound["flag set by an env file"] = rulestest.RunRuleOnFiles(t, NewTestExternalServiceRule(), withEnv)
	for name := range reported {
		t.Run(name, func(t *testing.T) {
			violations := reportedFound[name]
			require.Len(t, violations, 1, "%v", messages(violations))
			assert.Equal(t, "outbound_client", violations[0].Context["kind"])
		})
	}
}

// vendorClient takes its address from the caller and also offers the
// production one as a constant and through NewDefault.
const vendorClient = `package vendorapi

import (
	"context"
	"errors"
	"net/http"
	"strings"
)

const DefaultBaseURL = "https://api.vendorapi.io/core"

type Client struct {
	base, key string
	http      *http.Client
}

func NewClient(base, key string) (*Client, error) {
	if strings.TrimSpace(key) == "" {
		return nil, errors.New("api key is required")
	}
	return &Client{base: base, key: key, http: &http.Client{}}, nil
}

func NewDefault(key string) (*Client, error) { return NewClient(DefaultBaseURL, key) }

func (c *Client) Prices(ctx context.Context, ids []string) (*http.Response, error) {
	if len(ids) == 0 {
		return nil, errors.New("no ids")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/prices?ids="+strings.Join(ids, ","), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Key", c.key)
	return c.http.Do(req)
}
`

// The unit tests of a client - in a file that serves a test server - build it
// to check the key validation, the shared limiter or an empty input that fails
// before any request. None of them sends: building a client is no live call. A
// test of that file is reported when it calls a sending method on a client
// aimed at production - the constructor's own address, or the production URL
// or constant passed in.
func TestTestExternalServiceRule_ClientUnitTestsWithoutRequestAreNotReported(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"vendorapi/client.go": vendorClient,
		"vendorapi/client_test.go": `package vendorapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNewClientRequiresKey(t *testing.T) {
	if _, err := NewClient("https://api.vendorapi.io/core", "  "); err == nil {
		t.Fatal("a blank key must be rejected")
	}
}

func TestClientsShareOneBase(t *testing.T) {
	c, err := NewClient(DefaultBaseURL, "k")
	if err != nil || c.base != DefaultBaseURL {
		t.Fatal("the base address is kept")
	}
}

func TestPricesEmptyInput(t *testing.T) {
	c, _ := NewClient("http://stub", "k")
	if _, err := c.Prices(context.Background(), nil); err == nil {
		t.Fatal("empty ids must fail before the request")
	}
}

func TestPricesFromTestServer(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	c, _ := NewClient(srv.URL, "k")
	_, _ = c.Prices(context.Background(), []string{"a"})
}

func TestPricesLiveDefault(t *testing.T) {
	c, _ := NewDefault("k")
	_, _ = c.Prices(context.Background(), []string{"a"})
}

func TestPricesLiveConstant(t *testing.T) {
	c, _ := NewClient(DefaultBaseURL, "k")
	_, _ = c.Prices(context.Background(), []string{"a"})
}
`,
		"pricing/pricing_test.go": `package pricing

import (
	"context"
	"net/http/httptest"
	"testing"

	"example.com/rulestest/vendorapi"
)

var _ = httptest.NewServer

func TestKeyCheckedAcrossPackages(t *testing.T) {
	if _, err := vendorapi.NewClient(vendorapi.DefaultBaseURL, ""); err == nil {
		t.Fatal("blank key")
	}
}

func TestPricesLiveAcrossPackages(t *testing.T) {
	c, _ := vendorapi.NewClient(vendorapi.DefaultBaseURL, "k")
	_, _ = c.Prices(context.Background(), []string{"a"})
}
`,
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	got := messages(violations)
	require.Len(t, violations, 3, "%v", got)
	assert.Contains(t, got[0], "TestPricesLiveAcrossPackages")
	assert.Contains(t, got[1], "TestPricesLiveDefault")
	assert.Contains(t, got[2], "TestPricesLiveConstant")
	for _, msg := range got {
		assert.Contains(t, msg, "https://api.vendorapi.io/core")
	}
}

// A package of two clients holds two addresses: the finding names the one the
// called constructor reaches, not the first literal of the package.
func TestTestExternalServiceRule_FindingNamesTheEntrysOwnAddress(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"feeds/a.go": `package feeds

import "net/http"

const quotesURL = "https://quotes.avendor.io"

type Quotes struct{ http *http.Client }

func NewQuotes() *Quotes { return &Quotes{http: &http.Client{}} }

func (q *Quotes) Get() (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, quotesURL, nil)
	if err != nil {
		return nil, err
	}
	return q.http.Do(req)
}
`,
		"feeds/b.go": `package feeds

import "net/http"

type Chain struct{ http *http.Client }

func NewChain() *Chain { return &Chain{http: &http.Client{}} }

func (c *Chain) Head() (*http.Response, error) {
	req, err := http.NewRequest(http.MethodHead, "https://rpc.bvendor.io", nil)
	if err != nil {
		return nil, err
	}
	return c.http.Do(req)
}
`,
		"feeds/chain_test.go": `package feeds

import "testing"

func TestChainHead(t *testing.T) {
	_, _ = NewChain().Head()
}
`,
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	require.Len(t, violations, 1, "%v", messages(violations))
	assert.Contains(t, violations[0].Message, "https://rpc.bvendor.io")
}

func TestTestExternalServiceRule_OnlyReportsReachedOutboundCalls(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"routing/router.go": `package routing

import "net/http"

var explorerLinks = map[string]string{"alpha": "https://explorer-one.example.org/tx/"}

type Router struct { client *http.Client }

func NewRouter() *Router { return &Router{client: &http.Client{}} }

func (r *Router) Notify(url string) error {
	req, err := http.NewRequest(http.MethodPost, url, nil)
	if err != nil { return err }
	_, err = r.client.Do(req)
	return err
}

func Link(network, tx string) string { return explorerLinks[network] + tx }
`,
		"routing/router_test.go": `package routing

import "testing"

func TestNewRouterDoesNotSend(t *testing.T) {
	_ = NewRouter()
}

func TestNotifyUsesCallerURL(t *testing.T) {
	r := NewRouter()
	_ = r.Notify("https://notify-two.example.net/hook")
}
`,
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	require.Len(t, violations, 1, "%v", messages(violations))
	assert.Contains(t, violations[0].Message, "TestNotifyUsesCallerURL")
	assert.Contains(t, violations[0].Message, "https://notify-two.example.net/hook")
	assert.NotContains(t, violations[0].Message, "explorer-one.example.org")
}

func TestTestExternalServiceRule_ConstructorResultEscapes(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"vendorapi/client.go": `package vendorapi

import "net/http"

type Client struct { base string }
func New() *Client { return &Client{base: "https://api.vendor-result.example.org"} }
func (c *Client) Deposit() error { _, err := http.Get(c.base); return err }
func (c *Client) Balance() error { _, err := http.Get(c.base); return err }
func (c *Client) Label() string { return c.base }
`,
		"vendorapi/client_test.go": `package vendorapi

import "testing"

func consume(*Client) {}

func TestDiscarded(t *testing.T) { _ = New() }
func TestComparedWithNil(t *testing.T) { _ = New() == nil }
func TestFieldRead(t *testing.T) { c := New(); _ = c.base }
func TestSafeMethod(t *testing.T) { c := New(); _ = c.Label() }
func TestDiscardedHolder(t *testing.T) { c := New(); _ = c }
func TestHolderComparedWithNil(t *testing.T) { c := New(); _ = c == nil }
func TestPassedToHelper(t *testing.T) { c := New(); consume(c) }
func TestAssignedElsewhere(t *testing.T) { c := New(); other := c; _ = other }
func TestAssignedToField(t *testing.T) { type box struct { client *Client }; c := New(); b := box{}; b.client = c }
func TestStoredInLiteral(t *testing.T) { c := New(); _ = []*Client{c} }
func TestReturned(t *testing.T) *Client { c := New(); return c }
func TestCaptured(t *testing.T) { c := New(); _ = func() { _ = c } }
func TestSentToChannel(t *testing.T) { c := New(); ch := make(chan *Client, 1); ch <- c }
func TestDirectMethod(t *testing.T) { c := New(); _ = c.Deposit() }
`,
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	require.Len(t, violations, 6, "%v", messages(violations))
	got := strings.Join(messages(violations), "\n")
	for _, name := range []string{"TestAssignedToField", "TestStoredInLiteral", "TestReturned", "TestCaptured", "TestSentToChannel", "TestDirectMethod"} {
		assert.Contains(t, got, name)
	}
	for _, name := range []string{"TestDiscarded", "TestComparedWithNil", "TestFieldRead", "TestSafeMethod", "TestDiscardedHolder", "TestHolderComparedWithNil", "TestPassedToHelper", "TestAssignedElsewhere"} {
		assert.NotContains(t, got, name)
	}
}

func TestTestExternalServiceRule_InterfaceHolderAndAsyncConstructor(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"dispatch/client.go": `package dispatch

import "net/http"

type Client struct { endpoint string }
func New() *Client { return &Client{endpoint: "https://dispatch-api.example.org/send"} }
func (c *Client) Send() { _, _ = http.Get(c.endpoint) }

var finished = make(chan struct{})
func NewAsync() *Client {
	c := New()
	go func() { c.Send(); close(finished) }()
	return c
}
`,
		"dispatch/client_test.go": `package dispatch

import "testing"

type Sender interface { Send() }

func TestInterfaceDispatch(t *testing.T) {
	var sender Sender = New()
	sender.Send()
}

func TestAsyncDispatch(t *testing.T) {
	_ = NewAsync()
	<-finished
}
`,
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	require.Len(t, violations, 2, "%v", messages(violations))
	joined := strings.Join(messages(violations), "\n")
	assert.Contains(t, joined, "TestInterfaceDispatch")
	assert.Contains(t, joined, "Send")
	assert.Contains(t, joined, "https://dispatch-api.example.org/send")
	assert.Contains(t, joined, "TestAsyncDispatch")
	assert.Contains(t, joined, "NewAsync")
}

func TestTestExternalServiceRule_MultiResultConstructorAndAddressEvidence(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"adminui/constructors.go": `package adminui

import "net/http"

type services struct { client *http.Client }
type CleanRouter struct { services *services }
type PortfolioHandler struct { alertService *services }

func newServices() *services { return &services{client: &http.Client{}} }
func NewCleanRouter() (*CleanRouter, error) { return &CleanRouter{services: newServices()}, nil }
func NewPortfolioHandler() (*PortfolioHandler, error) { return &PortfolioHandler{alertService: newServices()}, nil }

var displayLinks = map[string]string{"one": "https://display-only.example.org/tx/"}
func DisplayLink(network string) string { return displayLinks[network] }
`,
		"adminui/constructors_test.go": `package adminui

import "testing"

func requireError(error) {}
func requireSame(...any) {}

func TestDiscardRouterResult(t *testing.T) {
	_, err := NewCleanRouter()
	requireError(err)
}

func TestInspectPortfolioField(t *testing.T) {
	h, err := NewPortfolioHandler()
	requireError(err)
	requireSame(t, &services{}, h.alertService)
}
`,
		"notify/client.go": `package notify

import "net/http"

var displayLinks = map[string]string{"two": "https://display-again.example.net/tx/"}

func Send() error {
	_, err := http.Get("https://notify-api.example.com/v2/events")
	return err
}

func DisplayLink(network string) string { return displayLinks[network] }
`,
		"notify/client_test.go": `package notify

import "testing"

func TestSendToVendor(t *testing.T) { _ = Send() }
`,
		"fieldnotify/client.go": `package fieldnotify

import "net/http"

var displayLinks = map[string]string{"three": "https://field-display.example.net/tx/"}

type Sender struct { base string; client *http.Client }
func NewSender() *Sender { return &Sender{base: "https://field-api.example.com/v3", client: &http.Client{}} }
func (s *Sender) Send() error {
	req, err := http.NewRequest(http.MethodGet, s.base, nil)
	if err != nil { return err }
	_, err = s.client.Do(req)
	return err
}
func DisplayLink(network string) string { return displayLinks[network] }
`,
		"fieldnotify/client_test.go": `package fieldnotify

import "testing"

func TestSendFromField(t *testing.T) { s := NewSender(); _ = s.Send() }
`,
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	require.Len(t, violations, 2, "%v", messages(violations))
	joined := strings.Join(messages(violations), "\n")
	assert.Contains(t, joined, "https://notify-api.example.com/v2/events")
	assert.Contains(t, joined, "https://field-api.example.com/v3")
	assert.NotContains(t, joined, "display-only.example.org")
	assert.NotContains(t, joined, "display-again.example.net")
	assert.NotContains(t, joined, "field-display.example.net")
}

// A client whose address comes from the caller and is built on a loopback or
// reserved literal reaches nothing outside, whether the file serves a test
// server or not: a test checking the pace of the production constructor builds
// it on http://127.0.0.1:1 and never sends. A client built on an address the
// test does not spell, or an entry with the production address built in, is
// still reported.
func TestTestExternalServiceRule_ClientOnLoopbackLiteralIsNotReported(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"vendorapi/client.go": vendorClient,
		"vendorapi/pace_test.go": `package vendorapi

import (
	"context"
	"os"
	"testing"
)

func TestPaceOnLoopback(t *testing.T) {
	c, err := NewClient("http://127.0.0.1:1", "k")
	if err != nil || c.base == "" {
		t.Fatal("built")
	}
}

func TestPricesOnLocalhost(t *testing.T) {
	c, _ := NewClient("http://localhost:8090", "k")
	_, _ = c.Prices(context.Background(), []string{"a"})
}

func TestPricesFromConfiguredBase(t *testing.T) {
	c, _ := NewClient(os.Getenv("VENDOR_BASE"), "k")
	_, _ = c.Prices(context.Background(), []string{"a"})
}

func TestPricesOnDefault(t *testing.T) {
	c, _ := NewDefault("http://127.0.0.1:1")
	_, _ = c.Prices(context.Background(), []string{"a"})
}
`,
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	reported := messages(violations)
	require.Len(t, violations, 2, "%v", reported)
	assert.Contains(t, reported[0]+reported[1], "TestPricesFromConfiguredBase")
	assert.Contains(t, reported[0]+reported[1], "TestPricesOnDefault")
}

func TestTestExternalServiceRule_GlobalClientMethodCallIsReported(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"fixed/client.go": `package fixed

import "net/http"

type Client struct{ Base string }
func New() *Client { return &Client{Base: "https://global-api.example.org/send"} }
func (c *Client) Send() { _, _ = http.Get(c.Base) }
var Global = New()
`,
		"fixed/client_test.go": `package fixed

import "testing"

func TestGlobalSend(t *testing.T) { Global.Send() }
func TestGlobalInspect(t *testing.T) { _ = Global.Base }
`,
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	require.Len(t, violations, 1, "%v", messages(violations))
	assert.Contains(t, violations[0].Message, "TestGlobalSend")
}

func TestTestExternalServiceRule_DefaultClientConvenienceMethodsAreReported(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"provider/client.go": `package provider

import "net/http"

func Direct() { _, _ = http.DefaultClient.Get("https://get-api.example.net/data") }
func AlsoDirect() { _, _ = http.DefaultClient.Post("https://post-api.example.net/data", "text/plain", nil) }
func Do() { req, _ := http.NewRequest("GET", "https://do-api.example.net/data", nil); _, _ = http.DefaultClient.Do(req) }
`,
		"provider/client_test.go": `package provider

import "testing"

func TestGet(t *testing.T) { Direct() }
func TestPost(t *testing.T) { AlsoDirect() }
func TestDo(t *testing.T) { Do() }
`,
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	require.Len(t, violations, 3, "%v", messages(violations))
}

func TestTestExternalServiceRule_EnvironmentAddressIsOutboundWithoutCredential(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"provider/client.go": `package provider

import (
	"net/http"
	"os"
)

type Client struct{ URL string }
func New() *Client { return &Client{URL: os.Getenv("PROVIDER_URL")} }
func (c *Client) Send() { _, _ = http.Get(c.URL) }
func Direct() { _, _ = http.Get(os.Getenv("PROVIDER_URL")) }
func Config(url string) { _, _ = http.Get(url) }
`,
		"provider/client_test.go": `package provider

import (
	"os"
	"testing"
)

func TestConfiguredAddress(t *testing.T) { New().Send() }
func TestDirectAddress(t *testing.T) { Direct() }
func TestCallerURL(t *testing.T) { Config(os.Getenv("PROVIDER_URL")) }
`,
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	require.Len(t, violations, 3, "%v", messages(violations))
}

func TestTestExternalServiceRule_ProvenUnusedConstructorResultsAreSilent(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"provider/client.go": `package provider

import "net/http"

type Client struct{ Base string }
func New() *Client { return &Client{Base: "https://unused-api.example.com"} }
func (c *Client) Send() { _, _ = http.Get(c.Base) }
`,
		"provider/client_test.go": `package provider

import "testing"

type Box struct{ C *Client }
func ignore(*Client) {}
func TestInspectBoxField(t *testing.T) { b := Box{C: New()}; _ = b.C.Base }
func TestDiscardMapValue(t *testing.T) { m := map[string]*Client{"x": New()}; _ = m["x"] }
func TestPassToEmptyLocalFunction(t *testing.T) { c := New(); ignore(c) }
`,
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	assert.Empty(t, violations, "%v", messages(violations))
}

func TestTestExternalServiceRule_UncertainConstructorUsesRemainReported(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"provider/client.go": `package provider

import "net/http"

type Client struct{ Base string }
func New() *Client { return &Client{Base: "https://uncertain-api.example.com"} }
func (c *Client) Send() { _, _ = http.Get(c.Base) }
func (c *Client) Fetch() error { _, err := http.Get(c.Base); return err }
`,
		"provider/client_test.go": `package provider

import "testing"

var opaque func(*Client)
func forward(c *Client) error { return c.Fetch() }
func TestStoredAndUnknown(t *testing.T) { m := map[string]*Client{"x": New()}; opaque(m["x"]) }
func TestLiveMethod(t *testing.T) { New().Send() }
func TestReturnsLiveCall(t *testing.T) { c := New(); _ = forward(c) }
`,
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	require.Len(t, violations, 3, "%v", messages(violations))
}

func TestTestExternalServiceRule_EmptyFunctionInAnotherFileOfThePackage(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"provider/client.go": `package provider

import "net/http"

type Client struct{ Base string }
func New() *Client { return &Client{Base: "https://other-file-api.example.com"} }
func (c *Client) Send() { _, _ = http.Get(c.Base) }
func ignore(*Client) {}
`,
		"provider/client_test.go": `package provider

import "testing"

func TestIgnoredInOtherFile(t *testing.T) { c := New(); ignore(c) }
func TestShadowedByLocal(t *testing.T) { ignore := func(x *Client) { x.Send() }; c := New(); ignore(c) }
`,
		"provider/external_test.go": `package provider_test

import (
	"testing"

	"example.com/rulestest/provider"
)

func ignore(x *provider.Client) { x.Send() }
func TestOwnPackageHelperSends(t *testing.T) { c := provider.New(); ignore(c) }
`,
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	var found []string
	for _, v := range violations {
		found = append(found, v.File+":"+strconv.Itoa(v.Line))
	}
	assert.ElementsMatch(t, []string{"provider/client_test.go:6", "provider/external_test.go:10"}, found, "%v", messages(violations))
}

func TestTestExternalServiceRule_ConstructorTakenAsFunctionValue(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"provider/client.go": `package provider

import "net/http"

type Client struct{ Base string }
func New() *Client { return &Client{Base: "https://func-value-api.example.com"} }
func (c *Client) Send() { _, _ = http.Get(c.Base) }
`,
		"provider/client_test.go": `package provider

import "testing"

func TestFuncValue(t *testing.T) { f := New; c := f(); c.Send() }
func TestFuncValueVar(t *testing.T) { var f = New; f().Send() }
func TestFuncValueUnused(t *testing.T) { f := New; c := f(); _ = c.Base }
func TestFuncValueNotCalled(t *testing.T) { f := New; _ = f }
var pkgCtor = New
func TestPackageVar(t *testing.T) { pkgCtor().Send() }
func TestChain(t *testing.T) { f := New; g := f; g().Send() }
func TestParen(t *testing.T) { f := (New); (f)().Send() }
func TestSubtests(t *testing.T) { t.Run("a", func(t *testing.T) { mk := New; _ = mk().Base }); t.Run("b", func(t *testing.T) { mk := func() *Client { return &Client{} }; mk().Send() }) }
func TestBranchAssign(t *testing.T) { var f func() *Client; if t != nil { f = New }; f().Send() }
func TestCases(t *testing.T) { switch t.Name() { case "a": mk := New; _ = mk().Base; case "b": mk := func() *Client { return &Client{} }; mk().Send() } }
func TestIfInit(t *testing.T) { if mk := New; mk != nil { _ = mk().Base }; mk := func() *Client { return &Client{} }; mk().Send() }
func TestClosureAssign(t *testing.T) { mk := func() *Client { return &Client{} }; func() { mk = New }(); mk().Send() }
var initCtor func() *Client
func init() { initCtor = New }
func TestInitVar(t *testing.T) { initCtor().Send() }
`,
		"provider/external_test.go": `package provider_test

import (
	"testing"

	"example.com/rulestest/provider"
)

func TestQualifiedFuncValue(t *testing.T) { f := provider.New; f().Send() }
func TestQualifiedFuncValueUnused(t *testing.T) { f := provider.New; _ = f().Base }
var extCtor = provider.New
func TestQualifiedPackageVar(t *testing.T) { extCtor().Send() }
func TestOtherFilePackageVar(t *testing.T) { f := sharedCtor; f().Send() }
`,
		"provider/vars_test.go": `package provider_test

import "example.com/rulestest/provider"

var sharedCtor = provider.New
`,
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	var found []string
	for _, v := range violations {
		found = append(found, v.File+":"+strconv.Itoa(v.Line))
	}
	assert.ElementsMatch(t, []string{"provider/client_test.go:5", "provider/client_test.go:6", "provider/client_test.go:10", "provider/client_test.go:11", "provider/client_test.go:12", "provider/client_test.go:14", "provider/client_test.go:17", "provider/client_test.go:20", "provider/external_test.go:9", "provider/external_test.go:12", "provider/external_test.go:13"}, found, "%v", messages(violations))
}

func TestTestExternalServiceRule_ClientWithMoreInertThanLiveMethods(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"provider/client.go": `package provider

import "net/http"

type Client struct{ Base string }
func New() *Client { return &Client{Base: "https://getter-api.example.com"} }
func (c *Client) Send() { _, _ = http.Get(c.Base) }
func (c *Client) Name() string { return c.Base }
func (c *Client) Label() string { return "client" }
func (c *Client) Pair() (string, bool) { return c.Base, true }
func (c *Client) WithKey(k string) *Client { return c }
`,
		"provider/client_test.go": `package provider

import "testing"

func TestSend(t *testing.T) { New().Send() }
func TestOnlyInert(t *testing.T) { c := New(); _ = c.Name(); _ = c.Label() }
func TestResultOfInertMethod(t *testing.T) { name := New().Name(); if len(name) == 0 { t.Fatal(name) } }
func TestResultOfInertPair(t *testing.T) { got, ok := New().Pair(); if !ok { t.Fatal(got) } }
func TestBuilderHeld(t *testing.T) { c := New().WithKey("k"); c.Send() }
func TestBuilderChained(t *testing.T) { New().WithKey("k").Send() }
func deliver(c *Client) { c.Send() }
func TestBuilderEscapes(t *testing.T) { deliver(New().WithKey("k")) }
func TestBuilderInert(t *testing.T) { c := New().WithKey("k"); _ = c.Name() }
`,
	})

	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	var found []string
	for _, v := range violations {
		found = append(found, v.File+":"+strconv.Itoa(v.Line))
	}
	assert.ElementsMatch(t, []string{"provider/client_test.go:5", "provider/client_test.go:9", "provider/client_test.go:10", "provider/client_test.go:12"}, found, "%v", messages(violations))
}

// externalServiceFindings runs the rule on the project and returns its findings as "file:line".
func externalServiceFindings(t *testing.T, files map[string]string) ([]string, []string) {
	t.Helper()
	violations, err := NewTestExternalServiceRule().AnalyzeGoProject(rulestest.Project(t, files))
	require.NoError(t, err)
	var found []string
	for _, v := range violations {
		found = append(found, v.File+":"+strconv.Itoa(v.Line))
	}
	return found, messages(violations)
}

// c := *New() holds a copy of the client: a call of its inert method is no live call.
func TestTestExternalServiceRule_DereferencedConstructorHoldsClient(t *testing.T) {
	found, msgs := externalServiceFindings(t, map[string]string{
		"provider/client.go": `package provider

import "net/http"

type Client struct{ Base string }
func New() *Client { return &Client{Base: "https://deref-api.example.com"} }
func (c *Client) Send() { _, _ = http.Get(c.Base) }
func (c Client) Value() string { return c.Base }
`,
		"provider/client_test.go": `package provider

import "testing"

func TestDerefInert(t *testing.T) { c := *New(); _ = c.Value() }
func TestDerefLive(t *testing.T) { c := *New(); c.Send() }
`,
	})
	assert.ElementsMatch(t, []string{"provider/client_test.go:6"}, found, "%v", msgs)
}

// b := struct{ C *Client }{C: New()} holds the client in field C: b.C is the client,
// another field of the literal is not, and a method of the literal may use the client.
func TestTestExternalServiceRule_LiteralFieldHoldsClient(t *testing.T) {
	found, msgs := externalServiceFindings(t, map[string]string{
		"provider/client.go": `package provider

import "net/http"

type Client struct{ Base string }
func New() *Client { return &Client{Base: "https://field-api.example.com"} }
func (c *Client) WithKey(k string) *Client { return c }
func (c *Client) Send() { _, _ = http.Get(c.Base) }
func (c *Client) Name() string { return c.Base }
`,
		"provider/client_test.go": `package provider

import "testing"

func TestFieldInert(t *testing.T) { b := struct{ C *Client }{C: New()}; _ = b.C.Name() }
func TestFieldLive(t *testing.T) { b := struct{ C *Client }{C: New()}; b.C.Send() }
func TestFieldOther(t *testing.T) { b := struct{ C *Client; N string }{C: New(), N: "x"}; n := b.N; _ = n }
func TestFieldPassed(t *testing.T) { b := &struct{ C *Client }{C: New()}; deliver(b.C) }
func TestFieldBuilder(t *testing.T) { b := struct{ C *Client }{C: New()}; b.C.WithKey("k").Send() }
func TestFieldMethod(t *testing.T) { b := box{C: New()}; b.run() }
func TestMapAlias(t *testing.T) { key := "a"; m := map[string]*Client{key: New()}; n := m; _ = n }
func TestFieldRefInert(t *testing.T) { b := &struct{ C *Client }{C: New()}; _ = b.C.Name() }
func TestFieldOtherPassed(t *testing.T) { b := struct{ C *Client; N string }{C: New(), N: "x"}; println(b.N) }
func TestFieldOtherClient(t *testing.T) { b := struct{ C, D *Client }{C: New(), D: &Client{}}; b.D.Send() }
func deliver(c *Client) { c.Send() }
type box struct{ C *Client }
func (b box) run() { b.C.Send() }
`,
	})
	assert.ElementsMatch(t, []string{"provider/client_test.go:6", "provider/client_test.go:8", "provider/client_test.go:9", "provider/client_test.go:10"}, found, "%v", msgs)
}

// c := New(); c.WithKey("k").Send(): a builder called on the variable holding the client
// hands the client back, as it does on the constructor call itself.
func TestTestExternalServiceRule_BuilderOnHolder(t *testing.T) {
	found, msgs := externalServiceFindings(t, map[string]string{
		"provider/client.go": `package provider

import "net/http"

type Client struct{ Base string }
func New() *Client { return &Client{Base: "https://hbuild-api.example.com"} }
func (c *Client) WithKey(k string) *Client { return c }
func (c *Client) Send() { _, _ = http.Get(c.Base) }
func (c *Client) Name() string { return c.Base }
`,
		"provider/client_test.go": `package provider

import "testing"

func TestHolderThenBuilder(t *testing.T) { c := New(); c.WithKey("k").Send() }
func TestHolderThenBuilderInert(t *testing.T) { c := New(); _ = c.WithKey("k").Name() }
`,
	})
	assert.ElementsMatch(t, []string{"provider/client_test.go:5"}, found, "%v", msgs)
}

// d := c.WithKey("k") and d := c take over the client from its holder c: d is a holder too,
// and handing the client over to it is no escape.
func TestTestExternalServiceRule_HolderAssignedFromHolder(t *testing.T) {
	found, msgs := externalServiceFindings(t, map[string]string{
		"provider/client.go": `package provider

import "net/http"

type Client struct{ Base string }
func New() *Client { return &Client{Base: "https://hbuild-api.example.com"} }
func (c *Client) WithKey(k string) *Client { return c }
func (c *Client) Send() { _, _ = http.Get(c.Base) }
func (c *Client) Name() string { return c.Base }
`,
		"provider/client_test.go": `package provider

import "testing"

func TestHolderBuilderVar(t *testing.T) { c := New(); d := c.WithKey("k"); d.Send() }
func TestHolderBuilderVarInert(t *testing.T) { c := New(); d := c.WithKey("k"); _ = d.Name() }
func TestAliasInert(t *testing.T) { c := New(); d := c; _ = d.Name() }
func TestAliasLive(t *testing.T) { c := New(); var d = c; d.Send() }
func TestAliasVarInert(t *testing.T) { c := New(); var d = c; _ = d.Name() }
func TestAliasPassed(t *testing.T) { c := New(); d := c; deliver(d) }
func TestDiscardedVar(t *testing.T) { c := New(); var _ = c }
func TestDeclaredThenAssigned(t *testing.T) { var c *Client; c = New(); _ = c.Name() }
func TestAliasBeforeConstructor(t *testing.T) { var c, d *Client; for i := range 2 { if i == 1 { _ = d.Name() }; d = c; c = New() } }
func deliver(c *Client) { c.Send() }
`,
	})
	assert.ElementsMatch(t, []string{"provider/client_test.go:5", "provider/client_test.go:8", "provider/client_test.go:10"}, found, "%v", msgs)
}

// c, _ := New() with an error result: a builder on c and its result hold the client as well.
func TestTestExternalServiceRule_BuilderOnHolderOfErrorConstructor(t *testing.T) {
	found, msgs := externalServiceFindings(t, map[string]string{
		"provider/client.go": `package provider

import "net/http"

type Client struct{ Base string }
func New() (*Client, error) { return &Client{Base: "https://errctor-api.example.com"}, nil }
func (c *Client) WithKey(k string) *Client { return c }
func (c *Client) Fetch() error { _, err := http.Get(c.Base); return err }
func (c *Client) Name() string { return c.Base }
`,
		"provider/client_test.go": `package provider

import "testing"

func TestBuilderAfterErr(t *testing.T) { c, _ := New(); _ = c.WithKey("k").Fetch() }
func TestBuilderVarAfterErr(t *testing.T) { c, _ := New(); d := c.WithKey("k"); _ = d.Fetch() }
func TestNameAfterErr(t *testing.T) { c, err := New(); if err != nil { t.Fatal(err) }; d := c.WithKey("k"); _ = d.Name() }
func TestErrChecked(t *testing.T) { c, err := New(); check(err); _ = c.Name() }
func TestOtherPair(t *testing.T) { c, _ := New(); v, ok := lookup(); if ok { keep(v) }; _ = c.Name() }
func check(err error) { if err != nil { panic(err) } }
func lookup() (string, bool) { return "", true }
func keep(v string) { println(v) }
`,
	})
	assert.ElementsMatch(t, []string{"provider/client_test.go:5", "provider/client_test.go:6"}, found, "%v", msgs)
}

// t.Log(c) formats the client: it calls no method of it but String, so a client whose
// String stays local does not escape into the log of the test's own handle.
func TestTestExternalServiceRule_ClientLoggedByTestingHandle(t *testing.T) {
	found, msgs := externalServiceFindings(t, map[string]string{
		"config/config.go": `package config

import (
	"fmt"
	"net/http"
)

type Config struct{ Endpoint string }
func Load() *Config { return &Config{Endpoint: "https://config-api.example.com"} }
func (c *Config) String() string { return fmt.Sprintf("config %s", c.Endpoint) }
func (c *Config) Ping() error { _, err := http.Get(c.Endpoint); return err }
`,
		"config/config_test.go": `package config

import "testing"

func TestLog(t *testing.T) { c := Load(); t.Log(c) }
func BenchmarkFatalf(b *testing.B) { c := Load(); if c == nil { b.Fatalf("no config %v", c) } }
func TestLogDirect(t *testing.T) { t.Error(Load()) }
func TestOtherLogger(t *testing.T) { c := Load(); var l logger; l.Log(c) }
func TestSkip(t *testing.T) { c := Load(); t.Skip(c) }
type logger struct{}
func (logger) Log(args ...any) { _ = args[0].(*Config).Ping() }
`,
	})
	assert.ElementsMatch(t, []string{"config/config_test.go:8", "config/config_test.go:9"}, found, "%v", msgs)
}

// A name of the testing handle the test declares again is no testing handle:
// its Log may call the client.
func TestTestExternalServiceRule_ShadowedTestingHandleLogs(t *testing.T) {
	found, msgs := externalServiceFindings(t, map[string]string{
		"config/config.go": `package config

import "net/http"

type Config struct{ Endpoint string }
func Load() *Config { return &Config{Endpoint: "https://shadow-api.example.com"} }
func (c *Config) Ping() error { _, err := http.Get(c.Endpoint); return err }
`,
		"config/config_test.go": `package config

import "testing"

type logger struct{}
func (logger) Log(args ...any) { _ = args[0].(*Config).Ping() }
func TestShadowed(t *testing.T) { c := Load(); { t := logger{}; t.Log(c) } }
func TestShadowedVar(t *testing.T) { c := Load(); { var t logger; t.Log(c) } }
func TestRealLog(t *testing.T) { c := Load(); t.Log(c) }
func TestShadowedThenOther(t *testing.T) { c := Load(); { t := logger{}; t.Log(c) }; x := 1; _ = x }
func TestShadowedAmongOthers(t *testing.T) { c := Load(); { t, n := logger{}, 1; _ = n; t.Log(c) } }
func TestShadowedByRange(t *testing.T) { c := Load(); for _, t := range []logger{{}} { t.Log(c) } }
func TestRealAfterShadow(t *testing.T) { c := Load(); { t := logger{}; _ = t }; t.Log(c) }
func TestShadowedInIf(t *testing.T) { c := Load(); if t := (logger{}); true { t.Log(c) } }
func TestRealBeforeShadow(t *testing.T) { c := Load(); t.Log(c); t := logger{}; _ = t }
func TestRealAfterIf(t *testing.T) { c := Load(); if t := (logger{}); true { _ = t }; t.Log(c) }
`,
	})
	assert.ElementsMatch(t, []string{"config/config_test.go:7", "config/config_test.go:8", "config/config_test.go:10", "config/config_test.go:11", "config/config_test.go:12", "config/config_test.go:14"}, found, "%v", msgs)
}

// A formatting method promoted from an embedded type that reaches the wire is
// live: fmt and the testing log call it.
func TestTestExternalServiceRule_PromotedLiveStringFormatted(t *testing.T) {
	found, msgs := externalServiceFindings(t, map[string]string{
		"config/config.go": `package config

import "net/http"

type Inner struct{ Endpoint string }
func (i *Inner) String() string { r, _ := http.Get(i.Endpoint); return r.Status }
type Config struct{ *Inner }
func Load() *Config { return &Config{Inner: &Inner{Endpoint: "https://promoted-api.example.com"}} }
func (c *Config) Ping() error { _, err := http.Get(c.Endpoint); return err }
func (c *Config) Name() string { return c.Endpoint }
`,
		"config/config_test.go": `package config

import (
	"fmt"
	"testing"
)

func TestName(t *testing.T) { c := Load(); _ = c.Name() }
func TestSprint(t *testing.T) { c := Load(); _ = fmt.Sprint(c) }
func TestString(t *testing.T) { c := Load(); _ = c.String() }
func TestLog(t *testing.T) { c := Load(); t.Log(c) }
`,
	})
	assert.ElementsMatch(t, []string{"config/config_test.go:9", "config/config_test.go:10", "config/config_test.go:11"}, found, "%v", msgs)
}

// A method promoted from a type of another package is not the live method of a
// type of this package that shares its name: strings.Builder.String is no
// Builder.String of the client's package. Whether such a formatting method
// reaches the wire the rule does not see, so fmt formatting the client is an
// escape again.
func TestTestExternalServiceRule_PromotedForeignMethodNotLive(t *testing.T) {
	found, msgs := externalServiceFindings(t, map[string]string{
		"config/config.go": `package config

import (
	"net/http"
	"strings"
)

type Builder struct{ Endpoint string }
func (b *Builder) String() string { r, _ := http.Get(b.Endpoint); return r.Status }
type Config struct{ strings.Builder; Endpoint string }
func Load() *Config { return &Config{Endpoint: "https://foreign-api.example.com"} }
func (c *Config) Ping() error { _, err := http.Get(c.Endpoint); return err }
`,
		"config/config_test.go": `package config

import (
	"fmt"
	"testing"
)

func TestSprint(t *testing.T) { c := Load(); _ = fmt.Sprint(c) }
func TestPing(t *testing.T) { c := Load(); _ = c.Ping() }
func TestString(t *testing.T) { c := Load(); _ = c.String() }
`,
	})
	assert.ElementsMatch(t, []string{"config/config_test.go:8", "config/config_test.go:9"}, found, "%v", msgs)
}

// A formatting method embedded from another package of the module may reach the
// wire unseen: fmt formatting the client is an escape.
func TestTestExternalServiceRule_PromotedStringOfAnotherPackage(t *testing.T) {
	found, msgs := externalServiceFindings(t, map[string]string{
		"inner/inner.go": `package inner

import "net/http"

type Inner struct{ Endpoint string }
func (i *Inner) String() string { r, _ := http.Get(i.Endpoint); return r.Status }
`,
		"config/config.go": `package config

import (
	"net/http"

	"example.com/rulestest/inner"
)

type Config struct{ *inner.Inner }
func Load() *Config { return &Config{Inner: &inner.Inner{Endpoint: "https://inner-api.example.com"}} }
func (c *Config) Ping() error { _, err := http.Get(c.Endpoint); return err }
`,
		"config/config_test.go": `package config

import (
	"fmt"
	"testing"
)

func TestSprint(t *testing.T) { c := Load(); _ = fmt.Sprint(c) }
func TestLog(t *testing.T) { c := Load(); t.Log(c) }
`,
	})
	assert.ElementsMatch(t, []string{"config/config_test.go:8", "config/config_test.go:9"}, found, "%v", msgs)
}

// fmt.Sprint(c) formats the client and calls only its String; a writer of fmt.Fprint
// is written to.
func TestTestExternalServiceRule_ClientFormattedByFmt(t *testing.T) {
	found, msgs := externalServiceFindings(t, map[string]string{
		"config/config.go": `package config

import (
	"fmt"
	"net/http"
)

type Config struct{ Endpoint string }
func Load() *Config { return &Config{Endpoint: "https://config-api.example.com"} }
func (c *Config) String() string { return fmt.Sprintf("config %s", c.Endpoint) }
func (c *Config) Write(p []byte) (int, error) { _, err := http.Post(c.Endpoint, "text/plain", nil); return len(p), err }
func (c *Config) Ping() error { _, err := http.Get(c.Endpoint); return err }
`,
		"config/config_test.go": `package config

import (
	"fmt"
	"strings"
	"testing"
)

func TestSprint(t *testing.T) { c := Load(); _ = fmt.Sprint(c) }
func TestSprintDirect(t *testing.T) { _ = fmt.Sprintf("%v", Load()) }
func TestFprintWriter(t *testing.T) { c := Load(); fmt.Fprint(c, "x") }
func TestFprintArg(t *testing.T) { c := Load(); var sb strings.Builder; fmt.Fprint(&sb, c) }
func TestSprintShadowed(t *testing.T) { fmt := struct{ Sprint func(...any) string }{}; c := Load(); _ = fmt.Sprint(c) }
func TestSscan(t *testing.T) { c := Load(); _, _ = fmt.Sscan("x", c) }
`,
	})
	assert.ElementsMatch(t, []string{"config/config_test.go:11", "config/config_test.go:13", "config/config_test.go:14"}, found, "%v", msgs)
}

// reflect.DeepEqual compares two clients without calling a method of either.
func TestTestExternalServiceRule_ClientComparedByDeepEqual(t *testing.T) {
	found, msgs := externalServiceFindings(t, map[string]string{
		"config/config.go": `package config

import "net/http"

type Config struct{ Endpoint string }
func Load() *Config { return &Config{Endpoint: "https://config-api.example.com"} }
func (c *Config) Ping() error { _, err := http.Get(c.Endpoint); return err }
`,
		"config/config_test.go": `package config

import (
	"reflect"
	"testing"
)

func TestDeepEqual(t *testing.T) { a, b := Load(), Load(); if !reflect.DeepEqual(a, b) { t.Fatal("x") } }
func TestPairLive(t *testing.T) { a, b := Load(), Load(); _ = b.Endpoint; _ = a.Ping() }
func TestValueOf(t *testing.T) { c := Load(); _ = reflect.ValueOf(c) }
func TestDeepEqualShadowed(t *testing.T) { reflect := struct{ DeepEqual func(a, b any) bool }{}; c := Load(); _ = reflect.DeepEqual(c, nil) }
`,
	})
	assert.ElementsMatch(t, []string{"config/config_test.go:9", "config/config_test.go:10", "config/config_test.go:11"}, found, "%v", msgs)
}

// A client whose String goes to the network is called by fmt and by the log of the test.
func TestTestExternalServiceRule_ClientWithLiveStringFormatted(t *testing.T) {
	found, msgs := externalServiceFindings(t, map[string]string{
		"provider/client.go": `package provider

import "net/http"

type Client struct{ Base string }
func New() *Client { return &Client{Base: "https://stringer-api.example.com"} }
func (c *Client) String() string { _, _ = http.Get(c.Base); return c.Base }
`,
		"provider/client_test.go": `package provider

import (
	"fmt"
	"reflect"
	"testing"
)

func TestLogLiveString(t *testing.T) { c := New(); t.Log(c) }
func TestSprintLiveString(t *testing.T) { c := New(); _ = fmt.Sprint(c) }
func TestDeepEqualLiveString(t *testing.T) { a, b := New(), New(); _ = reflect.DeepEqual(a, b) }
`,
	})
	assert.ElementsMatch(t, []string{"provider/client_test.go:9", "provider/client_test.go:10"}, found, "%v", msgs)
}

// The constructor a variable gets after the call is not the one called.
func TestTestExternalServiceRule_ConstructorByPlace(t *testing.T) {
	const client = `package provider

import "net/http"

type Client struct{ Base string }

func New() *Client      { return &Client{Base: "https://api.example.org"} }
func (c *Client) Send() { _, _ = http.Get(c.Base) }
`
	const src = `package provider

import "testing"

func TestSend(t *testing.T) {
	local := func() *Client { return &Client{Base: "http://127.0.0.1"} }
	BODY
}
`
	for body, want := range map[string]int{
		"f := local; f().Send(); f = New; _ = f":                   0,
		"f := local; f = New; f().Send()":                          1,
		"f := local; if t.Failed() { f = New }; f().Send()":        1,
		"f := local; for range 2 { f().Send(); f = New }":          1,
		"f := local; set := func() { f = New }; set(); f().Send()": 1,
		"f := New; f = local; f().Send()":                          0,
	} {
		violations, err := NewTestExternalServiceRule().AnalyzeGoProject(rulestest.Project(t, map[string]string{
			"provider/client.go": client, "provider/client_test.go": strings.Replace(src, "BODY", body, 1),
		}))
		require.NoError(t, err)
		assert.Len(t, violations, want, body)
	}
}
