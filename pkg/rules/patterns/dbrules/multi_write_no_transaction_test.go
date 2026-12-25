package dbrules

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/tools/go/packages"
)

// storeDefinition — минимальное хранилище. Без типов правило не отличит репозиторий
// от логгера, поэтому образцы всегда компилируются целиком.
const storeDefinition = `
type Repo struct{}

func (r *Repo) CreateThing(ctx context.Context) error { return nil }
func (r *Repo) UpdateThing(ctx context.Context) error { return nil }
func (r *Repo) DeleteThing(ctx context.Context) error { return nil }
func (r *Repo) GetThing(ctx context.Context) error    { return nil }

func (r *Repo) SetEnvironment(env string)                                        {}
func (r *Repo) RunInTx(ctx context.Context, fn func(context.Context) error) error { return fn(ctx) }

type Service struct{ repo *Repo }
`

func TestMultiWriteNoTransactionRule_ProjectPrecheck(t *testing.T) {
	rule := NewMultiWriteNoTransactionRule()
	root, contexts := writeStoreModule(t, map[string]string{"sample.go": "package sample\nimport \"context\"\n" + storeDefinition + `
func (s *Service) Read(ctx context.Context) { _ = s.repo.GetThing(ctx) }
`})
	project, err := core.LoadGoProject(root, contexts, core.GoProjectOptions{ListPackages: rulestest.ListPackages})
	require.NoError(t, err)
	assert.False(t, rule.projectHasWriteCandidates(project))
	analysisCalled := false
	rule.projectAnalysis = func(*core.GoProjectContext) ([]*core.Violation, error) {
		analysisCalled = true
		return nil, nil
	}
	violations, err := rule.AnalyzeGoProject(project)
	require.NoError(t, err)
	assert.Empty(t, violations)
	assert.False(t, analysisCalled, "ранний выход должен пропустить дорогой анализ")

	root, contexts = writeStoreModule(t, map[string]string{"sample.go": "package sample\nimport \"context\"\n" + storeDefinition + `
func (s *Service) Backfill(ctx context.Context) error {
	for { if err := s.repo.UpdateThing(ctx); err != nil { return err } }
}`})
	project, err = core.LoadGoProject(root, contexts, core.GoProjectOptions{ListPackages: rulestest.ListPackages})
	require.NoError(t, err)
	assert.True(t, rule.projectHasWriteCandidates(project))

	// The cases of the other tests share a module, where a neighbour's write
	// answers for the one the precheck missed.
	root, contexts = writeStoreModule(t, map[string]string{"sample.go": "package sample\nimport \"context\"\n" + storeDefinition + `
func (s *Service) Touch(ctx context.Context) { for range 2 { s.repo.UpdateThing(ctx) } }`})
	project, err = core.LoadGoProject(root, contexts, core.GoProjectOptions{ListPackages: rulestest.ListPackages})
	require.NoError(t, err)
	assert.True(t, rule.projectHasWriteCandidates(project))

	root, contexts = writeStoreModule(t, map[string]string{
		"sample.go":      "package sample\ntype Repo struct{}\n",
		"sample_test.go": "package sample\nimport \"context\"\nfunc (r *Repo) UpdateThing(context.Context) {}\nfunc testWrite(ctx context.Context) { (&Repo{}).UpdateThing(ctx) }\n",
	})
	project, err = core.LoadGoProject(root, contexts, core.GoProjectOptions{ListPackages: rulestest.ListPackages})
	require.NoError(t, err)
	assert.False(t, rule.projectHasWriteCandidates(project))

	testRoot, testContexts := writeStoreModule(t, map[string]string{
		"sample.go":      "package sample\ntype Repo struct{}\n",
		"sample_test.go": "package sample\nimport \"context\"\nfunc (r *Repo) UpdateThing(context.Context) {}\nfunc testWrite(ctx context.Context) { (&Repo{}).UpdateThing(ctx) }\n",
	})
	var productionContexts []*core.FileContext
	for _, fileContext := range testContexts {
		if fileContext.RelPath == "sample.go" {
			productionContexts = append(productionContexts, fileContext)
		}
	}
	require.Len(t, productionContexts, 1)
	testProject, err := core.LoadGoProject(testRoot, productionContexts, core.GoProjectOptions{ListPackages: rulestest.ListPackages})
	require.NoError(t, err)
	loaded, err := packages.Load(&packages.Config{Mode: packages.LoadSyntax, Dir: testRoot, Fset: testProject.FileSet, Tests: true}, "./...")
	require.NoError(t, err)
	loadedTestSyntax := false
	for _, loadedPackage := range loaded {
		for _, file := range loadedPackage.Syntax {
			if strings.HasSuffix(loadedPackage.Fset.Position(file.Pos()).Filename, "_test.go") {
				loadedTestSyntax = true
				testProject.Packages = append(testProject.Packages, &core.GoPackageContext{Package: loadedPackage})
				break
			}
		}
	}
	require.True(t, loadedTestSyntax)
	assert.False(t, rule.projectHasWriteCandidates(testProject))
}

func TestMultiWriteNoTransactionRule_Metadata(t *testing.T) {
	rule := NewMultiWriteNoTransactionRule()

	assert.Equal(t, "multi-write-no-transaction", rule.Name())
	assert.Equal(t, "patterns", rule.Category())
	assert.Equal(t, core.SeverityHigh, rule.DefaultSeverity())
	assert.False(t, rule.RequiresSSA(), "правилу хватает типизированных пакетов")
	assert.Empty(t, rule.AnalyzeFile(&core.FileContext{}))

	registered, ok := rules.Get("multi-write-no-transaction")
	require.True(t, ok)
	assert.IsType(t, rule, registered)
}

// Две разные записи подряд — ровно тот случай, ради которого правило написано.
func TestMultiWriteNoTransactionRule_ReportsSequentialWrites(t *testing.T) {
	violations := analyzeStoreModule(t, `
func (s *Service) Complete(ctx context.Context) error {
	if err := s.repo.UpdateThing(ctx); err != nil {
		return err
	}
	return s.repo.CreateThing(ctx)
}
`)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "Complete")
	assert.Equal(t, core.SeverityHigh, violations[0].Severity)
}

func TestMultiWriteNoTransactionRule_TransactionContextGuards(t *testing.T) {
	tests := []struct {
		name string
		body string
		want int
	}{
		{"guard before writes", `func InTx(context.Context) bool { return true }
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return fmt.Errorf("outside transaction") }
	_ = s.repo.UpdateThing(ctx)
	return s.repo.CreateThing(ctx)
}`, 0},
		{"positive guard branch", `func InTx(context.Context) bool { return true }
func (s *Service) Save(ctx context.Context) {
	if InTx(ctx) { _ = s.repo.UpdateThing(ctx); _ = s.repo.CreateThing(ctx) }
}`, 0},
		{"or guard with exit", `func InTx(context.Context) bool { return true }
func (s *Service) Save(ctx context.Context, ok bool) error {
	if !InTx(ctx) || ok { return fmt.Errorf("outside transaction") }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`, 0},
		{"helper guard", `func InTx(context.Context) bool { return true }
func (s *Service) requireTx(ctx context.Context) error { if !InTx(ctx) { return fmt.Errorf("outside transaction") }; return nil }
func (s *Service) Save(ctx context.Context) error {
	if err := s.requireTx(ctx); err != nil { return err }
	_ = s.repo.UpdateThing(ctx)
	return s.repo.CreateThing(ctx)
}`, 0},
		{"guard helper bypass exit", `func InTx(context.Context) bool { return true }
func (s *Service) requireTx(ctx context.Context, bypass bool) error { if bypass { return nil }; if !InTx(ctx) { return fmt.Errorf("outside transaction") }; return nil }
func (s *Service) Save(ctx context.Context) error {
	if err := s.requireTx(ctx, true); err != nil { return err }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`, 1},
		{"ignored helper error", `func InTx(context.Context) bool { return true }
func (s *Service) requireTx(ctx context.Context) error { if !InTx(ctx) { return fmt.Errorf("outside transaction") }; return nil }
func (s *Service) Save(ctx context.Context) error {
	_ = s.requireTx(ctx)
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`, 1},
		{"overwritten helper error", `func InTx(context.Context) bool { return true }
func (s *Service) requireTx(ctx context.Context) error { if !InTx(ctx) { return fmt.Errorf("outside transaction") }; return nil }
func other() error { return nil }
func (s *Service) Save(ctx context.Context) error {
	err := s.requireTx(ctx); err = other(); _ = err
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`, 1},
		{"guard branch without exit", `func InTx(context.Context) bool { return true }
func (s *Service) Save(ctx context.Context) {
	if !InTx(ctx) { fmt.Println("outside transaction") }
	_ = s.repo.UpdateThing(ctx); _ = s.repo.CreateThing(ctx)
}`, 1},
		{"write before guard", `func InTx(context.Context) bool { return true }
func (s *Service) Save(ctx context.Context) error {
	_ = s.repo.UpdateThing(ctx)
	if !InTx(ctx) { return fmt.Errorf("outside transaction") }
	return s.repo.CreateThing(ctx)
}`, 1},
		{"reassigned context", `func InTx(context.Context) bool { return true }
func Detach(ctx context.Context) context.Context { return ctx }
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return fmt.Errorf("outside transaction") }
	ctx = Detach(ctx)
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`, 1},
		{"declared context", `func InTx(context.Context) bool { return true }
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return fmt.Errorf("outside transaction") }
	var detached context.Context = context.Background()
	_ = s.repo.UpdateThing(detached); return s.repo.CreateThing(detached)
}`, 1},
		{"short redeclared context", `func InTx(context.Context) bool { return true }
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return fmt.Errorf("outside transaction") }
	{ ctx := context.Background(); _ = s.repo.UpdateThing(ctx); _ = s.repo.CreateThing(ctx) }
	return nil
}`, 1},
		{"and guard is unsupported", `func InTx(context.Context) bool { return true }
func (s *Service) Save(ctx context.Context, ok bool) error {
	if !InTx(ctx) && ok { return fmt.Errorf("outside transaction") }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`, 1},
		{"wrong context argument", `func InTx(context.Context) bool { return true }
func (s *Service) Save(ctx context.Context) error {
	if !InTx(context.Background()) { return fmt.Errorf("outside transaction") }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`, 1},
		{"helper receives unrelated context", `func InTx(context.Context) bool { return true }
func (s *Service) requireTx(ctx context.Context) error { if !InTx(ctx) { return fmt.Errorf("outside transaction") }; return nil }
func (s *Service) Save(ctx context.Context) error {
	if err := s.requireTx(context.Background()); err != nil { return err }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`, 1},
		{"no guard", `func (s *Service) Save(ctx context.Context) error { _ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx) }`, 1},
	}
	sources := map[string]string{}
	for _, tt := range tests {
		sources[tt.name] = storeSource(tt.body)
	}
	require.Len(t, sources, len(tests), "every case has a name of its own")
	found := storeCases(t, sources)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Len(t, found[tt.name], tt.want)
		})
	}
}

func TestMultiWriteNoTransactionRule_ConfiguredContextGuard(t *testing.T) {
	rule := NewMultiWriteNoTransactionRule()
	require.NoError(t, rule.Configure(map[string]any{"transaction_guards": []any{"HasTx"}}))
	violations := analyzeStoreModuleWithRule(t, rule, `
func InTx(context.Context) bool { return true }
func HasTx(context.Context) bool { return true }
func (s *Service) Save(ctx context.Context) error {
	if !HasTx(ctx) { return fmt.Errorf("outside transaction") }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`)
	assert.Empty(t, violations)
	violations = analyzeStoreModuleWithRule(t, rule, `
func InTx(context.Context) bool { return true }
func HasTx(context.Context) bool { return true }
func (s *Service) Save(ctx context.Context) error {
	if !InTx(ctx) { return fmt.Errorf("outside transaction") }
	_ = s.repo.UpdateThing(ctx); return s.repo.CreateThing(ctx)
}`)
	assert.Len(t, violations, 1)
}

func TestMultiWriteNoTransactionRule_TransactionGuardAcrossPackage(t *testing.T) {
	root, contexts := writeStoreModule(t, map[string]string{
		"guard/guard.go": `package guard
import ("context"; "errors")
func InTx(context.Context) bool { return true }
func Require(ctx context.Context) error { if !InTx(ctx) { return errOutside }; return nil }
var errOutside = errors.New("outside transaction")
`,
		"sample.go": `package sample
import ("context"; "example.com/store/guard")
` + storeDefinition + `
func (s *Service) guarded(ctx context.Context) error {
	if err := guard.Require(ctx); err != nil { return err }
	return nil
}
func (s *Service) Save(ctx context.Context) error {
	if err := s.guarded(ctx); err != nil { return err }
	_ = s.repo.UpdateThing(ctx)
	return s.repo.CreateThing(ctx)
}
`,
	})
	project, err := core.LoadGoProject(root, contexts, core.GoProjectOptions{ListPackages: rulestest.ListPackages})
	require.NoError(t, err)
	violations, err := NewMultiWriteNoTransactionRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	assert.Empty(t, violations)
}

// Метод интерфейса не становится раннером по реализации, открывающей транзакцию: через
// интерфейс может прийти и другая. Колбэк охраняет свои записи стражем на свой ctx, но
// помощник apply пишет дважды без стража и без раннера вокруг вызова — находка у него.
func TestMultiWriteNoTransactionRule_DerivedRunnerThroughInterface(t *testing.T) {
	root, contexts := writeStoreModule(t, map[string]string{
		"runner/runner.go": `package runner
import "context"
type Ledger interface { Exclusive(context.Context, func(context.Context) error) error }
type Service struct{}
func (s *Service) Exclusive(ctx context.Context, fn func(context.Context) error) error {
	return RunInTransaction(ctx, fn)
}
func RunInTransaction(ctx context.Context, fn func(context.Context) error) error { return fn(ctx) }
`,
		"sample.go": `package sample
import (
	"context"
	"fmt"
	"example.com/store/runner"
)
` + storeDefinition + `
func InTx(context.Context) bool { return true }
func (s *Service) apply(ctx context.Context) error {
	if err := s.repo.UpdateThing(ctx); err != nil { return err }
	return s.repo.CreateThing(ctx)
}
func (s *Service) Save(ctx context.Context, ledger runner.Ledger) error {
	return ledger.Exclusive(ctx, func(ctx context.Context) error {
		if !InTx(ctx) { return fmt.Errorf("outside transaction") }
		return s.apply(ctx)
	})
}
`,
	})
	project, err := core.LoadGoProject(root, contexts, core.GoProjectOptions{ListPackages: rulestest.ListPackages})
	require.NoError(t, err)
	violations, err := NewMultiWriteNoTransactionRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	require.Len(t, violations, 1)
	assert.Equal(t, "apply", violations[0].Context["function"])
}

func TestMultiWriteNoTransactionRule_GuardedHelperThenCallerWrite(t *testing.T) {
	violations := analyzeStoreModule(t, `
func InTx(context.Context) bool { return true }
func (s *Service) requireTx(ctx context.Context) error { if !InTx(ctx) { return fmt.Errorf("outside transaction") }; return nil }
func (s *Service) protectedWrite(ctx context.Context) error {
	if err := s.requireTx(ctx); err != nil { return err }
	return s.repo.UpdateThing(ctx)
}
func (s *Service) Save(ctx context.Context) error {
	if err := s.protectedWrite(ctx); err != nil { return err }
	return s.repo.CreateThing(ctx)
}`)
	assert.Empty(t, violations)
}

// Конфиг умеет исключать находку по имени функции, но только если правило кладёт
// это имя в контекст. Без него `function:` в .glint.yaml молча не срабатывает, и
// осознанно разделённую пару записей приходится глушить по всему файлу.
func TestMultiWriteNoTransactionRule_ReportsFunctionInContext(t *testing.T) {
	violations := analyzeStoreModule(t, `
func (s *Service) Complete(ctx context.Context) error {
	if err := s.repo.UpdateThing(ctx); err != nil {
		return err
	}
	return s.repo.CreateThing(ctx)
}
`)
	require.Len(t, violations, 1)
	require.NotNil(t, violations[0].Context)
	assert.Equal(t, "Complete", violations[0].Context["function"])
}

// Транзакция вокруг записей снимает вопрос.
func TestMultiWriteNoTransactionRule_SilentUnderTransaction(t *testing.T) {
	violations := analyzeStoreModule(t, `
func (s *Service) Complete(ctx context.Context) error {
	return s.repo.RunInTx(ctx, func(ctx context.Context) error {
		if err := s.repo.UpdateThing(ctx); err != nil {
			return err
		}
		return s.repo.CreateThing(ctx)
	})
}
`)
	assert.Empty(t, violations)
}

// Записи разнесены по хелперам — самый частый вид. Метод выглядит коротким,
// а операция всё равно рвётся посередине.
func TestMultiWriteNoTransactionRule_SeesWritesThroughHelpers(t *testing.T) {
	violations := analyzeStoreModule(t, `
func (s *Service) markDone(ctx context.Context) error { return s.repo.UpdateThing(ctx) }
func (s *Service) addEntry(ctx context.Context) error { return s.repo.CreateThing(ctx) }

func (s *Service) Complete(ctx context.Context) error {
	if err := s.markDone(ctx); err != nil {
		return err
	}
	return s.addEntry(ctx)
}
`)
	require.Len(t, violations, 1, "сообщать надо один раз — о функции, где записи встречаются")
	assert.Contains(t, violations[0].Message, "Complete")
}

// Обёртка не обязана лежать в одной функции с записями.
func TestMultiWriteNoTransactionRule_HelperWrappedByCaller(t *testing.T) {
	violations := analyzeStoreModule(t, `
func (s *Service) writes(ctx context.Context) error {
	if err := s.repo.UpdateThing(ctx); err != nil {
		return err
	}
	return s.repo.CreateThing(ctx)
}

func (s *Service) Complete(ctx context.Context) error {
	return s.repo.RunInTx(ctx, func(ctx context.Context) error {
		return s.writes(ctx)
	})
}
`)
	assert.Empty(t, violations)
}

// Хелпер, достижимый и из транзакции, и напрямую, транзакцией не покрыт: голый
// вызов исполняет обе записи без неё. Исключение — только для функций, достижимых
// ТОЛЬКО из транзакции.
func TestMultiWriteNoTransactionRule_HelperAlsoCalledOutsideTransaction(t *testing.T) {
	violations := analyzeStoreModule(t, `
func (s *Service) writePair(ctx context.Context) error {
	if err := s.repo.UpdateThing(ctx); err != nil {
		return err
	}
	return s.repo.CreateThing(ctx)
}

func (s *Service) Complete(ctx context.Context) error {
	return s.repo.RunInTx(ctx, func(ctx context.Context) error {
		return s.writePair(ctx)
	})
}

func (s *Service) Fast(ctx context.Context) error {
	return s.writePair(ctx)
}
`)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "writePair")
}

// Ветка с return исключает то, что идёт после неё: выполняется ровно одна запись.
func TestMultiWriteNoTransactionRule_ExclusiveBranches(t *testing.T) {
	violations := analyzeStoreModule(t, `
func (s *Service) Save(ctx context.Context, exists bool) error {
	if exists {
		return s.repo.UpdateThing(ctx)
	}
	return s.repo.CreateThing(ctx)
}
`)
	assert.Empty(t, violations)
}

// Разные плечи одного if тоже исключают друг друга.
func TestMultiWriteNoTransactionRule_ExclusiveIfElse(t *testing.T) {
	violations := analyzeStoreModule(t, `
func (s *Service) Save(ctx context.Context, exists bool) error {
	if exists {
		return s.repo.UpdateThing(ctx)
	} else {
		return s.repo.CreateThing(ctx)
	}
}
`)
	assert.Empty(t, violations)
}

// Чтение рядом с записью — не повод для находки.
func TestMultiWriteNoTransactionRule_ReadsAreNotWrites(t *testing.T) {
	violations := analyzeStoreModule(t, `
func (s *Service) Load(ctx context.Context) error {
	if err := s.repo.GetThing(ctx); err != nil {
		return err
	}
	return s.repo.CreateThing(ctx)
}
`)
	assert.Empty(t, violations)
}

// Запись в фоновой горутине — отдельная единица работы: она переживает возврат из
// функции и в её транзакцию попасть не может даже теоретически.
func TestMultiWriteNoTransactionRule_GoroutineWriteIsSeparateUnit(t *testing.T) {
	violations := analyzeStoreModule(t, `
func (s *Service) refreshAsync(ctx context.Context) {
	go func() {
		_ = s.repo.UpdateThing(ctx)
	}()
}

func (s *Service) Save(ctx context.Context) error {
	if err := s.repo.CreateThing(ctx); err != nil {
		return err
	}
	s.refreshAsync(ctx)
	return nil
}
`)
	assert.Empty(t, violations)
}

// Повтор той же записи — ретрай, а не две операции.
func TestMultiWriteNoTransactionRule_RetryIsOneWrite(t *testing.T) {
	violations := analyzeStoreModule(t, `
func (s *Service) Save(ctx context.Context) error {
	if err := s.repo.CreateThing(ctx); err != nil {
		return s.repo.CreateThing(ctx)
	}
	return nil
}
`)
	assert.Empty(t, violations)
}

// Делегирующая обёртка не считается второй записью поверх той же самой.
func TestMultiWriteNoTransactionRule_DelegationIsOneWrite(t *testing.T) {
	violations := analyzeStoreModule(t, `
func (r *Repo) CreateThingWithDefaults(ctx context.Context) error { return r.CreateThing(ctx) }

func (s *Service) Save(ctx context.Context) error {
	return s.repo.CreateThingWithDefaults(ctx)
}
`)
	assert.Empty(t, violations)
}

// A setting left out of a later configuration returns to its default.
func TestMultiWriteNoTransactionRule_ConfigureResetsOmittedSettings(t *testing.T) {
	rule := NewMultiWriteNoTransactionRule()

	require.NoError(t, rule.Configure(map[string]any{
		"store_types":           "(?i)ledger$",
		"transaction_functions": []any{"Atomically"},
		"transaction_guards":    []any{"HasTx"},
		"independent_calls":     []any{"Go"},
	}))
	require.NoError(t, rule.Configure(map[string]any{}))

	assert.True(t, rule.storeType.MatchString("OrderRepository"))
	assert.False(t, rule.storeType.MatchString("Ledger"))
	assert.True(t, rule.txRunners["RunInTx"])
	assert.False(t, rule.txRunners["Atomically"])
	assert.True(t, rule.txGuards["InTx"])
	assert.False(t, rule.txGuards["HasTx"])
	assert.Empty(t, rule.independent)
}

func TestMultiWriteNoTransactionRule_ConfigureRejectsBadSettings(t *testing.T) {
	rule := NewMultiWriteNoTransactionRule()

	require.Error(t, rule.Configure(map[string]any{"store_types": 42}))
	require.Error(t, rule.Configure(map[string]any{"store_types": "("}))
	require.Error(t, rule.Configure(map[string]any{"transaction_functions": "RunInTx"}))
	require.Error(t, rule.Configure(map[string]any{"transaction_functions": []any{" "}}))
	require.NoError(t, rule.Configure(map[string]any{"transaction_functions": []any{"Atomically"}}))
	require.Error(t, rule.Configure(map[string]any{"transaction_guards": "HasTx"}))
	require.Error(t, rule.Configure(map[string]any{"transaction_guards": []any{" "}}))
	require.NoError(t, rule.Configure(map[string]any{"transaction_guards": []any{"HasTx"}}))

	require.Error(t, rule.Configure(map[string]any{"independent_calls": "Go"}))
	require.Error(t, rule.Configure(map[string]any{"independent_calls": []any{7}}))
	require.Error(t, rule.Configure(map[string]any{"independent_calls": []any{" "}}))
	require.NoError(t, rule.Configure(map[string]any{"independent_calls": []any{"Go"}}))
}

// Запускалка фоновой задачи и телеметрия объявляются в конфиге: их записи принадлежат
// другой единице работы и в транзакцию вызывающего попасть не могут.
func TestMultiWriteNoTransactionRule_IndependentCallsAreNotCounted(t *testing.T) {
	rule := NewMultiWriteNoTransactionRule()
	require.NoError(t, rule.Configure(map[string]any{"independent_calls": []any{"Spawn"}}))

	// Горутина спрятана в пуле, тела которого правило не видит.
	source := `
type pool interface{ Submit(fn func()) }

var workers pool

func Spawn(fn func()) { workers.Submit(fn) }

func (s *Service) refresh(ctx context.Context) { _ = s.repo.UpdateThing(ctx) }

func (s *Service) Save(ctx context.Context) error {
	if err := s.repo.CreateThing(ctx); err != nil {
		return err
	}
	Spawn(func() { s.refresh(ctx) })
	return nil
}
`
	assert.Empty(t, analyzeStoreModuleWithRule(t, rule, source))
	// Без настройки та же запускалка неотличима от обычного вызова.
	assert.Len(t, analyzeStoreModule(t, source), 1)
}

// Переопределённое имя раннера транзакций признаётся вместо встроенного списка.
func TestMultiWriteNoTransactionRule_ConfiguredRunnerIsHonoured(t *testing.T) {
	rule := NewMultiWriteNoTransactionRule()
	require.NoError(t, rule.Configure(map[string]any{"transaction_functions": []any{"RunInTx"}}))

	violations := analyzeStoreModuleWithRule(t, rule, `
func (s *Service) Complete(ctx context.Context) error {
	return s.repo.RunInTx(ctx, func(ctx context.Context) error {
		if err := s.repo.UpdateThing(ctx); err != nil {
			return err
		}
		return s.repo.CreateThing(ctx)
	})
}
`)
	assert.Empty(t, violations)
}

func storeSource(body string) string {
	return "package sample\n\nimport (\"context\"; \"fmt\")\nvar _ = fmt.Sprintf\n" + storeDefinition + body
}

func storeSourceImports(imports, body string) string {
	return "package sample\n\nimport (\n\t\"context\"\n\t" + imports + "\n)\n" + storeDefinition + body
}

// storeCases runs the rule over the sources of many cases in one load. A
// test of what the implementations of an interface do loads its cases apart:
// the rule looks for them in the whole module.
func storeCases(t *testing.T, sources map[string]string) map[string][]*core.Violation {
	t.Helper()
	cases := map[string]map[string]string{}
	for name, source := range sources {
		cases[name] = map[string]string{"sample.go": source}
	}
	return rulestest.RunRuleOnCases(t, NewMultiWriteNoTransactionRule(), nil, cases)
}

func analyzeStoreModule(t *testing.T, body string) []*core.Violation {
	t.Helper()
	return analyzeStoreModuleWithRule(t, NewMultiWriteNoTransactionRule(), body)
}

func analyzeStoreModuleWithRule(t *testing.T, rule *MultiWriteNoTransactionRule, body string) []*core.Violation {
	t.Helper()
	root, contexts := writeStoreModule(t, map[string]string{"sample.go": storeSource(body)})

	project, err := core.LoadGoProject(root, contexts, core.GoProjectOptions{ListPackages: rulestest.ListPackages})
	require.NoError(t, err)

	violations, err := rule.AnalyzeGoProject(project)
	require.NoError(t, err)
	sort.Slice(violations, func(i, j int) bool { return violations[i].Line < violations[j].Line })
	return violations
}

func writeStoreModule(t *testing.T, files map[string]string) (string, []*core.FileContext) {
	t.Helper()
	root := t.TempDir()
	all := map[string]string{"go.mod": "module example.com/store\n\ngo 1.24\n"}
	maps.Copy(all, files)
	for name, content := range all {
		path := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0644))
	}

	var contexts []*core.FileContext
	for name, content := range all {
		if !strings.HasSuffix(name, ".go") {
			continue
		}
		ctx, err := core.NewFileContextChecked(filepath.Join(root, name), root, []byte(content), core.DefaultConfig())
		require.NoError(t, err)
		contexts = append(contexts, ctx)
	}
	return root, contexts
}

// Настройка самого репозитория не является записью: она идёт без контекста и ничего
// не сохраняет.
func TestMultiWriteNoTransactionRule_SetterWithoutContextIsNotWrite(t *testing.T) {
	violations := analyzeStoreModule(t, `
func (s *Service) Boot(ctx context.Context) error {
	s.repo.SetEnvironment("production")
	return s.repo.CreateThing(ctx)
}
`)
	assert.Empty(t, violations)
}

// Writes are paired along control-flow paths: what matters is whether both
// can run in one pass, not how the arms of the enclosing branches look.
func TestMultiWriteNoTransactionRule_PathSensitivity(t *testing.T) {
	tests := []struct {
		name   string
		source string
		want   int
	}{
		{
			// The first write is unconditional; the returning arm adds the second.
			name: "write before a returning arm that writes",
			source: `
func (s *Service) Pay(ctx context.Context, x bool) error {
	if err := s.repo.UpdateThing(ctx); err != nil {
		return err
	}
	if x {
		_ = s.repo.CreateThing(ctx)
		return nil
	}
	return nil
}
`,
			want: 1,
		},
		{
			// break leaves the loop, not the function: the write after the loop runs.
			name: "break out of a loop that wrote",
			source: `
func (s *Service) Brk(ctx context.Context, ids []string) error {
	for _, id := range ids {
		if id == "x" {
			_ = s.repo.UpdateThing(ctx)
			break
		}
	}
	return s.repo.CreateThing(ctx)
}
`,
			want: 1,
		},
		{
			name: "labeled break out of an infinite loop",
			source: `
func (s *Service) Loop(ctx context.Context, ch chan int) error {
outer:
	for {
		select {
		case <-ch:
			_ = s.repo.UpdateThing(ctx)
			break outer
		}
	}
	return s.repo.CreateThing(ctx)
}
`,
			want: 1,
		},
		{
			// Only one select clause runs.
			name: "writes in different select clauses",
			source: `
func (s *Service) Sel(ctx context.Context, a, b chan int) {
	select {
	case <-a:
		_ = s.repo.UpdateThing(ctx)
	case <-b:
		_ = s.repo.CreateThing(ctx)
	}
}
`,
			want: 0,
		},
		{
			name: "writes in different arms of a closure",
			source: `
func (s *Service) Pick(ctx context.Context, x bool) func() {
	return func() {
		if x {
			_ = s.repo.UpdateThing(ctx)
			return
		}
		_ = s.repo.CreateThing(ctx)
	}
}
`,
			want: 0,
		},
		{
			// The helper writes one thing or the other; the caller wrote before.
			name: "helper with exclusive writes after a caller write",
			source: `
func (s *Service) either(ctx context.Context, x bool) error {
	if x {
		return s.repo.UpdateThing(ctx)
	}
	return s.repo.DeleteThing(ctx)
}

func (s *Service) Run(ctx context.Context, x bool) error {
	if err := s.repo.CreateThing(ctx); err != nil {
		return err
	}
	return s.either(ctx, x)
}
`,
			want: 1,
		},
		{
			// Each exit of the helper leaves one write; the caller adds none.
			name: "helper with exclusive writes alone",
			source: `
func (s *Service) either(ctx context.Context, x bool) error {
	if x {
		return s.repo.UpdateThing(ctx)
	}
	return s.repo.DeleteThing(ctx)
}

func (s *Service) Run(ctx context.Context, x bool) error {
	return s.either(ctx, x)
}
`,
			want: 0,
		},
		{
			name: "log.Fatal ends the path of the first write",
			source: `
func (s *Service) Stop(ctx context.Context, x bool) error {
	if x {
		_ = s.repo.UpdateThing(ctx)
		log.Fatal("stop")
	}
	return s.repo.CreateThing(ctx)
}
`,
			want: 0,
		},
	}
	sources := map[string]string{}
	for _, tt := range tests {
		imports := ""
		if strings.Contains(tt.source, "log.") {
			imports = `"log"`
		}
		sources[tt.name] = storeSourceImports(imports, tt.source)
	}
	require.Len(t, sources, len(tests), "every case has a name of its own")
	found := storeCases(t, sources)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Len(t, found[tt.name], tt.want)
		})
	}
}

// A chain of helpers that each call the next from both arms of an if used to
// be re-expanded for every path: depth 16 cost 18 s, depth 18 almost three
// minutes. Every function is summarised once.
func TestMultiWriteNoTransactionRule_DeepHelperChainIsLinear(t *testing.T) {
	const depth = 40
	var source strings.Builder
	fmt.Fprintf(&source, "func (s *Service) f%d(ctx context.Context) { _ = s.repo.UpdateThing(ctx) }\n", depth)
	for i := depth - 1; i >= 0; i-- {
		fmt.Fprintf(&source, "func (s *Service) f%d(ctx context.Context, b bool) {\n\tif b {\n\t\ts.f%d(ctx%s)\n\t} else {\n\t\ts.f%d(ctx%s)\n\t}\n}\n",
			i, i+1, chainArg(i+1, depth), i+1, chainArg(i+1, depth))
	}
	source.WriteString("func (s *Service) Top(ctx context.Context) error {\n\ts.f0(ctx, true)\n\treturn s.repo.CreateThing(ctx)\n}\n")

	done := make(chan []*core.Violation, 1)
	go func() { done <- analyzeStoreModule(t, source.String()) }()
	select {
	case violations := <-done:
		require.Len(t, violations, 1)
		assert.Contains(t, violations[0].Message, "Top")
		assert.Contains(t, violations[0].Message, "f0 → f1")
	case <-time.After(20 * time.Second):
		t.Fatal("the helper chain is expanded per path instead of once per function")
	}
}

func chainArg(i, depth int) string {
	if i == depth {
		return ""
	}
	return ", b"
}

func analyzeStoreModuleImports(t *testing.T, rule *MultiWriteNoTransactionRule, imports, body string) []*core.Violation {
	t.Helper()
	root, contexts := writeStoreModule(t, map[string]string{"sample.go": storeSourceImports(imports, body)})
	project, err := core.LoadGoProject(root, contexts, core.GoProjectOptions{ListPackages: rulestest.ListPackages})
	require.NoError(t, err)
	violations, err := rule.AnalyzeGoProject(project)
	require.NoError(t, err)
	return violations
}

// A write that failed did not happen, and a write made while handling a
// failure records that failure: a transaction around it would roll the record
// back exactly when it is needed. Neither pairs with the writes before it. A
// helper that writes and then reports an error is left behind by a caller
// that returns on that error, so its write never meets the caller's next one.
func TestMultiWriteNoTransactionRule_FailurePaths(t *testing.T) {
	const recorder = `
var errExpired = errors.New("expired")

var _ = fmt.Sprint

type failureLog struct{ repo *Repo }

func (f *failureLog) record(ctx context.Context, cause error) {
	_ = f.repo.DeleteThing(ctx)
}
`
	tests := []struct {
		name   string
		source string
		want   int
	}{
		{
			name: "failed write recorded in its error branch",
			source: `
func (s *Service) Submit(ctx context.Context, log *failureLog) error {
	if err := s.repo.UpdateThing(ctx); err != nil {
		log.record(ctx, err)
		return fmt.Errorf("submit: %w", err)
	}
	return nil
}
`,
			want: 0,
		},
		{
			name: "failed write through a helper recorded in the error branch",
			source: `
func (s *Service) persist(ctx context.Context) error {
	return s.repo.UpdateThing(ctx)
}

func (s *Service) Submit(ctx context.Context, log *failureLog) error {
	if err := s.persist(ctx); err != nil {
		log.record(ctx, err)
		return err
	}
	return nil
}
`,
			want: 0,
		},
		{
			name: "failure of a later step recorded after an earlier write",
			source: `
func check(x bool) error {
	if x {
		return errExpired
	}
	return nil
}

func (s *Service) Quote(ctx context.Context, log *failureLog, x bool) error {
	if err := s.repo.UpdateThing(ctx); err != nil {
		return err
	}
	if err := check(x); err != nil {
		log.record(ctx, err)
		return err
	}
	return nil
}
`,
			want: 0,
		},
		{
			name: "helper writes and then reports an error the caller returns on",
			source: `
func (s *Service) validate(ctx context.Context, overdue bool) (string, error) {
	if overdue {
		if err := s.repo.UpdateThing(ctx); err != nil {
			return "", fmt.Errorf("expire: %w", err)
		}
		return "", errExpired
	}
	return "code", nil
}

func (s *Service) Claim(ctx context.Context, overdue bool) error {
	code, err := s.validate(ctx, overdue)
	if err != nil {
		return fmt.Errorf("validate: %w", err)
	}
	_ = code
	return s.repo.CreateThing(ctx)
}
`,
			want: 0,
		},
		{
			name: "helper records its failure and wraps the error, caller returns on it",
			source: `
func lookup(x bool) (int, error) {
	if x {
		return 0, errExpired
	}
	return 1, nil
}

func (s *Service) compute(ctx context.Context, log *failureLog, x bool) (int, error) {
	rate, err := lookup(x)
	if err != nil {
		log.record(ctx, err)
		return 0, fmt.Errorf("lookup: %w", err)
	}
	return rate, nil
}

func (s *Service) Edit(ctx context.Context, log *failureLog, x bool) error {
	rate, err := s.compute(ctx, log, x)
	if err != nil {
		return err
	}
	_ = rate
	return s.repo.CreateThing(ctx)
}
`,
			want: 0,
		},
		{
			name: "second write whose failure is checked still pairs with the first",
			source: `
func (s *Service) Move(ctx context.Context) error {
	if err := s.repo.UpdateThing(ctx); err != nil {
		return err
	}
	if err := s.repo.CreateThing(ctx); err != nil {
		return err
	}
	return nil
}
`,
			want: 1,
		},
		{
			name: "helper that writes and succeeds pairs with the caller's write",
			source: `
func (s *Service) prepare(ctx context.Context) (string, error) {
	if err := s.repo.UpdateThing(ctx); err != nil {
		return "", err
	}
	return "code", nil
}

func (s *Service) Claim(ctx context.Context) error {
	code, err := s.prepare(ctx)
	if err != nil {
		return err
	}
	_ = code
	return s.repo.CreateThing(ctx)
}
`,
			want: 1,
		},
		{
			name: "error ignored after a helper that wrote",
			source: `
func (s *Service) validate(ctx context.Context) error {
	if err := s.repo.UpdateThing(ctx); err != nil {
		return err
	}
	return errExpired
}

func (s *Service) Claim(ctx context.Context) error {
	_ = s.validate(ctx)
	return s.repo.CreateThing(ctx)
}
`,
			want: 1,
		},
		{
			name: "error branch that carries on writes on the main path",
			source: `
func (s *Service) Sync(ctx context.Context) error {
	if err := s.repo.UpdateThing(ctx); err != nil {
		_ = s.repo.DeleteThing(ctx)
	}
	return s.repo.CreateThing(ctx)
}
`,
			want: 1,
		},
	}
	sources := map[string]string{}
	for _, tt := range tests {
		sources[tt.name] = storeSourceImports("\"errors\"\n\t\"fmt\"", recorder+tt.source)
	}
	require.Len(t, sources, len(tests), "every case has a name of its own")
	found := storeCases(t, sources)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Len(t, found[tt.name], tt.want)
		})
	}
}

// Проектный раннер транзакции, построенный поверх другого: функция открывает
// транзакцию (BeginTx) и вызывает переданный колбэк, а обёртка над ней передаёт
// свой колбэк внутрь. Обе — раннеры; хелпер, достижимый только из их колбэков,
// пишет уже атомарно.
func TestMultiWriteNoTransactionRule_DerivedRunnersCoverHelpers(t *testing.T) {
	violations := analyzeStoreModuleImports(t, NewMultiWriteNoTransactionRule(), `"database/sql"`, `
type LedgerRepo struct{ db *sql.DB }

func (r *LedgerRepo) CreateEntry(ctx context.Context) error   { return nil }
func (r *LedgerRepo) CreatePosting(ctx context.Context) error { return nil }

func runInDBTx(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return tx.Rollback()
	}
	return tx.Commit()
}

func withLedger(ctx context.Context, repo *LedgerRepo, fn func(*LedgerRepo) error) error {
	return runInDBTx(ctx, repo.db, func(tx *sql.Tx) error {
		return fn(&LedgerRepo{})
	})
}

func (s *Service) record(ctx context.Context, repo *LedgerRepo) error {
	if err := repo.CreateEntry(ctx); err != nil {
		return err
	}
	return repo.CreatePosting(ctx)
}

func (s *Service) Subscribe(ctx context.Context, repo *LedgerRepo) error {
	return withLedger(ctx, repo, func(r *LedgerRepo) error {
		return s.record(ctx, r)
	})
}

func (s *Service) recordBare(ctx context.Context, repo *LedgerRepo) error {
	if err := repo.CreateEntry(ctx); err != nil {
		return err
	}
	return repo.CreatePosting(ctx)
}

func (s *Service) Direct(ctx context.Context, repo *LedgerRepo) error {
	return s.recordBare(ctx, repo)
}
`)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "recordBare")
}

// Ветки, каждая из которых пишет и возвращает, взаимоисключающие: за проход
// выполняется одна запись.
func TestMultiWriteNoTransactionRule_ExclusiveReturningBranches(t *testing.T) {
	violations := analyzeStoreModule(t, `
func (s *Service) Settle(ctx context.Context, a, b bool) error {
	if a {
		if err := s.repo.UpdateThing(ctx); err != nil {
			return err
		}
		return nil
	}
	if b {
		if err := s.repo.CreateThing(ctx); err != nil {
			return err
		}
		return nil
	}
	return nil
}
`)
	assert.Empty(t, violations)
}

// Цепочка правил-обработчиков: каждый пишет только когда берёт объект на себя и
// тогда возвращает handled=true, а вызывающий на handled уходит. Записи двух
// обработчиков в один проход не попадают.
func TestMultiWriteNoTransactionRule_HandledFlagEndsTheChain(t *testing.T) {
	violations := analyzeStoreModule(t, `
func (s *Service) settleA(ctx context.Context, a bool) (string, bool, error) {
	if !a {
		return "", false, nil
	}
	if err := s.repo.UpdateThing(ctx); err != nil {
		return "", true, err
	}
	return "a", true, nil
}

func (s *Service) settleB(ctx context.Context, b bool) (bool, error) {
	if b {
		return true, s.repo.CreateThing(ctx)
	}
	return false, nil
}

func (s *Service) Settle(ctx context.Context, a, b bool) (string, bool, error) {
	if rule, handled, err := s.settleA(ctx, a); handled || err != nil {
		return rule, handled, err
	}
	handled, err := s.settleB(ctx, b)
	if err != nil {
		return "", true, err
	}
	if handled {
		return "b", true, nil
	}
	return "", false, s.repo.DeleteThing(ctx)
}
`)
	assert.Empty(t, violations)
}

// Флаг, который обработчик возвращает и после записи, и без неё, ничего не
// разделяет: записи двух обработчиков складываются.
func TestMultiWriteNoTransactionRule_FlagNotTiedToWriteStillReported(t *testing.T) {
	violations := analyzeStoreModule(t, `
func (s *Service) stepA(ctx context.Context, a bool) (bool, error) {
	if a {
		if err := s.repo.UpdateThing(ctx); err != nil {
			return true, err
		}
	}
	return a, nil
}

func (s *Service) Run(ctx context.Context, a bool) error {
	if done, err := s.stepA(ctx, a); done && err != nil {
		return err
	}
	return s.repo.CreateThing(ctx)
}
`)
	require.Len(t, violations, 1)
}

// Замыкание, которое вызываемая функция только сохраняет (в поле структуры, в
// возвращаемое значение) или запускает в своей горутине, здесь не выполняется: его
// запустит планировщик через часы, и с записями вызывающего у него нет общей операции.
// Реальный случай: задача по расписанию собиралась при старте сервера, а её запись
// склеивалась с записью при остановке процесса.
func TestMultiWriteNoTransactionRule_StoredClosureIsSeparateUnit(t *testing.T) {
	const scheduler = `
type Scheduler struct{ Run func(context.Context) error }

func (s *Scheduler) Start(ctx context.Context) { _ = s.Run(ctx) }

func newScheduler(name string, run func(context.Context) error) *Scheduler {
	return &Scheduler{Run: run}
}
`
	cases := map[string]string{
		"constructor stores the closure": `
func (s *Service) setup() *Scheduler {
	return newScheduler("announce", func(ctx context.Context) error { return s.repo.UpdateThing(ctx) })
}

func (s *Service) Serve(ctx context.Context) error {
	sched := s.setup()
	go sched.Start(ctx)
	return s.repo.CreateThing(ctx)
}
`,
		"closure in a composite literal": `
func (s *Service) Serve(ctx context.Context) error {
	sched := &Scheduler{Run: func(ctx context.Context) error { return s.repo.UpdateThing(ctx) }}
	go sched.Start(ctx)
	return s.repo.CreateThing(ctx)
}
`,
		"spawner runs the closure in its goroutine": `
func spawn(name string, fn func()) {
	go func() {
		defer func() { _ = recover() }()
		fn()
	}()
}

func (s *Service) Serve(ctx context.Context) error {
	spawn("refresh", func() { _ = s.repo.UpdateThing(ctx) })
	return s.repo.CreateThing(ctx)
}
`,
	}
	for name, source := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Empty(t, analyzeStoreModule(t, scheduler+source))
		})
	}
}

// Хелпер, который вызывает переданное замыкание сам, выполняет его записи в том же
// проходе — пара остаётся находкой.
func TestMultiWriteNoTransactionRule_ClosureCalledByHelperStillReported(t *testing.T) {
	cases := map[string]string{
		"direct call": `
func each(fn func() error) error { return fn() }

func (s *Service) Save(ctx context.Context) error {
	if err := each(func() error { return s.repo.UpdateThing(ctx) }); err != nil {
		return err
	}
	return s.repo.CreateThing(ctx)
}
`,
		"call through a local": `
func each(fn func() error) error {
	run := fn
	return run()
}

func (s *Service) Save(ctx context.Context) error {
	if err := each(func() error { return s.repo.UpdateThing(ctx) }); err != nil {
		return err
	}
	return s.repo.CreateThing(ctx)
}
`,
		"argument of a goroutine evaluated now": `
func consume(err error) {}

func each(fn func() error) {
	go consume(fn())
}

func (s *Service) Save(ctx context.Context) error {
	each(func() error { return s.repo.UpdateThing(ctx) })
	return s.repo.CreateThing(ctx)
}
`,
	}
	for name, source := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Len(t, analyzeStoreModule(t, source), 1)
		})
	}
}

// A SELECT in a store method named after a write does not make it a read:
// whatever is handed the context and is not shown to read may write.
func TestMultiWriteNoTransactionRule_SelectThenWrite(t *testing.T) {
	const imports = "\"database/sql\"\n\t\"fmt\"\n\t\"log/slog\"\n\t\"sync\"\n\t\"time\""
	const store = `
type Pool struct{ *sql.DB }

func (p *Pool) CopyFrom(ctx context.Context, table string, rows []any) (int64, error) { return 0, nil }
func (p *Pool) NamedExecContext(ctx context.Context, q string, arg any) (sql.Result, error) { return nil, nil }

var insertItem = fmt.Sprintf("INSERT INTO %%s DEFAULT VALUES RETURNING id", "items")

type OrderRepo struct {
	db     *Pool
	low    *store
	log    *auditLog
	events publisher
	clock  func(ctx context.Context) time.Time
	hook   func(ctx context.Context) error
	stmt   *sql.Stmt
	insert string
	reader querier
	once   sync.Once
	seen   sync.Map
}

var queries = map[string]string{"insert": "INSERT INTO items DEFAULT VALUES RETURNING id"}

type querier interface {
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
}

type publisher interface {
	Append(ctx context.Context) error
	Publish(name string) error
}

type store struct{ db *sql.DB }

func (s *store) addItem(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO items DEFAULT VALUES")
	return err
}

type auditLog struct{ db *sql.DB }

func (s *auditLog) Append(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO audit DEFAULT VALUES")
	return err
}

func appendOutbox(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, "INSERT INTO outbox DEFAULT VALUES")
	return err
}

func (r *OrderRepo) logChange(ctx context.Context, n int) error { return appendOutbox(ctx, r.db.DB) }
func (r *OrderRepo) Log(ctx context.Context, n int) error       { return appendOutbox(ctx, r.db.DB) }
func (r *OrderRepo) seed()                                       {}

func (s *store) GetOrAdd(ctx context.Context) error { return s.addItem(ctx) }

func total(ctx context.Context, db *sql.DB) error {
	var n int
	return db.QueryRowContext(ctx, "SELECT sum(n) FROM items").Scan(&n)
}

func (r *OrderRepo) CreateOrder(ctx context.Context) error {
	_, err := r.db.ExecContext(ctx, "INSERT INTO orders DEFAULT VALUES")
	return err
}

func (r *OrderRepo) CreateItems(ctx context.Context, rows []any) error {
	var n int
	if err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM items").Scan(&n); err != nil {
		return err
	}
	%s
}

func Save(ctx context.Context, repo *OrderRepo, rows []any) error {
	if err := repo.CreateOrder(ctx); err != nil {
		return err
	}
	return repo.CreateItems(ctx, rows)
}

var _ = slog.InfoContext
`
	tests := []struct {
		name, rest string
		want       int
	}{
		{"INSERT text", `_, err := r.db.ExecContext(ctx, "INSERT INTO items DEFAULT VALUES"); return err`, 1},
		{"bulk copy", `_, err := r.db.CopyFrom(ctx, "items", rows); return err`, 1},
		{"package function", `return appendOutbox(ctx, r.db.DB)`, 1},
		{"read by name that writes", `return r.low.GetOrAdd(ctx)`, 1},
		{"method named after what it logs", `return r.logChange(ctx, n)`, 1},
		{"own method named log", `return r.Log(ctx, n)`, 1},
		{"method handed to a library", `r.once.Do(r.seed); return nil`, 1},
		{"library call that reads or stores", `r.seen.LoadOrStore("n", n); return nil`, 1},
		{"SELECT into a table", `_, err := r.db.QueryContext(ctx, "SELECT * INTO items_copy FROM items"); return err`, 1},
		{"query kept in a map", `return r.db.QueryRowContext(ctx, queries["insert"]).Scan(&n)`, 1},
		{"query kept in a field", `return r.db.QueryRowContext(ctx, r.insert).Scan(&n)`, 1},
		{"query kept in a field, no context", `return r.db.QueryRow(r.insert).Scan(&n)`, 1},
		{"query put in a variable", `q := "SELECT 1"; if n > 0 { q = r.insert }; return r.db.QueryRowContext(ctx, q).Scan(&n)`, 1},
		{"prepared statement", `return r.stmt.QueryRowContext(ctx, 1).Scan(&n)`, 1},
		{"interface of the project, no context", `return r.events.Publish("items")`, 1},
		{"package function, even one that reads", `return total(ctx, r.db.DB)`, 1},
		{"type not named a store", `return r.log.Append(ctx)`, 1},
		{"type named store", `return r.low.addItem(ctx)`, 1},
		{"named exec of a variable", `_, err := r.db.NamedExecContext(ctx, insertItem, rows); return err`, 1},
		{"query of a variable", `return r.db.QueryRowContext(ctx, insertItem).Scan(&n)`, 1},
		{"interface of the project", `return r.events.Append(ctx)`, 1},
		{"function value", `return r.hook(ctx)`, 1},
		{"nothing more", `return nil`, 0},
		{"log and a deadline", `ctx, cancel := context.WithTimeout(ctx, time.Second); defer cancel(); slog.InfoContext(ctx, "items", "n", n); return ctx.Err()`, 0},
		{"another SELECT in a variable", `const table = "items"; q := "SELECT max(n) FROM " + table; return r.db.QueryRowContext(ctx, q).Scan(&n)`, 0},
		{"interface that runs a SELECT", `return r.reader.QueryRowContext(ctx, "SELECT 1").Scan(&n)`, 0},
		{"error of the read", `if n < 0 { return fmt.Errorf("items: %%d %%s", n, ctx.Err().Error()) }; return nil`, 0},
		{"read in a transaction", `tx, err := r.db.BeginTx(ctx, nil); if err != nil { return err }; defer tx.Rollback(); return tx.QueryRowContext(ctx, "SELECT 1").Scan(&n)`, 0},
	}
	sources := map[string]string{}
	for _, tt := range tests {
		sources[tt.name] = storeSourceImports(imports, fmt.Sprintf(store, tt.rest))
	}
	require.Len(t, sources, len(tests), "every case has a name of its own")
	found := storeCases(t, sources)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Len(t, found[tt.name], tt.want)
		})
	}
}

// A type implements an interface with the methods of a type it embeds as
// well. One that embeds the interface itself answers with another
// implementation.
func TestMultiWriteNoTransactionRule_EmbeddedImplementation(t *testing.T) {
	const store = `
type baseRepo struct{ db *sql.DB }

func (r *baseRepo) CreateKey(ctx context.Context) error {
	%s
}

type SQLRepo struct{ *baseRepo }

func (r *SQLRepo) CreateOrder(ctx context.Context) error {
	_, err := r.db.ExecContext(ctx, "INSERT INTO orders DEFAULT VALUES")
	return err
}

type DryRepo struct{ db *sql.DB }

func (r *DryRepo) CreateKey(ctx context.Context) error {
	var n int
	return r.db.QueryRowContext(ctx, "SELECT count(*) FROM keys").Scan(&n)
}
func (r *DryRepo) CreateOrder(ctx context.Context) error { return nil }

type tracedRepo struct{ orderRepo }

type orderRepo interface {
	CreateKey(ctx context.Context) error
	CreateOrder(ctx context.Context) error
}

func Save(ctx context.Context, repo orderRepo) error {
	if err := repo.CreateKey(ctx); err != nil {
		return err
	}
	return repo.CreateOrder(ctx)
}
`
	for name, tt := range map[string]struct {
		body string
		want int
	}{
		"the embedded type writes": {`_, err := r.db.ExecContext(ctx, "INSERT INTO keys DEFAULT VALUES"); return err`, 1},
		"the embedded type reads":  {`var n int; return r.db.QueryRowContext(ctx, "SELECT 1 FROM keys").Scan(&n)`, 0},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Len(t, analyzeStoreModuleImports(t, NewMultiWriteNoTransactionRule(), `"database/sql"`, fmt.Sprintf(store, tt.body)), tt.want)
		})
	}
}

// The Log of a logger a store embeds, and one that answers nothing, print; a Log
// of the store that returns an error may keep its log in the database.
func TestMultiWriteNoTransactionRule_LogOfStore(t *testing.T) {
	const store = `
type journal struct{}

func (j *journal) Log(msg string) error { slog.Info(msg); return nil }

type OrderRepo struct {
	*journal
	db *sql.DB
}

%s

func (r *OrderRepo) CreateKey(ctx context.Context) error {
	var n int
	if err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM keys").Scan(&n); err != nil {
		return err
	}
	r.Log("counted")
	return nil
}

func (r *OrderRepo) CreateOrder(ctx context.Context) error {
	_, err := r.db.ExecContext(ctx, "INSERT INTO orders DEFAULT VALUES")
	return err
}

func Save(ctx context.Context, r *OrderRepo) error {
	if err := r.CreateKey(ctx); err != nil {
		return err
	}
	return r.CreateOrder(ctx)
}
`
	for name, tt := range map[string]struct {
		own  string
		want int
	}{
		"embedded logger":     {"", 0},
		"own, prints":         {`func (r *OrderRepo) Log(msg string) { slog.Info(msg) }`, 0},
		"own, returns errors": {`func (r *OrderRepo) Log(msg string) error { _, err := r.db.Exec("INSERT INTO log VALUES ($1)", msg); return err }`, 1},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Len(t, analyzeStoreModuleImports(t, NewMultiWriteNoTransactionRule(), "\"database/sql\"\n\t\"log/slog\"", fmt.Sprintf(store, tt.own)), tt.want)
		})
	}
}

// A store method named after a write that only runs a SELECT writes nothing.
// Its body answers for it, be it called on the store or through an interface
// every implementation of which only reads.
func TestMultiWriteNoTransactionRule_ReadNamedAsWrite(t *testing.T) {
	const imports = "\"database/sql\"\n\t\"fmt\""
	const store = `
var _ = fmt.Sprint

type OrderRepo struct{ db *sql.DB }

func (r *OrderRepo) CreateKeyWasDeleted(ctx context.Context, key string) (bool, error) {
	var ok bool
	err := r.db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM deleted_keys WHERE key = $1)", key).Scan(&ok)
	return ok, err
}

func (r *OrderRepo) CreateOrder(ctx context.Context) error {
	_, err := r.db.ExecContext(ctx, "INSERT INTO orders DEFAULT VALUES")
	return err
}

func (r *OrderRepo) CreateAudit(ctx context.Context) error {
	_, err := r.db.ExecContext(ctx, "INSERT INTO audit DEFAULT VALUES")
	return err
}

func (r *OrderRepo) CreateNumbered(ctx context.Context, key string) (bool, error) {
	var n int
	if err := r.db.QueryRowContext(ctx, "SELECT max(n) FROM orders").Scan(&n); err != nil {
		return false, err
	}
	return true, r.CreateAudit(ctx)
}

func (r *OrderRepo) CreateByFunction(ctx context.Context, key string) (bool, error) {
	var ok bool
	err := r.db.QueryRowContext(ctx, "SELECT app.create_order($1)", key).Scan(&ok)
	return ok, err
}

func (r *OrderRepo) CreateNumber(ctx context.Context, key string) (bool, error) {
	var n int
	err := r.db.QueryRowContext(ctx, "SELECT nextval('order_numbers')").Scan(&n)
	return n > 0, err
}

func (r *OrderRepo) CreateLimitReached(ctx context.Context, key string) (bool, error) {
	var ok bool
	err := r.db.QueryRowContext(ctx, ` + "`" + `
		SELECT COALESCE(count(*), 0) >= 5 AND (max(created_at) > now())
		FROM orders o JOIN LATERAL (SELECT 1) l ON (true)
		WHERE key IN ($1, lower($1)) AND note <> 'purge(all)'` + "`" + `, key).Scan(&ok)
	return ok, err
}

type orderRepo interface {
	CreateKeyWasDeleted(ctx context.Context, key string) (bool, error)
	CreateOrder(ctx context.Context) error
}
`
	const serve = `
func Save(ctx context.Context, repo %s) error {
	if _, err := repo.%s(ctx, "k"); err != nil {
		return err
	}
	return repo.CreateOrder(ctx)
}
`
	tests := []struct {
		name, repo, method, extra string
		want                      int
	}{
		{name: "read on the store", repo: "*OrderRepo", method: "CreateKeyWasDeleted"},
		{name: "read through an interface", repo: "orderRepo", method: "CreateKeyWasDeleted"},
		{name: "SELECT, then another method writes", repo: "*OrderRepo", method: "CreateNumbered", want: 1},
		{name: "SELECT of a project function", repo: "*OrderRepo", method: "CreateByFunction", want: 1},
		{name: "SELECT that advances a sequence", repo: "*OrderRepo", method: "CreateNumber", want: 1},
		{name: "SELECT with aggregates", repo: "*OrderRepo", method: "CreateLimitReached"},
		{name: "one implementation is not a read", repo: "orderRepo", method: "CreateKeyWasDeleted", want: 1, extra: `
type memoryRepo struct{ keys map[string]bool }

func (m *memoryRepo) CreateKeyWasDeleted(ctx context.Context, key string) (bool, error) {
	m.keys[key] = true
	return false, nil
}
func (m *memoryRepo) CreateOrder(ctx context.Context) error { return nil }
`},
		{name: "no implementation loaded", repo: "remoteRepo", method: "CreateKey", want: 1, extra: `
type remoteRepo interface {
	CreateKey(ctx context.Context, key string) (bool, error)
	CreateOrder(ctx context.Context) error
}
`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := store + tt.extra + fmt.Sprintf(serve, tt.repo, tt.method)
			assert.Len(t, analyzeStoreModuleImports(t, NewMultiWriteNoTransactionRule(), imports, body), tt.want)
		})
	}
}
