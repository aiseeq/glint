package errrules

import (
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// successGuardViolations отбирает находки только нового детектора, чтобы тест не
// зависел от остальных паттернов error-masking.
func successGuardViolations(t *testing.T, source string) []string {
	t.Helper()

	ctx := rulestest.GoFile(t, "dashboard/dashboard.go", source)
	var out []string
	for _, v := range NewErrorMaskingRule().AnalyzeFile(ctx) {
		if v.Context["pattern"] == "success_only_guard" {
			out = append(out, v.Message)
		}
	}
	return out
}

// Репро: сбор сегодняшних операций для карточки «Баланс». При ошибке
// репозитория разбивка оставалась нулевой, и вызывающий код не мог отличить
// «сегодня движений не было» от «запрос упал» — заголовок показывал вчерашний
// снапшот как актуальный.
func TestErrorMasking_SuccessOnlyGuardInline(t *testing.T) {
	found := successGuardViolations(t, `package dashboard

type breakdown struct {
	Deposits int
}

type repo interface {
	ListToday(userID string) ([]int, error)
}

func todayBreakdown(r repo, userID string) breakdown {
	var out breakdown
	if items, err := r.ListToday(userID); err == nil {
		out.Deposits = len(items)
	}
	return out
}
`)
	require.Len(t, found, 1, "успех присвоен, провал молча пропущен: %v", found)
}

// Та же дыра в две строки: ошибка получена в переменную и после проверки на
// успех больше нигде не используется.
func TestErrorMasking_SuccessOnlyGuardSeparateCheck(t *testing.T) {
	found := successGuardViolations(t, `package dashboard

type repo interface {
	Total(userID string) (int, error)
}

func totalOrZero(r repo, userID string) int {
	var total int
	value, err := r.Total(userID)
	if err == nil {
		total = value
	}
	return total
}
`)
	require.Len(t, found, 1, "ошибка получена и выброшена: %v", found)
}

// Ошибка уходит наверх возвратом — вызывающий отличит провал от пустоты, даже
// если внутри стоит проверка на успех.
func TestErrorMasking_SuccessGuardInErrorReturningFuncIsFine(t *testing.T) {
	found := successGuardViolations(t, `package dashboard

type repo interface {
	Total(userID string) (int, error)
}

func totalOrError(r repo, userID string) (int, error) {
	total := 0
	value, err := r.Total(userID)
	if err == nil {
		total = value
	}
	return total, err
}
`)
	assert.Empty(t, found, "функция отдаёт ошибку наверх: %v", found)
}

// Есть else — провал обработан явно, пусть даже логом.
func TestErrorMasking_SuccessGuardWithElseIsFine(t *testing.T) {
	found := successGuardViolations(t, `package dashboard

import "log"

type repo interface {
	Total(userID string) (int, error)
}

func totalWithLog(r repo, userID string) int {
	var total int
	value, err := r.Total(userID)
	if err == nil {
		total = value
	} else {
		log.Printf("total failed: %v", err)
	}
	return total
}
`)
	assert.Empty(t, found, "else разбирает провал: %v", found)
}

// Ошибка использована после блока — вызывающий её видит.
func TestErrorMasking_ErrUsedAfterGuardIsFine(t *testing.T) {
	found := successGuardViolations(t, `package dashboard

import "log"

type repo interface {
	Total(userID string) (int, error)
}

func totalLogged(r repo, userID string) int {
	var total int
	value, err := r.Total(userID)
	if err == nil {
		total = value
	}
	if err != nil {
		log.Printf("total failed: %v", err)
	}
	return total
}
`)
	assert.Empty(t, found, "ошибка разобрана ниже по коду: %v", found)
}

// Comma-ok: второе значение — bool, а не error.
func TestErrorMasking_CommaOkGuardIsFine(t *testing.T) {
	found := successGuardViolations(t, `package dashboard

func lookup(m map[string]int, key string) int {
	var out int
	if value, ok := m[key]; ok {
		out = value
	}
	return out
}
`)
	assert.Empty(t, found, "comma-ok нарушением не является: %v", found)
}

// Внутри блока успеха стоит return — это выход из функции, а не тихое
// присваивание наружу; такой код читается явно и ловится другими правилами.
func TestErrorMasking_ReturnInsideSuccessGuardIsFine(t *testing.T) {
	found := successGuardViolations(t, `package dashboard

type repo interface {
	Total(userID string) (int, error)
}

func totalOrDefault(r repo, userID string) int {
	if value, err := r.Total(userID); err == nil {
		return value
	}
	return -1
}
`)
	assert.Empty(t, found, "выход из функции — не молчаливое присваивание: %v", found)
}

// Уточнение уже осмысленного значения: host до проверки содержит вход, а
// SplitHostPort лишь отрезает порт, если он есть. Провал здесь означает «порта
// нет», значение по умолчанию видно в коде, потери данных нет.
func TestErrorMasking_RefinementOfExistingValueIsFine(t *testing.T) {
	found := successGuardViolations(t, `package dashboard

import (
	"net"
	"strings"
)

func normalizeEndpoint(host string) string {
	host = strings.TrimSpace(host)
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	return host
}
`)
	assert.Empty(t, found, "уточнение готового значения нарушением не является: %v", found)
}

// Параметр приходит со значением от вызывающего: guard лишь уточняет его, провал
// означает «оставить как передали». hasValueBefore обязан видеть fn.Type.Params,
// а не только присваивания в теле.
func TestErrorMasking_ParamRefinementIsFine(t *testing.T) {
	found := successGuardViolations(t, `package dashboard

import "strconv"

func ChooseLimit(raw string, limit int) int {
	if v, err := strconv.Atoi(raw); err == nil {
		limit = v
	}
	return limit
}
`)
	assert.Empty(t, found, "параметр уже имеет значение от вызывающего: %v", found)
}

// Receiver — тот же случай, что и параметр: значение приходит от вызывающего.
func TestErrorMasking_ReceiverRefinementIsFine(t *testing.T) {
	found := successGuardViolations(t, `package dashboard

import "strconv"

type cache struct {
	limit int
}

func (c *cache) refresh(raw string) {
	if v, err := strconv.Atoi(raw); err == nil {
		c.limit = v
	}
}
`)
	assert.Empty(t, found, "receiver уже имеет значение от вызывающего: %v", found)
}

// Накопление в срез: при провале элемент молча исчезает из результата, сколько бы
// значений там уже ни лежало.
func TestErrorMasking_AppendUnderGuardIsFlagged(t *testing.T) {
	found := successGuardViolations(t, `package dashboard

import "time"

func parseDates(keys []string) []time.Time {
	out := make([]time.Time, 0, len(keys))
	for _, key := range keys {
		if date, err := time.Parse("2006-01-02", key); err == nil {
			out = append(out, date)
		}
	}
	return out
}
`)
	require.Len(t, found, 1, "потерянный элемент среза — та же тишина: %v", found)
}

// Сигнатура с error сама по себе не спасает: если конкретная ошибка выброшена
// внутри guard'а, а функция возвращает nil, потеря та же.
func TestErrorMasking_ErrorReturningFuncStillDropsThisError(t *testing.T) {
	found := successGuardViolations(t, `package dashboard

type repo interface {
	Aggregates() (int, error)
}

func business(r repo) (int, error) {
	var total int
	if value, err := r.Aggregates(); err == nil {
		total = value
	}
	return total, nil
}
`)
	require.Len(t, found, 1, "ошибка выброшена внутри guard'а: %v", found)
}

// A domain choice preset to one constant and overwritten only when the
// storage read succeeds: a failed read silently picks the preset for the
// money path, while a config default or a local refinement stays forgiven.
func TestErrorMasking_SuccessOnlyGuardKeepsDomainPresetOnIOFailure(t *testing.T) {
	found := successGuardViolations(t, `package dashboard

import (
	"example.com/app/config"
	"example.com/app/domain"
)

func source(ctx context.Context, repo Repo, id int64) string {
	fxSource := domain.FXSourceProvider
	if project, err := repo.GetByID(ctx, id); err == nil {
		fxSource = project.FXSource
	}
	return fxSource
}

func timeout(path string) int {
	limit := config.DefaultLimit
	if cfg, err := load(path); err == nil {
		limit = cfg.Limit
	}
	return limit
}
`)
	require.Len(t, found, 1, "%v", found)
}

// A filter field set only when its text parses: a bad date drops the bound
// and the list widens to everything instead of answering 400.
func TestErrorMasking_SuccessOnlyGuardDropsFilterField(t *testing.T) {
	found := successGuardViolations(t, `package dashboard

func parseRange(fromStr, toStr string, filter *storage.ListFilter) {
	if t, err := time.Parse("2006-01-02", fromStr); err == nil {
		filter.DateFrom = &t
	}
}

func refine(text string, out *Report) {
	if n, err := strconv.Atoi(text); err == nil {
		out.Count = n
	}
}
`)
	require.Len(t, found, 1, "%v", found)
}

// The preset the guard leaves is the value that reaches it, and a field of a
// variable is no constant of a package.
func TestErrorMasking_SuccessOnlyGuardPresetAssignedAgain(t *testing.T) {
	found := successGuardViolations(t, `package dashboard

import "example.com/app/domain"

func source(ctx context.Context, repo Repo, id int64, asked string) string {
	fxSource := domain.FXSourceProvider
	log.Print(fxSource)
	fxSource = asked
	if project, err := repo.GetByID(ctx, id); err == nil {
		fxSource = project.FXSource
	}
	return fxSource
}

func requested(ctx context.Context, repo Repo, id int64, req Request) string {
	fxSource := req.Source
	if project, err := repo.GetByID(ctx, id); err == nil {
		fxSource = project.FXSource
	}
	return fxSource
}
`)
	assert.Empty(t, found)
}

// The error checked is the parameter, not the one of the same name a block
// above keeps to itself.
func TestErrorMasking_SuccessOnlyGuardOfParameter(t *testing.T) {
	found := successGuardViolations(t, `package dashboard

func total(path string, err error, given int) int {
	{
		_, err := load(path)
		_ = err
	}
	var sum int
	if err == nil {
		sum = given
	}
	return sum
}
`)
	assert.Empty(t, found)
}

// A variable of the same name in a block of its own gives the target no value.
func TestErrorMasking_SuccessOnlyGuardBesideAnotherOfTheName(t *testing.T) {
	const src = `package p

type Repo interface{ Total() (int, error) }

func F(r Repo) int {
	var total int
	BEFORE
	v, err := r.Total()
	if err == nil {
		total = v
	}
	return total
}
`
	for before, want := range map[string]int{"": 1, "{ total := 10; _ = total }": 1, "total = 10": 0} {
		assert.Len(t, successGuardViolations(t, strings.Replace(src, "BEFORE", before, 1)), want, before)
	}
}
