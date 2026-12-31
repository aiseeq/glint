package errrules

import (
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

// Значение тёзки — не значение цели: h из if с comma-ok, из внутреннего блока и
// из замыкания — другие переменные, а своя h пуста, и сбой остаётся в кэше.
func TestErrorMasking_NamesakeHoldsNoValue(t *testing.T) {
	guard := func(before, target string) string {
		return `package dashboard

import "os/user"

type config struct{ Home string }

func home(homes map[string]string, id string, cfg config) string {
	` + before + `
	if u, err := user.LookupId(id); err == nil {
		` + target + ` = u.HomeDir
	}
	homes[id] = ` + target + `
	return ` + target + `
}
`
	}
	for name, before := range map[string]string{
		"comma-ok of an if": `if h, ok := homes[id]; ok {
		return h
	}
	h := ""`,
		"inner block":      "{\n\t\th := homes[id]\n\t\tprintln(h)\n\t}\n\tvar h string",
		"closure":          "show := func() { h := homes[id]; println(h) }\n\tshow()\n\tvar h string",
		"closure argument": "show := func(h string) { h = id + h; println(h) }\n\tshow(id)\n\tvar h string",
	} {
		assert.Len(t, successGuardViolations(t, guard(before, "h")), 1, name)
	}
	for name, before := range map[string]string{
		"default":              `h := "/root"`,
		"default from a call":  `h := homes["root"]`,
		"default in a branch":  "var h string\n\tif id == \"0\" {\n\t\th = \"/root\"\n\t}",
		"default by a closure": "var h string\n\tfunc() { h = homes[id] }()",
	} {
		assert.Empty(t, successGuardViolations(t, guard(before, "h")), name)
	}
	assert.Empty(t, successGuardViolations(t, guard("", "cfg.Home")), "поле параметра")
	assert.Empty(t, successGuardViolations(t, guard("list := []string{id}", "list[0]")), "элемент")
	assert.Empty(t, successGuardViolations(t, guard("ptr := &cfg.Home\n\t*ptr = id", "*ptr")), "по указателю")
	assert.Empty(t, successGuardViolations(t, guard(`defaultHome = "/root"`, "defaultHome")), "переменная другого файла пакета")
}

// Параметр и переменная внутреннего блока с его именем — разные переменные.
func TestErrorMasking_NamesakeOfParameter(t *testing.T) {
	assert.Len(t, successGuardViolations(t, `package dashboard

import "os/user"

func home(homes map[string]string, id, h string) string {
	if h == "" {
		var h string
		if u, err := user.LookupId(id); err == nil {
			h = u.HomeDir
		}
		homes[id] = h
	}
	return h
}
`), 1)
}

// Значение, с которым цель приходит к проверке, бывает и не присвоенным рядом:
// это параметр замыкания, элемент range, инициализатор переменной пакета.
func TestErrorMasking_ReadyValueBesideNamesake(t *testing.T) {
	for name, body := range map[string]string{
		"closure parameter": `func hosts(addr string) func(string) string {
	return func(addr string) string {
		if host, _, err := net.SplitHostPort(addr); err == nil {
			addr = host
		}
		return addr
	}
}`,
		"range element": `func hosts(addr string, addrs []string) []string {
	var out []string
	for _, addr := range addrs {
		if host, _, err := net.SplitHostPort(addr); err == nil {
			addr = host
		}
		out = append(out, addr)
	}
	return out
}`,
		"type switch": `func hosts(addr any) string {
	switch addr := addr.(type) {
	case string:
		if host, _, err := net.SplitHostPort(addr); err == nil {
			addr = host
		}
		return addr
	}
	return ""
}`,
		"two variables of one name": `func hosts(peer *config, peers []*config, raw string) {
	if host, _, err := net.SplitHostPort(raw); err == nil {
		for _, peer := range peers {
			peer.Home = host
		}
		peer.Home = host
	}
}`,
		"initialized in the package": `var server = "localhost"

func hosts(known map[string]string, raw string) {
	if server, ok := known[raw]; ok {
		println(server)
		return
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		server = host
	}
}`,
		"read after a miss in the cache": `func hosts(cache map[string]string, key string, scan func(*string) error) string {
	if addr, ok := cache[key]; ok {
		return addr
	}
	var addr string
	if err := scan(&addr); err != nil {
		panic(err)
	}
	if host, _, err := net.SplitHostPort(addr); err == nil {
		addr = host
	}
	return addr
}`,
		"second field of one assignment": `func hosts(raw string) config {
	var cfg config
	cfg.Port, cfg.Home = "", "localhost"
	if host, _, err := net.SplitHostPort(raw); err == nil {
		cfg.Home = host
	}
	return cfg
}`,
		"declared with a value to fill": `func hosts(fill func(*config)) string {
	var cfg = config{}
	fill(&cfg)
	if host, _, err := net.SplitHostPort(cfg.Home); err == nil {
		cfg.Home = host
	}
	return cfg.Home
}`,
		"variable inside the guard": `func hosts(aliases map[string]string, addr string) string {
	if name, ok := aliases[addr]; ok {
		return name
	}
	if host, port, err := net.SplitHostPort(addr); err == nil {
		var name string
		if port != "" {
			name = port
		}
		addr = host + name
	}
	return addr
}`,
		"variable of the guard itself": `func hosts(addr string) string {
	if addr, port, err := net.SplitHostPort(addr); err == nil {
		addr = net.JoinHostPort(addr, port)
		println(addr)
	}
	return addr
}`,
	} {
		assert.Empty(t, successGuardViolations(t, "package dashboard\n\nimport \"net\"\n\ntype config struct{ Home, Port string }\n\n"+body+"\n"), name)
	}
	for name, body := range map[string]string{
		"empty in the package": `var server = ""

func hosts(raw string) {
	if host, _, err := net.SplitHostPort(raw); err == nil {
		server = host
	}
}`,
		"after the loop": `func hosts(addrs []string, raw string) string {
	var addr string
	for _, addr = range addrs {
		println(addr)
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		addr = host
	}
	return addr
}`,
	} {
		assert.Len(t, successGuardViolations(t, "package dashboard\n\nimport \"net\"\n\n"+body+"\n"), 1, name)
	}
}
