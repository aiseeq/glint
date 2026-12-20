package errrules

import (
	"sort"
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func ignoredErrorMessages(t *testing.T, files map[string]string) []string {
	t.Helper()

	project := rulestest.Project(t, files)
	violations, err := NewIgnoredErrorRule().AnalyzeGoProject(project)
	require.NoError(t, err)

	out := make([]string, 0, len(violations))
	for _, v := range violations {
		out = append(out, v.Message)
	}
	return out
}

// Ошибка выброшена blank identifier'ом. Имя метода
// ничего не говорит о том, что он возвращает error, поэтому проверка по списку
// имён (Read/Parse/Query...) на нём молчала.
func TestIgnoredError_BlankFromDomainMethod(t *testing.T) {
	found := ignoredErrorMessages(t, map[string]string{"storage/storage.go": `package storage

type Repo struct{}

func (r *Repo) List(userID string) ([]int, error) { return nil, nil }

func Collect(r *Repo, userID string) []int {
	items, _ := r.List(userID)
	return items
}
`})
	require.Len(t, found, 1, "ошибка выброшена в blank identifier: %v", found)
	assert.Contains(t, found[0], "List")
}

// Присваивание в уже объявленные переменные — та же дыра, другой токен.
func TestIgnoredError_BlankInPlainAssign(t *testing.T) {
	found := ignoredErrorMessages(t, map[string]string{"storage/storage.go": `package storage

type Repo struct{}

func (r *Repo) List(userID string) ([]int, error) { return nil, nil }

func Collect(r *Repo, userID string) []int {
	var items []int
	items, _ = r.List(userID)
	return items
}
`})
	require.Len(t, found, 1, "ошибка выброшена при обычном присваивании: %v", found)
}

// Второе значение не error, а bool — правило не про comma-ok.
func TestIgnoredError_CommaOkIsFine(t *testing.T) {
	found := ignoredErrorMessages(t, map[string]string{"storage/storage.go": `package storage

func Value(m map[string]int, key string) int {
	value, _ := m[key]
	return value
}
`})
	assert.Empty(t, found, "comma-ok нарушением не является: %v", found)
}

// Ошибка получена в переменную и разобрана — нарушения нет.
func TestIgnoredError_HandledIsFine(t *testing.T) {
	found := ignoredErrorMessages(t, map[string]string{"storage/storage.go": `package storage

type Repo struct{}

func (r *Repo) List(userID string) ([]int, error) { return nil, nil }

func Collect(r *Repo, userID string) ([]int, error) {
	items, err := r.List(userID)
	if err != nil {
		return nil, err
	}
	return items, nil
}
`})
	assert.Empty(t, found, "ошибка обработана: %v", found)
}

// Закрытие ресурса в defer — признанное молчание, ошибку там всё равно некуда деть.
func TestIgnoredError_DeferredCloseIsFine(t *testing.T) {
	found := ignoredErrorMessages(t, map[string]string{"storage/storage.go": `package storage

type conn struct{}

func (c *conn) Close() error { return nil }

func use(c *conn) {
	defer func() { _ = c.Close() }()
}
`})
	assert.Empty(t, found, "Close в defer — признанное исключение: %v", found)
}

// Тестовые файлы правило не разбирает.
func TestIgnoredError_TestFileIsSkipped(t *testing.T) {
	found := ignoredErrorMessages(t, map[string]string{
		"storage/storage.go": `package storage

type Repo struct{}

func (r *Repo) List(userID string) ([]int, error) { return nil, nil }
`,
		"storage/storage_test.go": `package storage

import "testing"

func TestList(t *testing.T) {
	r := &Repo{}
	items, _ := r.List("u1")
	_ = items
}
`,
	})
	assert.Empty(t, found, "тесты правило не разбирает: %v", found)
}

// Стандартная библиотека: ошибку открытия файла и сериализации выбрасывать нельзя.
func TestIgnoredError_StdlibErrorsAreFlagged(t *testing.T) {
	found := ignoredErrorMessages(t, map[string]string{"storage/storage.go": `package storage

import (
	"encoding/json"
	"os"
)

func read(name string, v any) []byte {
	f, _ := os.Open(name)
	_ = f
	data, _ := json.Marshal(v)
	return data
}
`})
	assert.Len(t, found, 2, "os.Open и json.Marshal должны ловиться: %v", found)
}

// Печать в stdout: ошибку туда всё равно некуда деть.
func TestIgnoredError_PrintIsFine(t *testing.T) {
	found := ignoredErrorMessages(t, map[string]string{"storage/storage.go": `package storage

import "fmt"

func announce() int {
	n, _ := fmt.Println("hello")
	return n
}
`})
	assert.Empty(t, found, "печать — признанное исключение: %v", found)
}

// Пометка — только маркер самого правила, над строкой или на ней. Чужое имя
// (nolint:errcheck — линтер golangci) и слово nolint в тексте не глушат.
func TestIgnoredError_OnlyItsOwnMarkerSuppresses(t *testing.T) {
	source := func(marker string) map[string]string {
		return map[string]string{"storage/storage.go": `package storage

type Repo struct{}

func (r *Repo) List(userID string) ([]int, error) { return nil, nil }

func Collect(r *Repo, userID string) []int {
	` + marker + `
	items, _ := r.List(userID)
	return items
}
`}
	}
	assert.Empty(t, ignoredErrorMessages(t, source("//nolint:ignored-error // ответ уже отправлен")))
	assert.Len(t, ignoredErrorMessages(t, source("//nolint:errcheck // ответ уже отправлен")), 1)
	assert.Len(t, ignoredErrorMessages(t, source("// nolint-free: ответ уже отправлен")), 1)
}

// Откат транзакции: ошибка отката идёт поверх уже случившейся ошибки.
func TestIgnoredError_RollbackIsFine(t *testing.T) {
	found := ignoredErrorMessages(t, map[string]string{"storage/storage.go": `package storage

type tx struct{}

func (t *tx) Rollback() error { return nil }

func abort(t *tx) {
	_ = t.Rollback()
}
`})
	assert.Empty(t, found, "Rollback — признанное исключение: %v", found)
}

// hash.Hash, strings.Builder и bytes.Buffer документируют, что их Write никогда
// не возвращает ошибку. Требовать её проверки — просить писать мёртвую ветку:
// в projectC из-за этого флагилось построение fnv-хеша (seedHash).
func TestIgnoredError_WritesThatCannotFail(t *testing.T) {
	found := ignoredErrorMessages(t, map[string]string{"mutator/mutator.go": `package mutator

import (
	"bytes"
	"hash/fnv"
	"strings"
)

func SeedHash(seed, salt string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(salt))
	_, _ = h.Write([]byte(seed))
	return h.Sum64()
}

func Join(parts []string) string {
	var b strings.Builder
	var buf bytes.Buffer
	for _, part := range parts {
		_, _ = b.WriteString(part)
		_, _ = buf.Write([]byte(part))
	}
	return b.String() + buf.String()
}
`})
	assert.Empty(t, found, "запись в хеш и в буфер не может провалиться: %v", found)
}

// Repro from a real project: a call standing alone as a statement drops its
// error as surely as the blank does, and the drop is not even written down.
// The exemptions of the blank hold for it too: printing, closing, a rollback,
// a write that cannot fail, and crypto/rand.Read, which never returns an error.
func TestIgnoredError_BareCallStatement(t *testing.T) {
	project := rulestest.Project(t, map[string]string{"relay/relay.go": `package relay

import (
	"crypto/rand"
	"database/sql"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
)

func Drain(conn net.Conn, tx *sql.Tx, path string) [8]byte {
	io.Copy(io.Discard, conn)
	os.Remove(path)
	var b [8]byte
	rand.Read(b[:])
	fmt.Println("drained")
	fmt.Fprintf(os.Stderr, "drained %s\n", path)
	var sb strings.Builder
	sb.WriteString("x")
	tx.Rollback()
	conn.Close()
	defer conn.Close()
	go io.Copy(io.Discard, conn)
	if _, err := io.Copy(io.Discard, conn); err != nil {
		return b
	}
	return b
}
`})
	violations, err := NewIgnoredErrorRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	var lines []int
	for _, v := range violations {
		lines = append(lines, v.Line)
	}
	assert.Equal(t, []int{14, 15}, lines)
}

// A temporary file removed on the way out of a failure is cleanup like a
// rollback: the error that made the path fail goes to the caller, and the
// failure of the cleanup has no one to report to. The same removal on the
// path that succeeds drops a real error.
func TestIgnoredError_RemovalOnFailurePath(t *testing.T) {
	project := rulestest.Project(t, map[string]string{"store/store.go": `package store

import (
	"fmt"
	"os"
)

func Save(path string, data []byte) error {
	tmp, err := os.CreateTemp("", "save")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		os.RemoveAll(tmp.Name())
		return nil
	}
	os.Remove(path + ".old")
	return nil
}
`})
	violations, err := NewIgnoredErrorRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	var lines []int
	for _, v := range violations {
		lines = append(lines, v.Line)
	}
	assert.Equal(t, []int{23, 26}, lines)
}

// errors.AsType answers with the error it found in the chain, not a failure of
// its own: whether it found one is the second value. A blank first value with
// the second one kept is the plain way to ask "is it there?".
func TestIgnoredError_AsTypeFoundValue(t *testing.T) {
	found := ignoredErrorMessages(t, map[string]string{"billing/billing.go": `package billing

import "errors"

type unpricedError struct{ group string }

func (e unpricedError) Error() string { return "unpriced " + e.group }

func IsUnpriced(err error) bool {
	_, ok := errors.AsType[unpricedError](err)
	return ok
}

func IsUnpricedPointer(err error) bool {
	var ok bool
	_, ok = errors.AsType[*unpricedError](err)
	return ok
}

func Dropped(err error) {
	_, _ = errors.AsType[unpricedError](err)
}

func lookup(name string) (error, bool) { return nil, name != "" }

var Print []func() error

func FirstPrinter() {
	_ = Print[0]()
}

func load[T any]() (T, error) { var zero T; return zero, nil }

func Loaded() int {
	n, _ := load[int]()
	return n
}

func Fprint[T any]() error { return nil }

func Reported() {
	_ = Fprint[int]()
	Fprint[string]()
}

func Known(name string) bool {
	_, ok := lookup(name)
	return ok
}
`})
	sort.Strings(found)
	// An index into a slice of funcs has no name, and Print does not make it safe.
	assert.Equal(t, []string{
		"Error from  is dropped into the blank identifier",
		"Error from billing.Fprint is dropped into the blank identifier",
		"Error from billing.Fprint is dropped: the call stands alone and nothing reads its error",
		"Error from billing.load is dropped into the blank identifier",
		"Error from errors.AsType is dropped into the blank identifier",
		"Error from lookup is dropped into the blank identifier",
	}, found)
}
