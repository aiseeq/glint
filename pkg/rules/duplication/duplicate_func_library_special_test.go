package duplication

import (
	"maps"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const librarySpecialSource = `package lib

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

func CutRunes(value string, n int) string {
	runes := []rune(value)
	if len(runes) <= n {
		return value
	}
	return string(runes[:n]) + "..."
}

func SplitClean(s, sep string) []string {
	var out []string
	for part := range strings.SplitSeq(s, sep) {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func RequireRow(result sql.Result, notFound error, subject string) error {
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("%s: rows affected: %w", subject, err)
	}
	if rows == 0 {
		return fmt.Errorf("%s: %w", subject, notFound)
	}
	return nil
}

func RequireRows(result sql.Result, want int64, subject string) error {
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("%s: rows affected: %w", subject, err)
	}
	if rows != want {
		return fmt.Errorf("%s: %d rows: %w", subject, rows, sql.ErrNoRows)
	}
	return nil
}

// CheckName carries a message of its own.
func CheckName(value string, limit int) error {
	if strings.TrimSpace(value) == "" {
		return errors.New("name is required")
	}
	if len(value) > limit {
		return fmt.Errorf("name %q is too long", value)
	}
	return nil
}

func Clip(values []int, low, high int) []int {
	for i, value := range values {
		if value < low {
			values[i] = low
		}
		if value > high {
			values[i] = high
		}
	}
	return values
}

var limits = map[string]int{}

func Cap(name string, n int) int {
	base := strings.ToLower(strings.TrimSpace(name))
	top, ok := limits[base]
	if !ok {
		return n
	}
	if n > top {
		return top
	}
	return n
}

func KeepTail(value string, n int) string {
	if len(value) <= n || strings.HasPrefix(value, "#") {
		return value
	}
	return "#" + value[n:] + strings.ToUpper(value) + "/" + strings.ToLower("TAIL") + "/" + strings.ToLower("END")
}

func PadLeft(value, fill string, width int) string {
	for len(value) < width {
		width--
		value = fill + value
	}
	if strings.HasSuffix(value, " ") {
		return value + "."
	}
	return value
}

func Each(values []string, visit func(string) error) error {
	for _, value := range values {
		if strings.TrimSpace(value) == "" {
			continue
		}
		if err := visit(value); err != nil {
			return err
		}
	}
	return nil
}

type Window struct{ Low, High int }

func Inside(values []int, low, high int) (found bool) {
	for _, value := range values {
		if value < low || value > high {
			continue
		}
		found = true
	}
	if len(values) > 100 {
		found = false
	}
	return
}

func JoinClean(s, sep, with string) string {
	var out []string
	for part := range strings.SplitSeq(s, sep) {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return strings.Join(out, with)
}

func ShowClean(s, sep, with string) string {
	var out []string
	for part := range strings.SplitSeq(s, sep) {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return with + fmt.Sprint(out)
}

func LazyClean(s, sep string) func() []string {
	var out []string
	for part := range strings.SplitSeq(s, sep) {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return func() []string { return out }
}

// CheckRange lets its caller name both messages.
func CheckRange(value, low, high int, subject string) error {
	if value < low {
		return errors.New(subject + ": too small")
	}
	if value > high {
		return errors.New(subject + ": too big")
	}
	if value == 13 || value == 4 {
		return errors.New("unlucky " + subject)
	}
	return nil
}

func Pick[T comparable](values []T, want T, limit int) int {
	for i, value := range values {
		if i >= limit {
			break
		}
		if value == want {
			return i
		}
	}
	return -1
}
`

const specialPreamble = `package app

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

var (
	_ = fmt.Errorf
	_ = strings.ToUpper
	_ = utf8.RuneCountInString
	_ sql.Result
)

const payprovTextLimit = 500
const payprovOtherLimit = 700
const payprovSameLimit = 500

var errPayprovGone = errors.New("gone")
var errPayprovGone2 = errors.New("gone too")
var payprovTop = 5
`

// specialMessages returns the messages about the functions of body, which
// stands after a preamble of imports and package values.
func specialMessages(t *testing.T, body string) []string {
	t.Helper()
	var out []string
	for _, v := range nearLibraryFindings(t, librarySpecialSource, specialPreamble+body) {
		out = append(out, v.Message)
	}
	return out
}

// specialCases is specialMessages for the bodies of many cases, each a
// package of one project, by case.
func specialCases(t *testing.T, bodies map[string]string) map[string][]string {
	t.Helper()
	sources := map[string]string{}
	for name, body := range bodies {
		sources[name] = specialPreamble + body
	}
	messages := map[string][]string{}
	for name, violations := range nearLibraryCases(t, librarySpecialSource, sources) {
		for _, v := range violations {
			messages[name] = append(messages[name], v.Message)
		}
	}
	return messages
}

func requireSpecialCall(t *testing.T, name, call, body string) {
	t.Helper()
	requireSpecialMessage(t, name, call, specialMessages(t, body))
}

func requireSpecialMessage(t *testing.T, name, call string, messages []string) {
	t.Helper()
	require.Len(t, messages, 1)
	assert.Contains(t, messages[0], "Function "+name+" ")
	assert.Contains(t, messages[0], call)
}

// A copy of a library function with a parameter replaced by one value, in
// the forms seen in the consumers.
func TestDuplicateFuncOfLibrarySpecialCase(t *testing.T) {
	cases := []struct{ title, name, call, body string }{
		{"constant and the rune count of the standard library", "payprovClip", "lib.CutRunes(text, payprovTextLimit)", `
func payprovClip(text string) string {
	if utf8.RuneCountInString(text) <= payprovTextLimit {
		return text
	}
	return string([]rune(text)[:payprovTextLimit]) + "..."
}`},
		{"literal and a slice made with room, nobody sees its nil", "payprovValues", `lib.SplitClean(raw, ",")`, `
func payprovValues(raw string) []string {
	parts := strings.Split(raw, ",")
	values := make([]string, 0, len(parts))
	for _, part := range parts {
		value := strings.TrimSpace(part)
		if value != "" {
			values = append(values, value)
		}
	}
	return values
}

func payprovCount(raw string) int {
	list := payprovValues(raw)
	for i, value := range list {
		if list[i] == value && strings.Join(list, "+") == raw {
			return len(payprovValues(raw))
		}
	}
	for range payprovValues(raw) {
		return 1
	}
	return 0
}`},
		{"package value and a message with a subject of its own", "requireGoal", "lib.RequireRow(res, errPayprovGone, <subject>)", `
func requireGoal(res sql.Result, id string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("payprov goal %s rows affected: %w", id, err)
	}
	if n == 0 {
		return fmt.Errorf("payprov goal %s: %w", id, errPayprovGone)
	}
	return nil
}`},
		{"message with a local the library names too", "requireThree", "lib.RequireRows(res, 3, <subject>)", `
func requireThree(res sql.Result, id int) error {
	label := "payprov " + string(rune(id))
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("%s rows affected: %w", label, err)
	}
	if n != 3 {
		return fmt.Errorf("%s changed %d of %d: %w", label, n, id, sql.ErrNoRows)
	}
	return nil
}`},
		{"messages built with errors.New", "payprovPercent", "lib.CheckRange(value, 0, 100, <subject>)", `
func payprovPercent(value int, field string) error {
	if value < 0 {
		return errors.New("payprov " + field + " below zero")
	}
	if value > 100 {
		return errors.New("payprov " + field + " above all")
	}
	if value == 13 || value == 4 {
		return errors.New("payprov has no luck")
	}
	return nil
}`},
		{"literals of two parameters", "payprovBytes", "lib.Clip(values, 0, 255)", `
func payprovBytes(values []int) []int {
	for i, value := range values {
		if value < 0 {
			values[i] = 0
		}
		if value > 255 {
			values[i] = 255
		}
	}
	return values
}`},
		{"expression over parameters", "payprovAround", "lib.Clip(values, middle - radius, middle + radius)", `
func payprovAround(values []int, middle, radius int) []int {
	for i, value := range values {
		if value < middle-radius {
			values[i] = middle - radius
		}
		if value > middle+radius {
			values[i] = (middle + radius)
		}
	}
	return values
}`},
		{"one parameter for two", "payprovFlat", "lib.Clip(values, level, level)", `
func payprovFlat(values []int, level int) []int {
	for i, value := range values {
		if value < level {
			values[i] = level
		}
		if value > level {
			values[i] = level
		}
	}
	return values
}`},
		{"parameter the body writes and a constant for the other", "payprovPad", "lib.PadLeft(value, \" \", width)", `
func payprovPad(width int, value string) string {
	for len(value) < width {
		width--
		value = " " + value
	}
	if strings.HasSuffix(value, " ") {
		return value + "."
	}
	return value
}`},
		{"function of the package", "payprovEach", "lib.Each(values, payprovVisit)", `
func payprovVisit(value string) error { return errors.New(value) }

func payprovEach(values []string) error {
	for _, value := range values {
		if strings.TrimSpace(value) == "" {
			continue
		}
		if err := payprovVisit(value); err != nil {
			return err
		}
	}
	return nil
}`},
		{"named result and constants", "payprovHasByte", "lib.Inside(values, 0, 255)", `
func payprovHasByte(values []int) (ok bool) {
	for _, value := range values {
		if value < 0 || value > 255 {
			continue
		}
		ok = true
	}
	if len(values) > 100 {
		ok = false
	}
	return
}`},
		{"prepared value of a parameter", "payprovTail", "lib.KeepTail(strings.TrimSpace(raw), 4)", `
func payprovTail(raw string) string {
	value := strings.TrimSpace(raw)
	if len(value) <= 4 || strings.HasPrefix(value, "#") {
		return value
	}
	return "#" + value[4:] + strings.ToUpper(value) + "/" + strings.ToLower("TAIL") + "/" + strings.ToLower("END")
}`},
	}
	bodies := map[string]string{}
	for _, tt := range cases {
		bodies[tt.title] = tt.body
	}
	require.Len(t, bodies, len(cases), "every case has a title of its own")
	messages := specialCases(t, bodies)
	for _, tt := range cases {
		t.Run(tt.title, func(t *testing.T) { requireSpecialMessage(t, tt.name, tt.call, messages[tt.title]) })
	}
}

// Functions that look like a special case of a library function and are not
// one: no call of the library function does what they do.
func TestDuplicateFuncOfLibrarySpecialCaseNeighbours(t *testing.T) {
	// A copy the rule names stands among the neighbours: the project is read.
	const copied = "a copy"
	bodies := maps.Clone(specialNeighbours)
	bodies[copied] = payprovValuesBody + "func use(raw string) int { return len(payprovValues(raw)) }"
	messages := specialCases(t, bodies)
	requireSpecialMessage(t, "payprovValues", `lib.SplitClean(raw, ",")`, messages[copied])
	for title := range specialNeighbours {
		t.Run(title, func(t *testing.T) { assert.Empty(t, messages[title]) })
	}
}

var specialNeighbours = map[string]string{
	"another constant in another place": `
func payprovClip(text string) string {
	if utf8.RuneCountInString(text) <= payprovTextLimit {
		return text
	}
	return string([]rune(text)[:payprovOtherLimit]) + "..."
}`,
	"another constant of the same value": `
func payprovClip(text string) string {
	if utf8.RuneCountInString(text) <= payprovTextLimit {
		return text
	}
	return string([]rune(text)[:payprovSameLimit]) + "..."
}`,
	"parameter replaced in one place of two": `
func payprovClip(text string, n int) string {
	if utf8.RuneCountInString(text) <= payprovTextLimit {
		return text
	}
	return string([]rune(text)[:n]) + "..."
}`,
	"extra branch": `
func payprovClip(text string) string {
	if text == "" {
		return "none"
	}
	if utf8.RuneCountInString(text) <= payprovTextLimit {
		return text
	}
	return string([]rune(text)[:payprovTextLimit]) + "..."
}`,
	"bytes instead of runes": `
func payprovClip(text string) string {
	if len(text) <= payprovTextLimit {
		return text
	}
	return string([]rune(text)[:payprovTextLimit]) + "..."
}`,
	"another literal of the body": `
func payprovClip(text string) string {
	if utf8.RuneCountInString(text) <= payprovTextLimit {
		return text
	}
	return string([]rune(text)[:payprovTextLimit]) + "!"
}`,
	"tail instead of head": `
func payprovHead(value string) string {
	if len(value) <= 4 || strings.HasPrefix(value, "#") {
		return value
	}
	return "#" + value[:4] + strings.ToUpper(value) + "/" + strings.ToLower("TAIL") + "/" + strings.ToLower("END")
}`,
	"runes the function changes": `
func payprovClip(text string) string {
	runes := []rune(text)
	runes[0] = '#'
	if len(runes) <= payprovTextLimit {
		return text
	}
	return string(runes[:payprovTextLimit]) + "..."
}`,
	"local written again": `
func payprovClip(text string) string {
	runes := []rune(text)
	if len(runes) <= payprovTextLimit {
		return text
	}
	runes = []rune(strings.ToUpper(text))
	return string(runes[:payprovTextLimit]) + "..."
}`,
	"one row must change exactly": `
func requireOne(res sql.Result, id string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("payprov %s rows affected: %w", id, err)
	}
	if n != 0 {
		return fmt.Errorf("payprov %s: %w", id, errPayprovGone)
	}
	return nil
}`,
	"wrapped errors the other way round": `
func requireGone(res sql.Result, id string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("payprov %s: %w", id, errPayprovGone)
	}
	if n == 0 {
		return fmt.Errorf("payprov %s rows: %w", id, err)
	}
	return nil
}`,
	"read error printed, not wrapped": `
func requireGone(res sql.Result, id string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("payprov %s rows affected: %v", id, err)
	}
	if n == 0 {
		return fmt.Errorf("payprov %s: %w", id, errPayprovGone)
	}
	return nil
}`,
	"two errors wrapped": `
func requireGone(res sql.Result, id string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("payprov %s rows affected: %w, %w", id, err, errPayprovGone)
	}
	if n == 0 {
		return fmt.Errorf("payprov %s: %w", id, errPayprovGone)
	}
	return nil
}`,
	"another method of the result": `
func requireInserted(res sql.Result, id string) error {
	n, err := res.LastInsertId()
	if err != nil {
		return fmt.Errorf("payprov %s last id: %w", id, err)
	}
	if n == 0 {
		return fmt.Errorf("payprov %s: %w", id, errPayprovGone)
	}
	return nil
}`,
	"method of the same name of another type": `
type payprovTag struct{}

func (payprovTag) RowsAffected() (int64, error) { return 0, nil }

func requireTag(res payprovTag, id string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("payprov %s rows affected: %w", id, err)
	}
	if n == 0 {
		return fmt.Errorf("payprov %s: %w", id, errPayprovGone)
	}
	return nil
}`,
	"message tells a local the library message cannot": `
func requireGone(res sql.Result, id string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("payprov %s rows affected: %w", id, err)
	}
	if n == 0 {
		return fmt.Errorf("payprov %s: %d rows: %w", id, n, errPayprovGone)
	}
	return nil
}`,
	"message that calls": `
func payprovLabel(id string) string { return strings.ToUpper(id) }

func requireGone(res sql.Result, id string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("payprov %s rows affected: %w", payprovLabel(id), err)
	}
	if n == 0 {
		return fmt.Errorf("payprov %s: %w", id, errPayprovGone)
	}
	return nil
}`,
	"message with an indexed verb": `
func requireGone(res sql.Result, id string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("payprov %[1]s rows affected: %[2]w", id, err)
	}
	if n == 0 {
		return fmt.Errorf("payprov %s: %w", id, errPayprovGone)
	}
	return nil
}`,
	"another message of a library function that has one of its own": `
func checkCity(value string) error {
	if strings.TrimSpace(value) == "" {
		return errors.New("city is required")
	}
	if len(value) > 40 {
		return fmt.Errorf("name %q is too long", value)
	}
	return nil
}`,
	"another format of a library function that has one of its own": `
func checkCity(value string) error {
	if strings.TrimSpace(value) == "" {
		return errors.New("name is required")
	}
	if len(value) > 40 {
		return fmt.Errorf("city %q is too long", value)
	}
	return nil
}`,
	"another package table": `
var rates = map[string]int{}

func rateCap(name string, n int) int {
	base := strings.ToLower(strings.TrimSpace(name))
	top, ok := rates[base]
	if !ok {
		return n
	}
	if n > top {
		return top
	}
	return n
}`,
	"another element type": `
func payprovShare(values []float64) []float64 {
	for i, value := range values {
		if value < 0 {
			values[i] = 0
		}
		if value > 255 {
			values[i] = 255
		}
	}
	return values
}`,
	"package value the body writes": `
func payprovRaise(values []int) []int {
	for i, value := range values {
		if value < 0 {
			values[i] = 0
		}
		if value > payprovTop {
			payprovTop = payprovTop
		}
	}
	return values
}`,
	"parameter the body writes for one it does not": `
func payprovMiddle(values []int, level int) []int {
	for i, value := range values {
		if value < level {
			level = level
		}
		if value > 9 {
			values[i] = 9
		}
	}
	return values
}`,
	"constant for a parameter the library writes": `
func payprovPad(value string) string {
	width := 4
	for len(value) < width {
		width--
		value = " " + value
	}
	if strings.HasSuffix(value, " ") {
		return value + "."
	}
	return value
}`,
	"element instead of a value": `
func payprovEnds(values []int, ends []int) []int {
	for i, value := range values {
		if value < ends[0] {
			values[i] = ends[0]
		}
		if value > ends[1] {
			values[i] = ends[1]
		}
	}
	return values
}`,
	"quotient, which may panic": `
func payprovQuotient(values []int, a, b int) []int {
	for i, value := range values {
		if value < a/b {
			values[i] = a / b
		}
		if value > 9 {
			values[i] = 9
		}
	}
	return values
}`,
	"generic library function": `
func payprovIndex(values []string) int {
	for i, value := range values {
		if i >= 10 {
			break
		}
		if value == "payprov" {
			return i
		}
	}
	return -1
}`,
	"another result type": `
type payprovError interface{ error }

func payprovPercent(value int) payprovError {
	if value < 0 {
		return errors.New("payprov below zero")
	}
	if value > 100 {
		return errors.New("payprov above all")
	}
	if value == 13 || value == 4 {
		return errors.New("payprov has no luck")
	}
	return nil
}`,
	"message built another way": `
func payprovPercent(value int) error {
	if value < 0 {
		return errors.New("payprov below zero")
	}
	if value > 100 {
		return fmt.Errorf("payprov above %d", 100)
	}
	if value == 13 || value == 4 {
		return errors.New("payprov has no luck")
	}
	return nil
}`,
	"split of another function": `
func payprovValues(raw string) []string {
	values := make([]string, 0)
	for _, part := range strings.SplitAfter(raw, ",") {
		value := strings.TrimSpace(part)
		if value != "" {
			values = append(values, value)
		}
	}
	return values
}`,
	"index of the part": `
func payprovValues(raw string) []string {
	var values []string
	for i, part := range strings.Split(raw, ",") {
		value := strings.TrimSpace(part)
		if value != "" && i > 0 {
			values = append(values, value)
		}
	}
	return values
}`,
	"slice made with elements": `
func payprovValues(raw string) []string {
	values := make([]string, 1)
	for _, part := range strings.Split(raw, ",") {
		value := strings.TrimSpace(part)
		if value != "" {
			values = append(values, value)
		}
	}
	return values
}`,
}

const payprovValuesBody = `
func payprovValues(raw string) []string {
	values := make([]string, 0, 4)
	for _, part := range strings.Split(raw, ",") {
		value := strings.TrimSpace(part)
		if value != "" {
			values = append(values, value)
		}
	}
	return values
}
`

// A library function that returns nil where the copy returns an empty slice
// is called instead of the copy only when nothing tells the two apart.
func TestDuplicateFuncOfLibrarySpecialCaseNilSlice(t *testing.T) {
	seen := map[string]string{
		"nil compared":    "func use(raw string) bool { return payprovValues(raw) == nil }",
		"local compared":  "func use(raw string) bool {\n\tlist := payprovValues(raw)\n\treturn list == nil\n}",
		"stored":          "type box struct{ list []string }\n\nfunc use(raw string, b *box) { b.list = payprovValues(raw) }",
		"returned":        "func use(raw string) []string { return payprovValues(raw) }",
		"printed":         "func use(raw string) string { return fmt.Sprintf(\"%#v\", payprovValues(raw)) }",
		"function value":  "func use() func(string) []string { return payprovValues }",
		"assigned again":  "func use(raw string) int {\n\tvar list []string\n\tlist = payprovValues(raw)\n\treturn len(list)\n}",
		"local passed on": "func show(list []string) bool { return list == nil }\n\nfunc use(raw string) bool {\n\tlist := payprovValues(raw)\n\treturn show(list)\n}",
	}
	bodies := map[string]string{}
	for title, use := range seen {
		bodies[title] = payprovValuesBody + use
	}
	local := strings.NewReplacer("raw string) []string", "raw string) string", "return values", `return strings.Join(values, "+")`).Replace(payprovValuesBody)
	bodies["exported copy"] = strings.Replace(payprovValuesBody, "payprovValues", "PayprovValues", 1)
	bodies["slice that stays in the function"] = local
	bodies["slice passed on"] = strings.Replace(local, `strings.Join(values, "+")`, `"+" + fmt.Sprint(values)`, 1)
	bodies["slice returned by a function literal"] = strings.NewReplacer("raw string) []string", "raw string) func() []string", "return values", "return func() []string { return values }").Replace(payprovValuesBody)
	bodies["the same nil"] = strings.Replace(payprovValuesBody, "values := make([]string, 0, 4)", "var values []string", 1) + seen["returned"]
	bodies["only read"] = payprovValuesBody + "func use(raw string) int { return len(payprovValues(raw)) }"
	messages := specialCases(t, bodies)
	for title := range seen {
		t.Run(title, func(t *testing.T) { assert.Empty(t, messages[title]) })
	}
	t.Run("exported copy", func(t *testing.T) {
		assert.Empty(t, messages["exported copy"])
	})
	t.Run("slice that stays in the function", func(t *testing.T) {
		requireSpecialMessage(t, "payprovValues", `lib.JoinClean(raw, ",", "+")`, messages["slice that stays in the function"])
	})
	t.Run("slice passed on", func(t *testing.T) {
		assert.Empty(t, messages["slice passed on"])
	})
	t.Run("slice returned by a function literal", func(t *testing.T) {
		assert.Empty(t, messages["slice returned by a function literal"])
	})
	t.Run("the same nil", func(t *testing.T) {
		requireSpecialMessage(t, "payprovValues", `lib.SplitClean(raw, ",")`, messages["the same nil"])
	})
	t.Run("only read", func(t *testing.T) {
		requireSpecialMessage(t, "payprovValues", `lib.SplitClean(raw, ",")`, messages["only read"])
	})
}

// A finding on a suppressed line is not reported.
func TestDuplicateFuncOfLibrarySpecialCaseSuppressed(t *testing.T) {
	assert.Empty(t, specialMessages(t, strings.Replace(payprovValuesBody, "\nfunc", "\n//nolint:duplicate-func-of-library // the copy is kept\nfunc", 1)))
}
