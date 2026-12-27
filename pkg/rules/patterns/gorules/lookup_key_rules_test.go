package gorules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/stretchr/testify/assert"
)

// The rate is computed by a switch on the source, and the cache key leaves
// the source out; a key that carries it, a branch on a key part and a check
// that only refuses are fine.
func TestCacheKeyMissingDiscriminator(t *testing.T) {
	assert.Equal(t, []string{"fx/rate.go:27"}, patterntest.TypedFuncFindings(t, NewCacheKeyMissingDiscriminatorRule(), map[string]string{
		"fx/rate.go": `package fx

type Source string

type Cache struct{}

func (c *Cache) Get(pair, country string) (*float64, error)         { return nil, nil }
func (c *Cache) Upsert(pair, country string, rate float64) error    { return nil }
func (c *Cache) GetFor(pair, source string) (*float64, error)       { return nil, nil }
func (c *Cache) UpsertFor(pair, source string, rate float64) error { return nil }

type Service struct {
	fxCache *Cache
	sourceA func(string) float64
	sourceB func(string) float64
}

func (s *Service) rate(pair, country string, project Source) (float64, error) {
	source := Source("a")
	if project != "" {
		source = project
	}
	if cached, err := s.fxCache.Get(pair, country); err == nil && cached != nil {
		return *cached, nil
	}
	var rate float64
	switch source {
	case "b":
		rate = s.sourceB(pair)
	default:
		rate = s.sourceA(pair)
	}
	_ = s.fxCache.Upsert(pair, country, rate)
	return rate, nil
}

func (s *Service) keyed(pair string, source Source) (float64, error) {
	if cached, err := s.fxCache.GetFor(pair, string(source)); err == nil && cached != nil {
		return *cached, nil
	}
	var rate float64
	switch source {
	case "b":
		rate = s.sourceB(pair)
	default:
		rate = s.sourceA(pair)
	}
	_ = s.fxCache.UpsertFor(pair, string(source), rate)
	return rate, nil
}

func (s *Service) byCountry(pair, country string) (float64, error) {
	if cached, err := s.fxCache.Get(pair, country); err == nil && cached != nil {
		return *cached, nil
	}
	rate := s.sourceA(pair)
	if country == "X" {
		rate = s.sourceB(pair)
	}
	_ = s.fxCache.Upsert(pair, country, rate)
	return rate, nil
}

func (s *Service) checked(pair, country string, rates []float64) (float64, error) {
	if cached, err := s.fxCache.Get(pair, country); err == nil && cached != nil {
		return *cached, nil
	}
	count := len(rates)
	if count != 1 {
		return 0, nil
	}
	_ = s.fxCache.Upsert(pair, country, rates[0])
	return rates[0], nil
}
`,
	}))
}

// One package joins the currency fields with "/" twice and with ":" once:
// the odd one out is reported, a log line is not.
func TestCompositeKeySeparatorMismatch(t *testing.T) {
	assert.Equal(t, []string{"orders/keys.go:17"}, patterntest.TypedFuncFindings(t, NewCompositeKeySeparatorMismatchRule(), map[string]string{
		"orders/keys.go": `package orders

import "log/slog"

type Tx struct{ From, To, Country string }

func pair(tx *Tx) string {
	return tx.From + "/" + tx.To
}

func other(t Tx) string {
	return t.From + "/" + t.To
}

func cacheKey(tx *Tx, logger *slog.Logger) string {
	logger.Info("rate", "pair", tx.From+"-"+tx.To)
	return tx.From + ":" + tx.To
}

func place(tx *Tx) string {
	return tx.Country + ":" + tx.To
}
`,
	}))
}

// Bank lists are fetched per country, method and kind but kept and skipped
// by country alone; a store under the whole key is fine.
func TestCacheKeyCoarserThanFetchKey(t *testing.T) {
	assert.Equal(t, []string{"forms/banks.go:16"}, patterntest.TypedFuncFindings(t, NewCacheKeyCoarserThanFetchKeyRule(), map[string]string{
		"forms/banks.go": `package forms

type key struct {
	country, method, kind string
}

type Client struct{}

func (c *Client) Banks(country, method, kind string) ([]string, error) { return nil, nil }

type Admin struct{ client *Client }

func (a *Admin) banks(seen map[key]bool) map[string][]string {
	result := make(map[string][]string)
	for k := range seen {
		if _, ok := result[k.country]; ok {
			continue
		}
		banks, err := a.client.Banks(k.country, k.method, k.kind)
		if err != nil {
			continue
		}
		result[k.country] = banks
	}
	return result
}

func (a *Admin) exact(seen map[key]bool) map[key][]string {
	result := make(map[key][]string)
	for k := range seen {
		banks, err := a.client.Banks(k.country, k.method, k.kind)
		if err != nil {
			continue
		}
		result[k] = banks
	}
	return result
}

func (a *Admin) perCountry(seen map[key]bool) map[string][]string {
	result := make(map[string][]string)
	for k := range seen {
		banks, err := a.client.Banks(k.country, "", "")
		if err != nil {
			continue
		}
		result[k.country] = banks
	}
	return result
}
`,
	}))
}

// The value kept under a field of the key belongs to an item looked up by its
// id, so nothing fetched for the first key answers for another.
func TestCacheKeyCoarserThanFetchKeyMemberValue(t *testing.T) {
	patterntest.AssertWanted(t, NewCacheKeyCoarserThanFetchKeyRule(), `package app

import (
	"errors"
	"fmt"
)

type key struct {
	group int64
	index int
}

type item struct {
	Index int
	Owner string
}

type shelf struct{ names []string }

func (s *shelf) Load(group int64, index int) error { return nil }

func fetch(group int64, index int) (string, error)     { return "", nil }
func list(group int64, index int) ([]string, error)    { return nil, nil }
func fill(group int64, index int, out *item) error     { return nil }
func ping(group int64, index int) (bool, error) { return false, nil }
func number(group int64, index int) (int, error) { return 0, nil }
func each(group int64, index int, visit func(string)) error { return nil }

func owners(table map[key]map[int]bool, items map[int]item) error {
	owners := map[int64]string{}
	for key, set := range table {
		for id := range set {
			item := items[id]
			if item.Index != key.index {
				return fmt.Errorf("group %d, index %d: item %d has index %d", key.group, key.index, id, item.Index)
			}
			if was := owners[key.group]; was != "" && was != item.Owner {
				return fmt.Errorf("group %d: %s and %s", key.group, was, item.Owner)
			}
			owners[key.group] = item.Owner
		}
	}
	return nil
}

// The owner is known before the check, in a variable of its own.
func ownersByName(table map[key]map[int]bool, items []item) error {
	owners := map[int64]string{}
	for key, set := range table {
		for id := range set {
			owner := items[id].Owner
			if was, ok := owners[key.group]; ok && was != owner {
				return fmt.Errorf("group %d, index %d: %s and %s", key.group, key.index, was, owner)
			}
			owners[key.group] = owner
		}
	}
	return nil
}

// Whatever is not plainly a member's own value is taken for the fetched one.
func chosenByFetch(table map[key]bool) error {
	kept := map[int64]string{}
	for k := range table {
		if _, ok := kept[k.group]; ok { // want
			continue
		}
		up, err := ping(k.group, k.index)
		if err != nil {
			return err
		}
		state := "down"
		if up {
			state = "up"
		}
		kept[k.group] = state
	}
	return nil
}

func filledByPointer(table map[key]bool) error {
	kept := map[int64]*item{}
	for k := range table {
		if _, ok := kept[k.group]; ok { // want
			continue
		}
		it := &item{}
		if err := fill(k.group, k.index, it); err != nil {
			return err
		}
		kept[k.group] = it
	}
	return nil
}

func visited(table map[key]bool) error {
	kept := map[int64][]string{}
	for k := range table {
		if _, ok := kept[k.group]; ok { // want
			continue
		}
		if err := each(k.group, k.index, func(name string) { kept[k.group] = append(kept[k.group], name) }); err != nil {
			return err
		}
	}
	return nil
}

func counted(table map[key]bool) error {
	kept := map[int64]int{}
	for k := range table {
		if _, ok := kept[k.group]; ok { // want
			continue
		}
		found, err := list(k.group, k.index)
		if err != nil {
			return err
		}
		n := 0
		for range found {
			n++
		}
		kept[k.group] = n
	}
	return nil
}

func membersFetched(table map[key]map[int]bool, items map[int]string) error {
	kept := map[int64]string{}
	for k, set := range table {
		for id := range set {
			if _, ok := kept[k.group]; ok { // want
				continue
			}
			name, err := fetch(k.group, k.index)
			if err != nil {
				return err
			}
			items[id] = name
			kept[k.group] = items[id]
		}
	}
	return nil
}

func membersLoaded(table map[key]map[int]bool, load func(int64, int, map[int]string) error) error {
	items := map[int]string{}
	kept := map[int64]string{}
	for k, set := range table {
		for id := range set {
			if _, ok := kept[k.group]; ok { // want
				continue
			}
			if err := load(k.group, k.index, items); err != nil {
				return err
			}
			kept[k.group] = items[id]
		}
	}
	return nil
}

func memberLoadsItself(table map[key]map[int]bool, shelves map[int]*shelf) error {
	kept := map[int64][]string{}
	for k, set := range table {
		for id := range set {
			if _, ok := kept[k.group]; ok { // want
				continue
			}
			s := shelves[id]
			if err := s.Load(k.group, k.index); err != nil {
				return err
			}
			kept[k.group] = s.names
		}
	}
	return nil
}

func memberByAddress(table map[key]map[int]bool, items map[int]item) error {
	kept := map[int64]item{}
	for k, set := range table {
		for id := range set {
			if _, ok := kept[k.group]; ok { // want
				continue
			}
			it := items[id]
			p := &it
			owner, err := fetch(k.group, k.index)
			if err != nil {
				return err
			}
			p.Owner = owner
			kept[k.group] = it
		}
	}
	return nil
}

func memberAdded(table map[key]map[int]bool, names map[int]string) error {
	kept := map[int64]string{}
	for k, set := range table {
		var all string
		for id := range set {
			if _, ok := kept[k.group]; ok { // want
				continue
			}
			if _, err := fetch(k.group, k.index); err != nil {
				return err
			}
			all += names[id]
			kept[k.group] = all
		}
	}
	return nil
}

func memberCounted(table map[key]map[int]bool, items map[int]item) error {
	kept := map[int64]int{}
	for k, set := range table {
		for id := range set {
			if _, ok := kept[k.group]; ok { // want
				continue
			}
			up, err := ping(k.group, k.index)
			if err != nil {
				return err
			}
			it := items[id]
			if up {
				it.Index++
			}
			kept[k.group] = it.Index
		}
	}
	return nil
}

func memberFoundInResult(table map[key]map[int]bool, items map[int]item) error {
	kept := map[int64]string{}
	for k, set := range table {
		for range set {
			if _, ok := kept[k.group]; ok { // want
				continue
			}
			found, err := list(k.group, k.index)
			if err != nil {
				return err
			}
			for at := range found {
				kept[k.group] = items[at].Owner
			}
		}
	}
	return nil
}

func memberByResult(table map[key]map[int]bool, items map[int]item) error {
	kept := map[int64]string{}
	for k, set := range table {
		for range set {
			if _, ok := kept[k.group]; ok { // want
				continue
			}
			at, err := number(k.group, k.index)
			if err != nil {
				return err
			}
			kept[k.group] = items[at].Owner
		}
	}
	return nil
}

func memberOfResult(table map[key]map[int]bool, loaded func(int64, int) map[int]item) error {
	kept := map[int64]string{}
	for k, set := range table {
		for id := range set {
			if _, ok := kept[k.group]; ok { // want
				continue
			}
			up, err := ping(k.group, k.index)
			if err != nil {
				return err
			}
			if up {
				kept[k.group] = loaded(k.group, k.index)[id].Owner
			}
		}
	}
	return nil
}

func memberStoredLast(table map[key]map[int]bool, items map[int]item) error {
	kept := map[int64]string{}
	for k, set := range table {
		for id := range set {
			if _, ok := kept[k.group]; ok { // want
				continue
			}
			owner, err := fetch(k.group, k.index)
			if err != nil {
				return err
			}
			kept[k.group] = owner
			if owner == "" {
				kept[k.group] = items[id].Owner
			}
		}
	}
	return nil
}

func memberOfElement(table map[key][]item) error {
	kept := map[int64]string{}
	for k, found := range table {
		for at := range found {
			if _, ok := kept[k.group]; ok { // want
				continue
			}
			if _, err := fetch(k.group, k.index); err != nil {
				return err
			}
			kept[k.group] = found[at].Owner
		}
	}
	return nil
}

func memberDeclared(table map[key]map[int]bool, items map[int]item) error {
	kept := map[int64]string{}
	for k, set := range table {
		for id := range set {
			if _, ok := kept[k.group]; ok { // want
				continue
			}
			up, err := ping(k.group, k.index)
			if err != nil {
				return err
			}
			var owner string
			if up {
				owner = items[id].Owner
			}
			kept[k.group] = owner
		}
	}
	return nil
}

func cached(table map[key]bool) error {
	kept := map[int64]string{}
	for k := range table {
		if _, ok := kept[k.group]; ok { // want
			continue
		}
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return fmt.Errorf("group %d, index %d: %w", k.group, k.index, err)
		}
		kept[k.group] = owner
	}
	return nil
}

// The check does not help: the other keys of the group are not fetched.
func checkedThenSkipped(table map[key]string) error {
	kept := map[int64]string{}
	for k, owner := range table {
		if was, ok := kept[k.group]; ok { // want
			if was != owner {
				return errors.New("two owners")
			}
			continue
		}
		kept[k.group] = owner
		if _, err := fetch(k.group, k.index); err != nil {
			return err
		}
	}
	return nil
}

func markedDone(table map[key]bool) error {
	done := map[int64]bool{}
	for k := range table {
		if done[k.group] { // want
			continue
		}
		done[k.group] = true
		if _, err := fetch(k.group, k.index); err != nil {
			return err
		}
	}
	return nil
}

func markedWithRecord(table map[key]bool) error {
	done := map[int64]item{}
	for k := range table {
		if _, ok := done[k.group]; ok { // want
			continue
		}
		done[k.group] = item{Owner: "done"}
		if _, err := fetch(k.group, k.index); err != nil {
			return err
		}
	}
	return nil
}

func walked(table map[key]bool) error {
	kept := map[int64]string{}
	for k := range table {
		if _, ok := kept[k.group]; ok { // want
			continue
		}
		found, err := list(k.group, k.index)
		if err != nil {
			return err
		}
		for _, name := range found {
			kept[k.group] = name
		}
	}
	return nil
}

func filled(table map[key]bool) error {
	kept := map[int64]item{}
	for k := range table {
		if _, ok := kept[k.group]; ok { // want
			continue
		}
		var it item
		if err := fill(k.group, k.index, &it); err != nil {
			return err
		}
		kept[k.group] = it
	}
	return nil
}

func filledItself(table map[key]bool) error {
	kept := map[int64]*shelf{}
	for k := range table {
		if _, ok := kept[k.group]; ok { // want
			continue
		}
		s := &shelf{}
		if err := s.Load(k.group, k.index); err != nil {
			return err
		}
		kept[k.group] = s
	}
	return nil
}

func partSet(table map[key]bool) error {
	kept := map[int64][]item{}
	for k := range table {
		if _, ok := kept[k.group]; ok { // want
			continue
		}
		var owner, err = fetch(k.group, k.index)
		if err != nil {
			return err
		}
		its := make([]item, 1)
		its[0].Owner = owner
		kept[k.group] = its
	}
	return nil
}

func wholeKey(table map[key]bool, load func(key) string) error {
	kept := map[int64]string{}
	for k := range table {
		if _, ok := kept[k.group]; ok { // want
			continue
		}
		kept[k.group] = load(k)
		if _, err := fetch(k.group, k.index); err != nil {
			return err
		}
	}
	return nil
}

// One of the two stores keeps the fetched value.
func storedTwice(table map[key]bool, none string) error {
	kept := map[int64]string{}
	for k := range table {
		if _, ok := kept[k.group]; ok { // want
			continue
		}
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return err
		}
		kept[k.group] = owner
		if owner == "" {
			kept[k.group] = none
		}
	}
	return nil
}
`)
}

// A containment match on the option's name returns the first option that
// fits; an exact match and a match that refuses a second fit are fine.
func TestFuzzyMatchReturnsFirstCandidate(t *testing.T) {
	assert.Equal(t, []string{"banks/indexed.go:10", "banks/resolve.go:18", "banks/resolve.go:36"}, patterntest.TypedFuncFindings(t, NewFuzzyMatchReturnsFirstCandidateRule(), map[string]string{
		"banks/resolve.go": `package banks

import "strings"

type Option struct{ ID, Name string }

func normalize(s string) string { return strings.ToLower(s) }

func Resolve(name string, opts []Option) (string, bool) {
	target := normalize(name)
	for _, o := range opts {
		if normalize(o.Name) == target {
			return o.ID, true
		}
	}
	for _, o := range opts {
		n := normalize(o.Name)
		if n != "" && (strings.Contains(n, target) || strings.Contains(target, n)) {
			return o.ID, true
		}
	}
	return "", false
}

func Unique(name string, opts []Option) (string, bool) {
	match := ""
	for _, o := range opts {
		if strings.Contains(normalize(o.Name), name) {
			if match != "" {
				return "", false
			}
			match = o.ID
		}
	}
	for _, o := range opts {
		if strings.HasPrefix(o.Name, name) {
			return o.ID, true
		}
	}
	return match, match != ""
}

func Allowed(path string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}
`,
		// A loop by index reads the option through a local bound to it.
		"banks/indexed.go": `package banks

import "strings"

func ResolveIndexed(name string, opts []Option) (string, bool) {
	target := normalize(name)
	for i := range opts {
		o := &opts[i]
		n := normalize(o.Name)
		if strings.Contains(n, target) {
			return o.ID, true
		}
	}
	return "", false
}
`,
	}))
}

// The pair's rate is parsed and refused before the pair is compared with
// the wanted one: a broken rate of another pair fails the lookup. The
// fixed order and a function not called per element are fine.
func TestLookupValidatesBeforeMatchFilter(t *testing.T) {
	assert.Equal(t, []string{"fx/pairs.go:24"}, patterntest.TypedFuncFindings(t, NewLookupValidatesBeforeMatchFilterRule(), map[string]string{
		"fx/pairs.go": `package fx

import (
	"fmt"
	"strings"

	"github.com/shopspring/decimal"
)

type Rate struct{ Pair, Value string }

func pairRate(pair, value, from, to string) (decimal.Decimal, bool, error) {
	parts := strings.Split(pair, "/")
	if len(parts) != 2 {
		return decimal.Decimal{}, false, nil
	}
	rate, err := decimal.NewFromString(value)
	if err != nil {
		return decimal.Decimal{}, false, fmt.Errorf("parse %q: %w", value, err)
	}
	if rate.IsZero() {
		return decimal.Decimal{}, false, fmt.Errorf("zero rate %q", pair)
	}
	if strings.EqualFold(parts[0], from) && strings.EqualFold(parts[1], to) {
		return rate, true, nil
	}
	return decimal.Decimal{}, false, nil
}

func matchFirst(pair, value, from, to string) (decimal.Decimal, bool, error) {
	parts := strings.Split(pair, "/")
	if len(parts) != 2 || !strings.EqualFold(parts[0], from) || !strings.EqualFold(parts[1], to) {
		return decimal.Decimal{}, false, nil
	}
	rate, err := decimal.NewFromString(value)
	if err != nil {
		return decimal.Decimal{}, false, fmt.Errorf("parse %q: %w", value, err)
	}
	return rate, true, nil
}

func single(value, from string) (decimal.Decimal, bool, error) {
	rate, err := decimal.NewFromString(value)
	if err != nil {
		return decimal.Decimal{}, false, err
	}
	if from == "x" {
		return rate, true, nil
	}
	return decimal.Decimal{}, false, nil
}

func Find(rates []Rate, from, to string) (decimal.Decimal, error) {
	_, _, _ = single("1", from)
	for _, r := range rates {
		rate, ok, err := pairRate(r.Pair, r.Value, from, to)
		if err != nil {
			return decimal.Decimal{}, err
		}
		if ok {
			return rate, nil
		}
		if rate, ok, err = matchFirst(r.Pair, r.Value, from, to); ok && err == nil {
			return rate, nil
		}
	}
	return decimal.Decimal{}, fmt.Errorf("not found")
}
`,
	}))
}

// Two fields of one form group share a label; the same label in another
// group's list and distinct labels are fine.
func TestDuplicateKeyInDefinitionList(t *testing.T) {
	assert.Equal(t, []string{"forms/fields.go:14"}, patterntest.DeployFindings(t, "duplicate-key-in-definition-list", map[string]string{
		"forms/fields.go": `package forms

type Field struct{ Label, Name string }

type Group struct {
	Title  string
	Fields []Field
}

var india = []Group{
	{Title: "Receiver", Fields: []Field{
		{Label: "Account Number", Name: "accountNumber"},
		{Label: "Bank Branch Code", Name: "corporateBranchCode"},
		{Label: "Bank Branch Code", Name: "branchCode"},
	}},
	{Title: "Sender", Fields: []Field{
		{Label: "Bank Branch Code", Name: "senderBranchCode"},
	}},
}
`,
		"forms/fields_test.go": `package forms

var cases = []Field{{Name: "a"}, {Name: "a"}}
`,
	}))
}
