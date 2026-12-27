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

// Every key of a group must give one value, and a difference is refused at
// once: nothing kept for the first key answers for another.
func TestCacheKeyCoarserThanFetchKeyConsistencyCheck(t *testing.T) {
	patterntest.AssertWanted(t, NewCacheKeyCoarserThanFetchKeyRule(), `package app

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

type key struct {
	group int64
	index int
}

type item struct {
	Index int
	Owner string
}

func fetch(group int64, index int) (string, error) { return "", nil }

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

// The values are fetched, every one of them, and compared.
func fetchedOwners(table map[key]bool) (map[int64]string, error) {
	owners := map[int64]string{}
	for k := range table {
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return nil, err
		}
		was, ok := owners[k.group]
		if ok && was != owner {
			return nil, errors.New("two owners")
		}
		owners[k.group] = owner
	}
	return owners, nil
}

func cached(table map[key]bool) (map[int64]string, error) {
	owners := map[int64]string{}
	for k := range table {
		if _, ok := owners[k.group]; ok { // want
			continue
		}
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return nil, fmt.Errorf("group %d, index %d: %w", k.group, k.index, err)
		}
		owners[k.group] = owner
	}
	return owners, nil
}

// The difference is noticed but the value of the first key stays.
func loggedOnly(table map[key]bool) map[int64]string {
	owners := map[int64]string{}
	for k := range table {
		owner, err := fetch(k.group, k.index)
		if err != nil {
			continue
		}
		if was := owners[k.group]; was != "" && was != owner { // want
			fmt.Println("two owners", k.group)
			continue
		}
		owners[k.group] = owner
	}
	return owners
}

// The first key of a group answers for the others before the check is reached.
func skippedBeforeCheck(table map[key]bool, fast bool) (map[int64]string, error) {
	owners := map[int64]string{}
	for k := range table {
		if _, ok := owners[k.group]; ok && fast { // want
			continue
		}
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return nil, err
		}
		if was, ok := owners[k.group]; ok && was != owner {
			return nil, errors.New("two owners")
		}
		owners[k.group] = owner
	}
	return owners, nil
}

// The last key of a group answers for the others.
func overwritten(table map[key]bool) (map[int64]string, error) {
	owners := map[int64]string{}
	for k := range table {
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return nil, err
		}
		owners[k.group] = owner // want
	}
	return owners, nil
}

func lists(table map[key]bool, load func(int64, int) ([]string, error)) (map[int64][]string, error) {
	kept := map[int64][]string{}
	for k := range table {
		list, err := load(k.group, k.index)
		if err != nil {
			return nil, err
		}
		if was, ok := kept[k.group]; ok {
			if !slices.Equal(was, list) {
				return nil, fmt.Errorf("group %d: %v and %v", k.group, kept[k.group], list)
			}
		}
		kept[k.group] = list
	}
	return kept, nil
}

func moments(table map[key]bool, load func(int64, int) (time.Time, error)) (map[int64]time.Time, error) {
	kept := map[int64]time.Time{}
	for k := range table {
		at, err := load(k.group, k.index)
		if err != nil {
			return nil, err
		}
		if was, ok := kept[k.group]; ok && !was.Equal(at) {
			return nil, errors.New("two moments")
		}
		kept[k.group] = at
	}
	return kept, nil
}

// A shared prefix does not make two owners one.
func prefixCompared(table map[key]bool) (map[int64]string, error) {
	owners := map[int64]string{}
	for k := range table {
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return nil, err
		}
		if was := owners[k.group]; !strings.HasPrefix(owner, was) { // want
			return nil, errors.New("two owners")
		}
		owners[k.group] = owner
	}
	return owners, nil
}

// The kept value is compared with something else than the fetched one.
func otherCompared(table map[key]bool, wanted string) (map[int64]string, error) {
	owners := map[int64]string{}
	for k := range table {
		if was, ok := owners[k.group]; ok { // want
			if was != wanted {
				return nil, errors.New("not the wanted owner")
			}
			continue
		}
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return nil, err
		}
		owners[k.group] = owner
	}
	return owners, nil
}
`)
}

// A lookup that answers without an error value, and a comparison that lets a
// difference through, leave the kept value answering for other keys.
func TestCacheKeyCoarserThanFetchKeyUncheckedDifference(t *testing.T) {
	patterntest.AssertWanted(t, NewCacheKeyCoarserThanFetchKeyRule(), `package app

import (
	"errors"
	"fmt"
)

type key struct {
	group int64
	index int
}

type rateKey struct{ from, to string }

type bank struct{ Name string }

func fetch(group int64, index int) (string, error) { return "", nil }
func rate(from, to string) (float64, bool)         { return 0, false }
func banks(from, to string) []bank                 { return nil }
func compatible(a, b string) bool                  { return true }

// A lookup with ok, skipped by from alone.
func ratesOK(seen map[rateKey]bool) (map[string]float64, error) {
	out := map[string]float64{}
	for k := range seen {
		if _, ok := out[k.from]; ok { // want
			continue
		}
		r, ok := rate(k.from, k.to)
		if !ok {
			return nil, fmt.Errorf("no rate from %s to %s", k.from, k.to)
		}
		out[k.from] = r
	}
	return out, nil
}

// The fetch returns a slice, an empty one is an error.
func banksEmpty(seen map[rateKey]bool) (map[string][]bank, error) {
	out := map[string][]bank{}
	for k := range seen {
		if _, ok := out[k.from]; ok { // want
			continue
		}
		list := banks(k.from, k.to)
		if len(list) == 0 {
			return nil, fmt.Errorf("no banks for %s %s", k.from, k.to)
		}
		out[k.from] = list
	}
	return out, nil
}

// The value comes from the table by the whole key.
func fromTable(seen map[rateKey]bool, table map[rateKey]float64) (map[string]float64, error) {
	out := map[string]float64{}
	for k := range seen {
		if _, ok := out[k.from]; ok { // want
			continue
		}
		r, ok := table[k]
		if !ok {
			return nil, fmt.Errorf("no rate from %s to %s", k.from, k.to)
		}
		out[k.from] = r
	}
	return out, nil
}

// The check works in strict mode only, the last key wins otherwise.
func strictIf(table map[key]bool, strict bool) (map[int64]string, error) {
	owners := map[int64]string{}
	for k := range table {
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return nil, err
		}
		if strict {
			if was, ok := owners[k.group]; ok && was != owner { // want
				return nil, errors.New("two owners")
			}
		}
		owners[k.group] = owner
	}
	return owners, nil
}

// Same, in one condition.
func strictAnd(table map[key]bool, strict bool) (map[int64]string, error) {
	owners := map[int64]string{}
	for k := range table {
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return nil, err
		}
		if was, ok := owners[k.group]; ok && strict && was != owner { // want
			return nil, errors.New("two owners")
		}
		owners[k.group] = owner
	}
	return owners, nil
}

// A difference ends the walk without an error.
func silentReturn(table map[key]bool) map[int64]string {
	owners := map[int64]string{}
	for k := range table {
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return nil
		}
		if was, ok := owners[k.group]; ok && was != owner { // want
			return owners
		}
		owners[k.group] = owner
	}
	return owners
}

// One read both skips the fetch and is compared.
func readTwice(table map[key]bool, verify bool, use func(string)) error {
	owners := map[int64]string{}
	for k := range table {
		was, ok := owners[k.group] // want
		if ok && !verify {
			use(was)
			continue
		}
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return err
		}
		if ok && was != owner {
			return errors.New("two owners")
		}
		owners[k.group] = owner
	}
	return nil
}

// A local helper that is not an equality.
func helperNotEqual(table map[key]bool) (map[int64]string, error) {
	owners := map[int64]string{}
	for k := range table {
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return nil, err
		}
		if was, ok := owners[k.group]; ok && !compatible(was, owner) { // want
			return nil, errors.New("not compatible")
		}
		owners[k.group] = owner
	}
	return owners, nil
}

// The closure returns, the loop goes on.
func closureReturns(table map[key]bool) map[int64]string {
	owners := map[int64]string{}
	for k := range table {
		func() {
			owner, err := fetch(k.group, k.index)
			if err != nil {
				return
			}
			if was, ok := owners[k.group]; ok && was != owner { // want
				return
			}
			owners[k.group] = owner
		}()
	}
	return owners
}

// An empty answer is let through and overwrites.
func emptyThrough(table map[key]bool) (map[int64]string, error) {
	owners := map[int64]string{}
	for k := range table {
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return nil, err
		}
		if was := owners[k.group]; was != "" && owner != "" && was != owner { // want
			return nil, errors.New("two owners")
		}
		owners[k.group] = owner
	}
	return owners, nil
}

// The fetch without an error result, the error built by a constructor.
func ownError(seen map[rateKey]bool) (map[string]float64, error) {
	out := map[string]float64{}
	for k := range seen {
		if _, ok := out[k.from]; !ok { // want
			r, found := rate(k.from, k.to)
			if !found {
				return nil, newRateError(k.from, k.to)
			}
			out[k.from] = r
		}
	}
	return out, nil
}

func newRateError(from, to string) error { return errors.New(from + to) }

// A difference ends the walk with a nil error.
func nilReturn(table map[key]bool) (map[int64]string, error) {
	owners := map[int64]string{}
	for k := range table {
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return nil, err
		}
		if was, ok := owners[k.group]; ok && was != owner { // want
			return owners, nil
		}
		owners[k.group] = owner
	}
	return owners, nil
}

// The kept value is read once more, to skip the fetch.
func readAgain(table map[key]bool, fast bool) (map[int64]string, error) {
	owners := map[int64]string{}
	for k := range table {
		if fast && owners[k.group] != "" { // want
			continue
		}
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return nil, err
		}
		if was, ok := owners[k.group]; ok && was != owner {
			return nil, errors.New("two owners")
		}
		owners[k.group] = owner
	}
	return owners, nil
}

// The kept value is replaced before the check in the other branch.
func replacedInElse(table map[key]bool) (map[int64]string, error) {
	owners := map[int64]string{}
	for k := range table {
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return nil, err
		}
		was, ok := owners[k.group] // want
		if !ok {
			owners[k.group] = owner
		} else {
			owners[k.group] = owner
		}
		if was != "" && was != owner {
			return nil, errors.New("two owners")
		}
	}
	return owners, nil
}

// The store in one branch comes before the check.
func storedFirst(table map[key]bool, fast bool) (map[int64]string, error) {
	owners := map[int64]string{}
	for k := range table {
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return nil, err
		}
		if fast {
			owners[k.group] = owner // want
			continue
		}
		if was, ok := owners[k.group]; ok && was != owner {
			return nil, errors.New("two owners")
		}
		owners[k.group] = owner
	}
	return owners, nil
}
`)
}

// A way around the check from inside of it leaves the first value too.
func TestCacheKeyCoarserThanFetchKeyWayAroundCheck(t *testing.T) {
	patterntest.AssertWanted(t, NewCacheKeyCoarserThanFetchKeyRule(), `package app

import (
	"errors"
	"log"
)

type key struct {
	group int64
	index int
}

var errTwo = errors.New("two owners")

func fetch(group int64, index int) (string, error) { return "", nil }
func register(group int64, index int) error        { return nil }

// The lenient mode leaves the first value.
func lenient(table map[key]bool, lax bool) (map[int64]string, error) {
	owners := map[int64]string{}
	for k := range table {
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return nil, err
		}
		if was, ok := owners[k.group]; ok && was != owner { // want
			if lax {
				log.Printf("group %d: %s and %s", k.group, was, owner)
				continue
			}
			return nil, errTwo
		}
		owners[k.group] = owner
	}
	return owners, nil
}

// A skip inside the presence branch, before the check.
func skipInside(table map[key]bool, fast bool) (map[int64]string, error) {
	owners := map[int64]string{}
	for k := range table {
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return nil, err
		}
		if was, ok := owners[k.group]; ok { // want
			if fast {
				continue
			}
			if was != owner {
				return nil, errTwo
			}
		}
		owners[k.group] = owner
	}
	return owners, nil
}

// The call by the whole key is made for the first index only.
func registerFirst(table map[key]string) error {
	owners := map[int64]string{}
	for k, owner := range table {
		if was, ok := owners[k.group]; !ok { // want
			if err := register(k.group, k.index); err != nil {
				return err
			}
			owners[k.group] = owner
		} else if was != owner {
			return errTwo
		}
	}
	return nil
}

// The same call after the check.
func registerFirstEarly(table map[key]string) error {
	owners := map[int64]string{}
	for k, owner := range table {
		was, ok := owners[k.group] // want
		if ok && was != owner {
			return errTwo
		}
		if !ok {
			if err := register(k.group, k.index); err != nil {
				return err
			}
			owners[k.group] = owner
		}
	}
	return nil
}

// The closure's error is only logged.
func closureLogged(table map[key]bool) map[int64]string {
	owners := map[int64]string{}
	for k := range table {
		err := func() error {
			owner, err := fetch(k.group, k.index)
			if err != nil {
				return err
			}
			if was, ok := owners[k.group]; ok && was != owner { // want
				return errTwo
			}
			owners[k.group] = owner
			return nil
		}()
		if err != nil {
			log.Print(err)
		}
	}
	return owners
}

// Another value stored after the check.
func otherStore(table map[key]bool, other func(int64, int) (string, error)) (map[int64]string, error) {
	owners := map[int64]string{}
	for k := range table {
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return nil, err
		}
		if was, ok := owners[k.group]; ok && was != owner { // want
			return nil, errTwo
		}
		if owner == "" {
			spare, err := other(k.group, k.index)
			if err != nil {
				return nil, err
			}
			owners[k.group] = spare
			continue
		}
		owners[k.group] = owner
	}
	return owners, nil
}

// The kept value is used inside the presence branch.
func usedInside(table map[key]bool, use func(string)) error {
	owners := map[int64]string{}
	for k := range table {
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return err
		}
		if was, ok := owners[k.group]; ok { // want
			if owner == "" {
				use(was)
				continue
			}
			if was != owner {
				return errTwo
			}
		}
		owners[k.group] = owner
	}
	return nil
}
`)
}

// The other ways to write the check of a group with one value.
func TestCacheKeyCoarserThanFetchKeyCheckForms(t *testing.T) {
	patterntest.AssertWanted(t, NewCacheKeyCoarserThanFetchKeyRule(), `package app

import "errors"

type key struct {
	group int64
	index int
}

var errTwo = errors.New("two owners")

func fetch(group int64, index int) (string, error) { return "", nil }

func elseIf(table map[key]bool, owners map[int64]string) error {
	for k := range table {
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return err
		}
		if was, ok := owners[k.group]; !ok {
			owners[k.group] = owner
		} else if was != owner {
			return errTwo
		}
	}
	return nil
}

func elseBlock(table map[key]bool, owners map[int64]string) error {
	for k := range table {
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return err
		}
		if owners[k.group] == "" {
			owners[k.group] = owner
		} else {
			if owner != owners[k.group] {
				return errTwo
			}
		}
	}
	return nil
}

func equal(a, b string) bool { return a == b }

func inCase(table map[key]bool, owners map[int64]string, mode int) error {
	for k := range table {
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return err
		}
		switch mode {
		case 1:
			if was, ok := owners[k.group]; ok && !equal(was, owner) {
				return errTwo
			}
			owners[k.group] = owner
		}
	}
	return nil
}

func builtBefore(table map[key]bool, owners map[int64]string) error {
	for k := range table {
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return err
		}
		if was, ok := owners[k.group]; ok && was != owner {
			two := errTwo
			return two
		}
		owners[k.group] = owner
	}
	return nil
}

func missingFirst(table map[key]bool, owners map[int64]string) error {
	for k := range table {
		owner, err := fetch(k.group, k.index)
		if err != nil {
			return err
		}
		was, ok := owners[k.group]
		if !ok {
			owners[k.group] = owner
			continue
		}
		if was != owner {
			return errTwo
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
