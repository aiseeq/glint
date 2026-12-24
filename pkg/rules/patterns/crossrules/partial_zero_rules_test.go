package crossrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/concurrencyrules"
	"github.com/aiseeq/glint/pkg/rules/patterns/dbrules"
	"github.com/aiseeq/glint/pkg/rules/patterns/httprules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/patterns/moneyrules"
	"github.com/stretchr/testify/assert"
)

// An unlink that returns the entity untouched when a secondary record is
// missing answers "unlinked" while the entity still carries the link.
func TestUnlinkNoopReportsSuccess(t *testing.T) {
	assert.Equal(t, []string{"links/links.go:31", "links/links.go:34"}, patterntest.TypedFuncFindings(t, httprules.NewUnlinkNoopReportsSuccessRule(), map[string]string{
		"links/links.go": `package links

import (
	"context"
	"fmt"
)

type Tx struct {
	ID         string
	PositionID *string
}

type Record struct{ Allocation *string }

type Service struct{}

func (s *Service) GetTx(ctx context.Context, id string) (*Tx, error)         { return nil, nil }
func (s *Service) GetRecord(ctx context.Context, id string) (*Record, error) { return nil, nil }
func (s *Service) Detach(ctx context.Context, id string) error               { return nil }

func (s *Service) UnlinkTxFromPosition(ctx context.Context, id string) (*Tx, error) {
	tx, err := s.GetTx(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("get: %w", err)
	}
	rec, err := s.GetRecord(ctx, id)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return tx, nil
	}
	if rec.Allocation == nil {
		return tx, nil
	}
	if err := s.Detach(ctx, id); err != nil {
		return nil, err
	}
	return tx, nil
}

func (s *Service) UnlinkChecked(ctx context.Context, id string) (*Tx, error) {
	tx, err := s.GetTx(ctx, id)
	if err != nil {
		return nil, err
	}
	if tx.PositionID == nil {
		return tx, nil
	}
	rec, err := s.GetRecord(ctx, id)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return tx, nil
	}
	return tx, s.Detach(ctx, id)
}

func (s *Service) RemoveTxFromPosition(ctx context.Context, id string) (*Tx, error) {
	tx, err := s.GetTx(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := s.Detach(ctx, id); err != nil {
		return nil, err
	}
	return tx, nil
}
`,
	}))
}

// A value priced only in the cases of a switch with no default is zero for
// every other asset, and the zero goes into the total.
func TestValuationZeroWhenNoCaseMatches(t *testing.T) {
	assert.Equal(t, []string{"prices/total.go:18"}, patterntest.TypedFuncFindings(t, moneyrules.NewValuationZeroWhenNoCaseMatchesRule(), map[string]string{
		"prices/total.go": `package prices

import (
	"strings"

	"github.com/shopspring/decimal"
)

type Balance struct {
	Kind   string
	Symbol string
	Amount decimal.Decimal
}

func Total(balances []Balance, nativePrice decimal.Decimal) decimal.Decimal {
	total := decimal.Zero
	for _, b := range balances {
		usdValue := decimal.Zero
		usdPrice := decimal.Zero
		switch {
		case b.Kind == "native":
			usdPrice = nativePrice
			usdValue = b.Amount.Mul(nativePrice)
		case strings.EqualFold(b.Symbol, "USDC"):
			usdPrice = decimal.NewFromInt(1)
			usdValue = b.Amount
		}
		total = total.Add(usdValue.Add(usdPrice.Sub(usdPrice)))
	}
	return total
}

func WithDefault(balances []Balance, nativePrice decimal.Decimal, lookup func(string) decimal.Decimal) decimal.Decimal {
	total := decimal.Zero
	for _, b := range balances {
		usdValue := decimal.Zero
		switch {
		case b.Kind == "native":
			usdValue = b.Amount.Mul(nativePrice)
		case strings.EqualFold(b.Symbol, "USDC"):
			usdValue = b.Amount
		default:
			usdValue = b.Amount.Mul(lookup(b.Symbol))
		}
		total = total.Add(usdValue)
	}
	return total
}

func Discount(tier string, amount decimal.Decimal) decimal.Decimal {
	discount := decimal.Zero
	switch tier {
	case "gold":
		discount = amount.Div(decimal.NewFromInt(10))
	case "silver":
		discount = amount.Div(decimal.NewFromInt(20))
	}
	return amount.Sub(discount)
}
`,
	}))
}

// One loop merges the colliding keys of one map and overwrites them in its
// sibling: the second entry of a key silently replaces the first.
func TestSiblingMapOverwritesOnCollision(t *testing.T) {
	assert.Equal(t, []string{"tokens/split.go:25"}, patterntest.TypedFuncFindings(t, concurrencyrules.NewSiblingMapOverwritesOnCollisionRule(), map[string]string{
		"tokens/split.go": `package tokens

import "github.com/shopspring/decimal"

type Token struct {
	Chain, Symbol, Protocol, Kind string
	Value                         decimal.Decimal
}

type key struct{ chain, symbol string }

func Split(items []Token) (map[key]Token, map[key]Token) {
	wallet := make(map[key]Token)
	protocol := make(map[key]Token)
	for _, t := range items {
		k := key{t.Chain, t.Symbol}
		if t.Kind == "wallet" {
			if existing, ok := wallet[k]; ok {
				t.Value = existing.Value.Add(t.Value)
			}
			wallet[k] = t
			continue
		}
		pk := key{t.Chain, t.Symbol + "@" + t.Protocol}
		protocol[pk] = t
	}
	return wallet, protocol
}

func Both(items []Token) (map[key]Token, map[key]Token) {
	wallet := make(map[key]Token)
	protocol := make(map[key]Token)
	for _, t := range items {
		k := key{t.Chain, t.Symbol}
		if existing, ok := wallet[k]; ok {
			t.Value = existing.Value.Add(t.Value)
		}
		wallet[k] = t
		if existing, ok := protocol[k]; ok {
			t.Value = existing.Value.Add(t.Value)
		}
		protocol[k] = t
	}
	return wallet, protocol
}
`,
	}))
}

// A decimal product carried through a loop without rounding grows its
// mantissa by every factor's digits: dozens of quotients make it hundreds of
// digits long, and every operation on it slows down.
func TestDecimalProductUnrounded(t *testing.T) {
	assert.Equal(t, []string{"growth/growth.go:12"}, patterntest.TypedFuncFindings(t, moneyrules.NewDecimalProductUnroundedRule(), map[string]string{
		"growth/growth.go": `package growth

import "github.com/shopspring/decimal"

type Step struct{ Start, End decimal.Decimal }

var one = decimal.NewFromInt(1)

func Compound(steps []Step) decimal.Decimal {
	growth := one
	for _, s := range steps {
		growth = growth.Mul(s.End.Div(s.Start))
	}
	return growth
}

func Rounded(steps []Step) decimal.Decimal {
	growth := one
	for _, s := range steps {
		growth = growth.Mul(s.End.Div(s.Start)).Round(18)
	}
	return growth
}

func Doubling(n int) decimal.Decimal {
	v := one
	for i := 0; i < n; i++ {
		v = v.Mul(decimal.NewFromInt(2))
	}
	return v
}

func Scale(d decimal.Decimal) decimal.Decimal {
	ten := decimal.NewFromInt(10)
	for d.LessThan(one) {
		d = d.Mul(ten)
	}
	return d
}
`,
	}))
}

// The position of an item in a provider's list is not its identity: when the
// list changes order, a key built from the ordinal moves stored history onto
// another item.
func TestOrdinalInPersistentKey(t *testing.T) {
	assert.Equal(t, []string{"provider/items.go:36"}, patterntest.TypedFuncFindings(t, dbrules.NewOrdinalInPersistentKeyRule(), map[string]string{
		"provider/items.go": `package provider

import "fmt"

type Token struct {
	ID string ` + "`json:\"id\"`" + `
}

type Item struct {
	Name   string  ` + "`json:\"name\"`" + `
	Tokens []Token ` + "`json:\"tokens\"`" + `
}

type Protocol struct {
	ID    string ` + "`json:\"id\"`" + `
	Items []Item ` + "`json:\"items\"`" + `
}

func protocolTokens(p Protocol) []string {
	var ids []string
	for i := range p.Items {
		ids = append(ids, itemTokens(p.ID, i, &p.Items[i])...)
	}
	return ids
}

func itemTokens(protocolID string, itemIndex int, item *Item) []string {
	var ids []string
	for _, t := range item.Tokens {
		ids = append(ids, sourceID(protocolID, itemIndex, t))
	}
	return ids
}

func sourceID(protocolID string, itemIndex int, t Token) string {
	return fmt.Sprintf("p:%s:%d:%s", protocolID, itemIndex, t.ID)
}

func labels(names []string) []string {
	var out []string
	for i, n := range names {
		out = append(out, rowKey(i, n))
	}
	return out
}

func rowKey(index int, name string) string {
	return fmt.Sprintf("%d-%s", index, name)
}
`,
	}))
}

// A converter that takes the first movement of the wallet and breaks keeps one
// leg of a transaction that moved several coins.
func TestConverterKeepsFirstLeg(t *testing.T) {
	assert.Equal(t, []string{"chain/convert.go:25", "chain/convert.go:38", "chain/indexed.go:8"}, patterntest.TypedFuncFindings(t, moneyrules.NewConverterKeepsFirstLegRule(), map[string]string{
		"chain/convert.go": `package chain

import "github.com/shopspring/decimal"

type Change struct {
	Owner  string
	Coin   string
	Amount decimal.Decimal
}

type Block struct {
	Digest  string
	Changes []Change
}

type Tx struct {
	Hash   string
	Coin   string
	Amount decimal.Decimal
}

func Convert(wallet string, b *Block) *Tx {
	var amount decimal.Decimal
	var coin string
	for _, c := range b.Changes {
		if c.Owner == wallet {
			amount = c.Amount
			coin = c.Coin
			break
		}
	}
	return &Tx{Hash: b.Digest, Coin: coin, Amount: amount}
}

func ConvertSigned(wallet string, b *Block) *Tx {
	direction := "out"
	var amount decimal.Decimal
	for _, c := range b.Changes {
		if c.Owner == wallet {
			if c.Coin != "" {
				direction = "in"
			}
			amount = c.Amount
			break
		}
	}
	return &Tx{Hash: b.Digest, Coin: direction, Amount: amount}
}

func ConvertAll(wallet string, b *Block) []*Tx {
	var out []*Tx
	for _, c := range b.Changes {
		if c.Owner == wallet {
			out = append(out, &Tx{Hash: b.Digest, Coin: c.Coin, Amount: c.Amount})
		}
	}
	return out
}

func Owner(wallet string, b *Block) *Change {
	var found *Change
	for i := range b.Changes {
		if b.Changes[i].Owner == wallet {
			found = &b.Changes[i]
			break
		}
	}
	return found
}
`,
		// A loop by index compares the leg through a local bound to it.
		"chain/indexed.go": `package chain

import "github.com/shopspring/decimal"

func ConvertIndexed(wallet string, b *Block) *Tx {
	var amount decimal.Decimal
	var coin string
	for i := range b.Changes {
		c := &b.Changes[i]
		if c.Owner == wallet {
			amount = c.Amount
			coin = c.Coin
			break
		}
	}
	return &Tx{Hash: b.Digest, Coin: coin, Amount: amount}
}
`,
	}))
}

// A variable of the package outlives the loop wherever it is declared: files
// are parsed at once, so its position may lie on either side of the loop.
func TestLoopRulesSeePackageVariableDeclaredBelow(t *testing.T) {
	assert.Equal(t, []string{"growth/growth.go:9"}, patterntest.TypedFuncFindings(t, moneyrules.NewDecimalProductUnroundedRule(), map[string]string{
		"growth/growth.go": `package growth

import "github.com/shopspring/decimal"

type Step struct{ Start, End decimal.Decimal }

func Compound(steps []Step) decimal.Decimal {
	for _, s := range steps {
		growth = growth.Mul(s.End.Div(s.Start))
	}
	return growth
}

var growth = decimal.NewFromInt(1)
`,
	}))
	assert.Equal(t, []string{"chain/convert.go:21"}, patterntest.TypedFuncFindings(t, moneyrules.NewConverterKeepsFirstLegRule(), map[string]string{
		"chain/convert.go": `package chain

import "github.com/shopspring/decimal"

type Change struct {
	Owner, Coin string
	Amount      decimal.Decimal
}

type Block struct {
	Digest  string
	Changes []Change
}

type Tx struct {
	Hash, Coin string
	Amount     decimal.Decimal
}

func Convert(wallet string, b *Block) *Tx {
	for _, c := range b.Changes {
		if c.Owner == wallet {
			amount = c.Amount
			coin = c.Coin
			break
		}
	}
	return &Tx{Hash: b.Digest, Coin: coin, Amount: amount}
}

var (
	amount decimal.Decimal
	coin   string
)
`,
	}))
}
