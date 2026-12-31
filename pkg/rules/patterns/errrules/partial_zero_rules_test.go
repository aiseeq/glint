package errrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/stretchr/testify/assert"
)

// A sync that persists rows and then reports a later step's failures together
// with them is a partial success: a caller that drops the rows on the error
// loses what was written.
func TestPartialResultsDroppedOnError(t *testing.T) {
	assert.Equal(t, []string{"sync/run.go:9"}, patterntest.TypedFuncFindings(t, NewPartialResultsDroppedOnErrorRule(), map[string]string{
		"sync/sync.go": `package sync

import (
	"errors"
	"fmt"
)

type Result struct{ New int }

type Service struct{}

func (s *Service) Sync(account string) ([]*Result, error) {
	var results []*Result
	results = append(results, &Result{New: 1})
	return results, s.reconcile(account, results)
}

func (s *Service) reconcile(account string, results []*Result) error {
	var errs []error
	for _, r := range results {
		if r.New < 0 {
			errs = append(errs, fmt.Errorf("%s: negative", account))
		}
	}
	return errors.Join(errs...)
}

func (s *Service) Load(account string) ([]*Result, error) {
	var out []*Result
	var errs []error
	out = append(out, &Result{})
	if account == "" {
		errs = append(errs, errors.New("empty"))
	}
	return out, errors.Join(errs...)
}

func (s *Service) Plain(account string) ([]*Result, error) {
	out := []*Result{{}}
	return out, fmt.Errorf("plain %s", account)
}
`,
		"sync/run.go": `package sync

import "log"

func (s *Service) Run(accounts []string) int {
	total := 0
	for _, account := range accounts {
		results, err := s.Sync(account)
		if err != nil {
			log.Println("sync failed", err)
			continue
		}
		for _, r := range results {
			total += r.New
		}
	}
	return total
}

func (s *Service) Propagate(account string) (int, error) {
	results, err := s.Load(account)
	if err != nil {
		return 0, err
	}
	return len(results), nil
}

func (s *Service) Counted(account string) int {
	results, err := s.Sync(account)
	if err != nil {
		log.Println("partial", len(results))
		return len(results)
	}
	return len(results)
}

func (s *Service) Whole(account string) int {
	results, err := s.Plain(account)
	if err != nil {
		return 0
	}
	return len(results)
}
`,
	}))
}

// A batch over independent items that already skips some failed items but
// returns on another failure leaves every later item unprocessed.
func TestBatchAbortsOnItemError(t *testing.T) {
	assert.Equal(t, []string{"batch/run.go:24"}, patterntest.TypedFuncFindings(t, NewBatchAbortsOnItemErrorRule(), map[string]string{
		"batch/run.go": `package batch

import (
	"context"
	"errors"
	"fmt"
)

var errNotFound = errors.New("not found")

type client interface {
	Status(ctx context.Context, id string) (string, error)
	Mark(ctx context.Context, id, status string) error
}

func Reconcile(ctx context.Context, c client, ids []string) (int, error) {
	corrected := 0
	for _, id := range ids {
		status, err := c.Status(ctx, id)
		if errors.Is(err, errNotFound) {
			continue
		}
		if err != nil {
			return corrected, fmt.Errorf("status %s: %w", id, err)
		}
		if err := c.Mark(ctx, id, "seen"); err != nil {
			return corrected, err
		}
		if err := c.Mark(ctx, id, status); err != nil {
			failures := 0
			_ = failures
			continue
		}
		corrected++
	}
	return corrected, nil
}

func Strict(ctx context.Context, c client, ids []string) (int, error) {
	done := 0
	for _, id := range ids {
		if err := c.Mark(ctx, id, "x"); err != nil {
			return done, err
		}
		done++
	}
	return done, nil
}

func Collected(ctx context.Context, c client, ids []string) (int, error) {
	done := 0
	var failures []error
	for _, id := range ids {
		if err := c.Mark(ctx, id, "x"); err != nil {
			failures = append(failures, err)
			continue
		}
		done++
		if err := ctx.Err(); err != nil {
			return done, errors.Join(append(failures, err)...)
		}
	}
	return done, errors.Join(failures...)
}

func NoProgress(ctx context.Context, c client, ids []string) (int, error) {
	for _, id := range ids {
		_, err := c.Status(ctx, id)
		if errors.Is(err, errNotFound) {
			continue
		}
		if err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}
`,
	}))
}

// A batch that leaves some items out with a report (no match, an ambiguous
// match) treats its items as independent too: a write failure of one item's
// part, returned with the progress, stops every later item.
func TestBatchAbortsOnItemErrorAfterReportedSkip(t *testing.T) {
	assert.Equal(t, []string{"link/indexed.go:18", "link/run.go:36", "link/run.go:67"}, patterntest.TypedFuncFindings(t, NewBatchAbortsOnItemErrorRule(), map[string]string{
		"link/run.go": `package link

import (
	"context"
	"log/slog"
)

type Row struct{ ID string }

type Position struct{ ID string }

type Match struct {
	Position  *Position
	Ambiguous bool
}

type store interface {
	Find(ctx context.Context, rows []*Row) (Match, error)
	Link(ctx context.Context, row *Row, positionID string) (bool, error)
}

type Service struct {
	store  store
	logger *slog.Logger
}

func (s *Service) reportAmbiguous(rows []*Row) {
	s.logger.Warn("ambiguous", "rows", len(rows))
}

func (s *Service) LinkGroups(ctx context.Context, groups map[string][]*Row) (int, error) {
	var linked int
	for _, rows := range groups {
		match, err := s.store.Find(ctx, rows)
		if err != nil {
			return linked, err
		}
		if match.Position == nil {
			if match.Ambiguous {
				s.reportAmbiguous(rows)
			}
			continue
		}
		for _, row := range rows {
			changed, err := s.store.Link(ctx, row, match.Position.ID)
			if err != nil {
				return linked, err
			}
			if changed {
				linked++
			}
		}
	}
	return linked, nil
}

func (s *Service) LinkParts(ctx context.Context, groups map[string][]*Row) (int, error) {
	var linked int
	for _, rows := range groups {
		if len(rows) == 0 {
			s.logger.Warn("empty group")
			continue
		}
		for _, row := range rows {
			changed, err := s.store.Link(ctx, row, "p")
			if err != nil {
				return linked, err
			}
			if changed {
				linked++
			}
		}
	}
	return linked, nil
}

func (s *Service) PlainSkip(ctx context.Context, groups map[string][]*Row) (int, error) {
	var linked int
	for _, rows := range groups {
		if len(rows) == 0 {
			continue
		}
		for _, row := range rows {
			changed, err := s.store.Link(ctx, row, "p")
			if err != nil {
				return linked, err
			}
			if changed {
				linked++
			}
		}
	}
	return linked, nil
}

func (s *Service) OtherList(ctx context.Context, groups map[string][]*Row, extra []*Row) (int, error) {
	var linked int
	for _, rows := range groups {
		if len(rows) == 0 {
			s.logger.Warn("empty group")
			continue
		}
		linked += len(rows)
	}
	for _, row := range extra {
		if _, err := s.store.Link(ctx, row, "p"); err != nil {
			return linked, err
		}
	}
	return linked, nil
}
`,
		// A loop by index reaches the parts through a local bound to the item.
		"link/indexed.go": `package link

import "context"

type Group struct{ Rows []*Row }

func (s *Service) LinkIndexed(ctx context.Context, groups []Group) (int, error) {
	var linked int
	for i := range groups {
		g := &groups[i]
		if len(g.Rows) == 0 {
			s.logger.Warn("empty group")
			continue
		}
		for _, row := range g.Rows {
			changed, err := s.store.Link(ctx, row, "p")
			if err != nil {
				return linked, err
			}
			if changed {
				linked++
			}
		}
	}
	return linked, nil
}
`,
	}))
}

// A periodic pass running two unrelated checks returns on the first one's
// failure: the second check is silent whenever the first fails.
func TestIndependentChecksAbortTogether(t *testing.T) {
	assert.Equal(t, []string{"monitor/monitor.go:22"}, patterntest.TypedFuncFindings(t, NewIndependentChecksAbortTogetherRule(), map[string]string{
		"monitor/monitor.go": `package monitor

import (
	"context"
	"log"
)

type Alert struct{}

type Monitor struct{}

func (m *Monitor) CheckYields(ctx context.Context) ([]Alert, error) { return nil, nil }
func (m *Monitor) CheckPegs(ctx context.Context) ([]Alert, error)   { return nil, nil }
func (m *Monitor) Load(ctx context.Context) (string, error)         { return "", nil }
func (m *Monitor) Use(ctx context.Context, s string) ([]Alert, error) { return nil, nil }
func (m *Monitor) notify(ctx context.Context, alerts []Alert)       {}

func (m *Monitor) Start(ctx context.Context) {
	go func() {
		for range make(chan struct{}) {
			yields, err := m.CheckYields(ctx)
			if err != nil {
				log.Println("yields failed", err)
				return
			}
			m.notify(ctx, yields)
			pegs, err := m.CheckPegs(ctx)
			if err != nil {
				log.Println("pegs failed", err)
				return
			}
			m.notify(ctx, pegs)
		}
	}()
}

func (m *Monitor) Dependent(ctx context.Context) {
	name, err := m.Load(ctx)
	if err != nil {
		log.Println("load failed", err)
		return
	}
	m.notify(ctx, nil)
	alerts, err := m.Use(ctx, name)
	if err != nil {
		log.Println("use failed", err)
		return
	}
	m.notify(ctx, alerts)
}

func (m *Monitor) Propagates(ctx context.Context) error {
	yields, err := m.CheckYields(ctx)
	if err != nil {
		return err
	}
	m.notify(ctx, yields)
	pegs, err := m.CheckPegs(ctx)
	if err != nil {
		return err
	}
	m.notify(ctx, pegs)
	return nil
}
`,
	}))
}

// A handler answers the request with its failure: the steps make one response,
// and nobody waits for the second without the first. A pass a handler starts,
// or a branch that only logs, answers nobody.
func TestIndependentChecksAbortTogether_Handler(t *testing.T) {
	assert.Equal(t, []string{"api/api.go:36"}, patterntest.TypedFuncFindings(t, NewIndependentChecksAbortTogetherRule(), map[string]string{
		"api/api.go": `package api

import (
	"log"
	"net/http"
)

type API struct{}

func (a *API) links() ([]string, error)                 { return nil, nil }
func (a *API) marks() ([]string, error)                 { return nil, nil }
func (a *API) fail(w http.ResponseWriter, err error)    {}
func (a *API) add(items []string, more []string)        {}
func (a *API) send(w http.ResponseWriter, i []string)   {}

func (a *API) Feed(w http.ResponseWriter, r *http.Request) {
	var items []string
	links, err := a.links()
	if err != nil {
		a.fail(w, err)
		return
	}
	a.add(items, links)
	marks, err := a.marks()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	a.add(items, marks)
	a.send(w, items)
}

func (a *API) Refresh(w http.ResponseWriter, r *http.Request) {
	go func() {
		links, err := a.links()
		if err != nil {
			log.Println(err)
			return
		}
		a.add(nil, links)
		marks, err := a.marks()
		if err != nil {
			log.Println(err)
			return
		}
		a.add(nil, marks)
	}()
	w.WriteHeader(202)
}
`,
	}))
}

// A zero passed for a parameter the callee returns as the answer of a case
// makes that case always answer zero.
func TestZeroArgumentAnsweredByCallee(t *testing.T) {
	assert.Equal(t, []string{"fees/fees.go:26"}, patterntest.TypedFuncFindings(t, NewZeroArgumentAnsweredByCalleeRule(), map[string]string{
		"fees/fees.go": `package fees

import "github.com/shopspring/decimal"

func basis(kind string, assets, committed, called decimal.Decimal) decimal.Decimal {
	switch kind {
	case "assets":
		return assets
	case "committed":
		return committed
	case "called":
		return called
	default:
		return assets
	}
}

func valueOr(v *decimal.Decimal, fallback decimal.Decimal) decimal.Decimal {
	if v == nil {
		return fallback
	}
	return *v
}

func Fee(kind string, assets decimal.Decimal, v *decimal.Decimal) decimal.Decimal {
	b := basis(kind, assets, decimal.Zero, decimal.Zero)
	return b.Add(valueOr(v, decimal.Zero))
}
`,
	}))
}

// A variable of the package outlives the loop wherever it is declared: files
// are parsed at once, so its position may lie on either side of the loop.
func TestBatchAbortsOnItemErrorCountsInPackageVariable(t *testing.T) {
	assert.Equal(t, []string{"batch/run.go:17"}, patterntest.TypedFuncFindings(t, NewBatchAbortsOnItemErrorRule(), map[string]string{
		"batch/run.go": `package batch

import "errors"

var errNotFound = errors.New("not found")

type client interface{ Mark(id string) error }

func Reconcile(c client, ids []string) (int, error) {
	for _, id := range ids {
		err := c.Mark(id)
		if errors.Is(err, errNotFound) {
			continue
		}
		if err != nil {
			// The items after this one stay unmarked.
			return corrected, err
		}
		corrected++
	}
	return corrected, nil
}

var corrected int
`,
	}))
}
