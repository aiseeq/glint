package crossrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/gorules"
	"github.com/aiseeq/glint/pkg/rules/patterns/httprules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/patterns/timerules"
	"github.com/stretchr/testify/assert"
)

// A calendar date cut from a time in the process's zone shifts by a day
// around midnight depending on where the binary runs; a date stored or
// compared with UTC-based dates takes it UTC.
func TestDateFromLocalClock(t *testing.T) {
	assert.Equal(t, []string{"ledger/ledger.go:23", "ledger/ledger.go:24", "ledger/ledger.go:26"}, patterntest.TypedFuncFindings(t, timerules.NewDateFromLocalClockRule(), map[string]string{
		"ledger/ledger.go": `package ledger

import "time"

type Transfer struct {
	ID        string    ` + "`db:\"id\"`" + `
	Timestamp time.Time ` + "`db:\"timestamp\"`" + `
}

type Window struct {
	From time.Time
}

type Entry struct {
	Date string
}

const stamp = "2006-01-02 15:04:05"

func record(tr *Transfer, w Window, loc *time.Location) []Entry {
	now := time.Now()
	entries := []Entry{
		{Date: time.Now().Format("2006-01-02")},
		{Date: time.Now().AddDate(0, 0, -1).Format(time.DateOnly)},
		{Date: time.Now().UTC().Format("2006-01-02")},
		{Date: now.Format("2006-01-02")},
		{Date: now.UTC().Format("2006-01-02")},
		{Date: time.Now().In(loc).Format("2006-01-02")},
		{Date: time.Now().Format(stamp)},
		{Date: w.From.Format("2006-01-02")},
		{Date: tr.Timestamp.Format("2006-01-02")},
		{Date: tr.Timestamp.UTC().Format("2006-01-02")},
	}
	return entries
}
`,
	}))
}

// A validator that fills defaults into the zero fields of what it checks
// restores the default over the operator's choice when an update path calls
// it: a cleared field comes back.
func TestValidatorFillsDefaultsOnUpdate(t *testing.T) {
	assert.Equal(t, []string{"core/core.go:32"}, patterntest.TypedFuncFindings(t, gorules.NewValidatorFillsDefaultsOnUpdateRule(), map[string]string{
		"core/core.go": `package core

import "errors"

const defaultZone = "UTC"

type Account struct {
	ID       string
	Limit    float64
	Zone     string
	Currency string
}

type Service struct{}

func (s *Service) save(a *Account) error { return nil }

func (s *Service) CreateAccount(a *Account) error {
	if err := validateAccount(a); err != nil {
		return err
	}
	return s.save(a)
}

func (s *Service) UpdateAccount(a *Account) error {
	if a.ID == "" {
		return errors.New("id is required")
	}
	if err := checkCurrency(a); err != nil {
		return err
	}
	if err := validateAccount(a); err != nil {
		return err
	}
	return s.save(a)
}

func validateAccount(a *Account) error {
	if a.Limit == 0 {
		a.Limit = 30
	}
	if a.Zone == "" {
		a.Zone = defaultZone
	}
	if a.Limit < 0 {
		return errors.New("limit must be positive")
	}
	return nil
}

func checkCurrency(a *Account) error {
	if a.Currency == "" {
		return errors.New("currency is required")
	}
	return nil
}
`,
	}))
}

// A date glued into a reference or a file name, or only logged, carries the
// host's day harmlessly.
func TestDateFromLocalClockText(t *testing.T) {
	assert.Empty(t, patterntest.TypedFuncFindings(t, timerules.NewDateFromLocalClockRule(), map[string]string{
		"refs/refs.go": `package refs

import (
	"fmt"
	"log/slog"
	"time"
)

func Reference(id string) string {
	return "REF-" + time.Now().Format("20060102") + "-" + id
}

func StateFile(dir string) string {
	today := time.Now().Format("2006-01-02")
	slog.Info("state file", "day", today)
	return fmt.Sprintf("%s/state-%s.json", dir, today)
}
`,
	}))
}

// An update handler that decodes value fields and builds the entity from
// scratch overwrites every field the request left out with its zero value.
func TestUpdateHandlerResetsOmittedFields(t *testing.T) {
	assert.Equal(t, []string{"api/api.go:46"}, patterntest.TypedFuncFindings(t, httprules.NewUpdateHandlerResetsOmittedFieldsRule(), map[string]string{
		"api/api.go": `package api

import (
	"encoding/json"
	"net/http"
)

type Position struct {
	ID     string
	Name   string
	Amount float64
	Status string
}

func NewPosition(name string, amount float64) *Position {
	return &Position{Name: name, Amount: amount}
}

type Service struct{}

func (s *Service) UpdatePosition(p *Position) error         { return nil }
func (s *Service) GetPosition(id string) (*Position, error) { return &Position{ID: id}, nil }

type Router struct{ svc *Service }

type updateRequest struct {
	Name   string  ` + "`json:\"name\"`" + `
	Amount float64 ` + "`json:\"amount\"`" + `
	Status string  ` + "`json:\"status\"`" + `
}

type patchRequest struct {
	Name   *string  ` + "`json:\"name\"`" + `
	Amount *float64 ` + "`json:\"amount\"`" + `
}

func (r *Router) update(w http.ResponseWriter, req *http.Request) {
	var body updateRequest
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	pos := NewPosition(body.Name, body.Amount)
	pos.ID = req.PathValue("id")
	pos.Status = body.Status
	if err := r.svc.UpdatePosition(pos); err != nil {
		http.Error(w, "update failed", http.StatusInternalServerError)
	}
}

func (r *Router) updateLoaded(w http.ResponseWriter, req *http.Request) {
	var body updateRequest
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	pos, err := r.svc.GetPosition(req.PathValue("id"))
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	pos.Name = body.Name
	_ = r.svc.UpdatePosition(pos)
}

func (r *Router) patch(w http.ResponseWriter, req *http.Request) {
	var body patchRequest
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	pos := &Position{ID: req.PathValue("id")}
	if body.Name != nil {
		pos.Name = *body.Name
	}
	_ = r.svc.UpdatePosition(pos)
}
`,
	}))
}
