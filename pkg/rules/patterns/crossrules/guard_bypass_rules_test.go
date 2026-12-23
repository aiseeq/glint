package crossrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/errrules"
	"github.com/aiseeq/glint/pkg/rules/patterns/httprules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/patterns/shellrules"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// A request field named as a credential that the handler only tests for
// presence: any non-empty signature passes, nothing verifies it.
func TestCredentialPresenceOnly(t *testing.T) {
	file := rulestest.GoFile(t, "api/auth.go", `package api

import (
	"encoding/json"
	"net/http"
)

type service interface {
	Connect(wallet string) error
	Verify(wallet, signature string) error
}

func login(w http.ResponseWriter, r *http.Request, s service) {
	var req struct {
		Wallet    string `+"`json:\"wallet\"`"+`
		Signature string `+"`json:\"signature\"`"+`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return
	}
	if req.Signature == "" {
		http.Error(w, "signature required", http.StatusBadRequest)
		return
	}
	_ = s.Connect(req.Wallet)
}

func verified(w http.ResponseWriter, r *http.Request, s service) {
	var req struct {
		Wallet    string
		Signature string
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return
	}
	if req.Signature == "" {
		return
	}
	_ = s.Verify(req.Wallet, req.Signature)
}

type loginRequest struct {
	Wallet string
	Token  string
}

func (l loginRequest) check() error { return nil }

func wholeValue(r *http.Request, s service) {
	var req loginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return
	}
	if len(req.Token) == 0 {
		return
	}
	_ = req.check()
}

func notCredential(r *http.Request, s service) {
	var req struct{ Wallet, Comment string }
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return
	}
	if req.Comment == "" {
		return
	}
	_ = s.Connect(req.Wallet)
}
`)
	assert.Equal(t, []string{"api/auth.go:21"}, patterntest.FoundLines(httprules.NewCredentialPresenceOnlyRule().AnalyzeFile(file)))
}

// A rejection that runs only while an optional dependency is set: with the
// dependency missing, the dangerous value goes through.
func TestNilDependencySkipsRejection(t *testing.T) {
	file := rulestest.GoFile(t, "deposit/provider.go", `package deposit

import (
	"errors"
	"fmt"
	"net/http"
)

type registry interface{ IsContract(address string) bool }

type Provider struct {
	registry registry
	metrics  interface{ Inc() }
}

func (p *Provider) address(addr string) (string, error) {
	if p.registry != nil && p.registry.IsContract(addr) {
		return "", fmt.Errorf("address %s is a contract", addr)
	}
	return addr, nil
}

func (p *Provider) serve(w http.ResponseWriter, addr string) {
	if p.registry != nil && p.registry.IsContract(addr) {
		http.Error(w, "contract", http.StatusBadRequest)
		return
	}
}

func (p *Provider) count() error {
	if p.metrics != nil {
		p.metrics.Inc()
	}
	return nil
}

func (p *Provider) required(addr string) error {
	if p.registry == nil {
		return errors.New("registry not configured")
	}
	if p.registry.IsContract(addr) {
		return errors.New("contract")
	}
	return nil
}

func (p *Provider) noRejection(addr string) error {
	if p.registry != nil && p.registry.IsContract(addr) {
		return nil
	}
	return nil
}

type Lock struct{ LockedBy *Actor }

type Actor struct{ ID string }

func (a *Actor) IsValid() bool { return a.ID != "" }

func (l Lock) Validate() error {
	if l.LockedBy != nil && !l.LockedBy.IsValid() {
		return errors.New("invalid actor")
	}
	return nil
}

type named interface{ Pkg() *Actor }

func fromPackage(fn named) error {
	if fn.Pkg() != nil && fn.Pkg().IsValid() {
		return errors.New("from a package")
	}
	return nil
}

type Factory struct{ adminRouter interface{ Service() any } }

func build() (any, error) { return nil, nil }

func (f *Factory) register() error {
	if f.adminRouter != nil && f.adminRouter.Service() != nil {
		if _, err := build(); err != nil {
			return fmt.Errorf("build: %w", err)
		}
	}
	return nil
}
`)
	assert.Equal(t, []string{"deposit/provider.go:17", "deposit/provider.go:24"},
		patterntest.FoundLines(errrules.NewNilDependencySkipsRejectionRule().AnalyzeFile(file)))
}

// A safety guard that lists the environments where it refuses lets every
// other value through — an unset or misspelled environment included; and a
// switch that takes an empty setting for development skips the restriction
// when the setting is missing.
func TestEnvironmentCheckFailsOpen(t *testing.T) {
	file := rulestest.GoFile(t, "store/reset.go", `package store

import (
	"errors"
	"strings"
)

type Repo struct{ environment string }

func (r *Repo) Reset() error {
	if r.environment == "production" || r.environment == "staging" {
		return errors.New("reset is forbidden here")
	}
	return nil
}

func (r *Repo) ResetAllowed() error {
	if r.environment != "test" && r.environment != "development" {
		return errors.New("reset is allowed in test and development only")
	}
	return nil
}

func (r *Repo) Cookies() bool {
	if r.environment == "production" {
		return true
	}
	return false
}

type Config struct{ BaseDomain string; Origins []string }

func sanitize(c *Config) {
	base := c.BaseDomain
	if base == "" || base == "app.local" {
		return
	}
	kept := c.Origins[:0]
	for _, origin := range c.Origins {
		if !strings.Contains(origin, ".local") {
			kept = append(kept, origin)
		}
	}
	c.Origins = kept
}

func trim(c *Config) {
	if c.BaseDomain == "" {
		return
	}
	c.BaseDomain = strings.TrimSpace(c.BaseDomain)
}
`)
	assert.Equal(t, []string{"store/reset.go:11", "store/reset.go:35"},
		patterntest.FoundLines(shellrules.NewEnvironmentCheckFailsOpenRule().AnalyzeFile(file)))
}
