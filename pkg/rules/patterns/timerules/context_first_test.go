package timerules

import (
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/core"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func analyzeContextFirst(t *testing.T, source string) []*core.Violation {
	t.Helper()
	return NewContextFirstRule().AnalyzeFile(rulestest.GoFile(t, "service.go", source))
}

func TestContextFirstReportsManufacturedContext(t *testing.T) {
	violations := analyzeContextFirst(t, `package service

import "context"

type Service struct{ repo Repo }

type Repo interface {
	Save(ctx context.Context, address string) error
}

func (s *Service) SyncChainWallet(address string) error {
	ctx := context.Background()
	return s.repo.Save(ctx, address)
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 12, violations[0].Line)
	assert.Contains(t, violations[0].Message, "Service.SyncChainWallet")
}

// A generic receiver (Cache[T]) still names the method as "Cache.Refresh".
func TestContextFirstNamesGenericReceiver(t *testing.T) {
	violations := analyzeContextFirst(t, `package service

import "context"

type Cache[T any] struct{ repo Repo }

type Repo interface {
	Save(ctx context.Context, address string) error
}

func (c *Cache[T]) Refresh(address string) error {
	ctx := context.Background()
	return c.repo.Save(ctx, address)
}
`)

	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "Cache.Refresh")
}

// The context handed straight to the call is the same mistake written shorter.
func TestContextFirstReportsInlineBackground(t *testing.T) {
	violations := analyzeContextFirst(t, `package service

import "context"

type Service struct{ repo Repo }

type Repo interface {
	Save(ctx context.Context, address string) error
}

func (s *Service) SyncChainWallet(address string) error {
	return s.repo.Save(context.TODO(), address)
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 12, violations[0].Line)
}

// A deadline on top of a fresh root is still a fresh root.
func TestContextFirstSeesThroughWithTimeout(t *testing.T) {
	violations := analyzeContextFirst(t, `package service

import (
	"context"
	"time"
)

type Service struct{ repo Repo }

type Repo interface {
	Save(ctx context.Context, address string) error
}

func (s *Service) SyncChainWallet(address string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return s.repo.Save(ctx, address)
}
`)

	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "SyncChainWallet")
}

// Repro for the false positives that made this rule unusable: a pure function
// has nothing to cancel, whatever its name looks like.
func TestContextFirstIgnoresPureFunctions(t *testing.T) {
	violations := analyzeContextFirst(t, `package service

type Service struct{ wallets []string }

func DetectChainType(address string) string {
	if address == "" {
		return "unknown"
	}
	return "evm"
}

func (s *Service) MemberCount() int {
	return len(s.wallets)
}

func (s *Service) SyncChainWallet(address string) error {
	if address == "" {
		return nil
	}
	return nil
}
`)

	assert.Empty(t, violations)
}

// A function that already accepts a context is context-background's business.
func TestContextFirstIgnoresFunctionWithContextParam(t *testing.T) {
	violations := analyzeContextFirst(t, `package service

import "context"

type Service struct{ repo Repo }

type Repo interface {
	Save(ctx context.Context, address string) error
}

func (s *Service) SyncChainWallet(ctx context.Context, address string) error {
	return s.repo.Save(context.Background(), address)
}
`)

	assert.Empty(t, violations)
}

// An entry point has to build the root context somewhere.
func TestContextFirstIgnoresEntryPoints(t *testing.T) {
	violations := analyzeContextFirst(t, `package service

import "context"

type Repo interface {
	Save(ctx context.Context, address string) error
}

var repo Repo

func main() {
	_ = repo.Save(context.Background(), "addr")
}

func init() {
	_ = repo.Save(context.Background(), "addr")
}
`)

	assert.Empty(t, violations)
}

// A goroutine outliving the call cannot inherit the caller's context.
func TestContextFirstIgnoresBackgroundGoroutine(t *testing.T) {
	violations := analyzeContextFirst(t, `package service

import "context"

type Service struct{ repo Repo }

type Repo interface {
	Save(ctx context.Context, address string) error
}

func (s *Service) StartWorker() {
	go func() {
		_ = s.repo.Save(context.Background(), "addr")
	}()
}
`)

	assert.Empty(t, violations)
}

// A context created and never passed anywhere cancels nothing downstream.
func TestContextFirstIgnoresUnusedContext(t *testing.T) {
	violations := analyzeContextFirst(t, `package service

import "context"

func Placeholder() bool {
	ctx := context.Background()
	return ctx != nil
}
`)

	assert.Empty(t, violations)
}

// Repro from projectA: a scheduler started here and stopped elsewhere keeps its own
// context, because the call that starts it does not own its lifetime.
func TestContextFirstIgnoresLongLivedServiceContext(t *testing.T) {
	violations := analyzeContextFirst(t, `package service

import "context"

type Scheduler interface {
	Run(ctx context.Context)
}

type Factory struct {
	scheduler Scheduler
	cancel    context.CancelFunc
}

func (f *Factory) StartScheduler() {
	schedulerCtx, schedulerCancel := context.WithCancel(context.Background())
	f.cancel = schedulerCancel
	f.scheduler.Run(schedulerCtx)
}
`)

	assert.Empty(t, violations)
}

// Repro from projectA: graceful shutdown in package main builds its own timeout
// context because the context above it is already cancelled.
func TestContextFirstIgnoresPackageMain(t *testing.T) {
	violations := NewContextFirstRule().AnalyzeFile(rulestest.GoFile(t, "main.go", `package main

import (
	"context"
	"time"
)

type Server interface {
	Shutdown(ctx context.Context) error
}

func handleServiceShutdown(server Server) error {
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer shutdownCancel()
	return server.Shutdown(shutdownCtx)
}
`))

	assert.Empty(t, violations)
}

func TestContextFirstMetadata(t *testing.T) {
	rule := NewContextFirstRule()
	assert.Equal(t, "context-first", rule.Name())
	assert.Equal(t, "patterns", rule.Category())
	assert.Equal(t, core.SeverityMedium, rule.DefaultSeverity())
}

// One typed check decides whether a function takes a context: an aliased
// import is still context.Context, and a `_ context.Context` parameter still
// means the function accepts one (what it does with it is context-background's
// business).
func TestContextFirstTypedContextParams(t *testing.T) {
	violations := rulestest.RunRuleOnFiles(t, NewContextFirstRule(), map[string]string{"service/service.go": `package service

import stdctx "context"

type Repo interface {
	Save(ctx stdctx.Context, address string) error
}

type Service struct{ repo Repo }

func (s *Service) Sync(address string) error {
	return s.repo.Save(stdctx.Background(), address)
}

func (s *Service) Discard(_ stdctx.Context, address string) error {
	return s.repo.Save(stdctx.Background(), address)
}
`})
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "Service.Sync")
}

// The context handed on is the one the variable holds at the call.
func TestContextFirst_ContextReplaced(t *testing.T) {
	const src = `package p

import "context"

type S struct{ ctx context.Context }

func work(context.Context) {}

func (s *S) F() {
	ctx := context.Background()
	BODY
}
`
	for body, want := range map[string]int{"work(ctx)": 1, "ctx = s.ctx; work(ctx)": 0, "work(ctx); ctx = s.ctx; work(ctx)": 1} {
		assert.Len(t, NewContextFirstRule().AnalyzeFile(rulestest.GoFile(t, "p/p.go", strings.Replace(src, "BODY", body, 1))), want, body)
	}
}
