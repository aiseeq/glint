package dbrules

import (
	"sort"
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/core"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestQueryInLoopRule_Metadata(t *testing.T) {
	rule := NewQueryInLoopRule()
	assert.Equal(t, "query-in-loop", rule.Name())
	assert.Equal(t, "patterns", rule.Category())
	assert.Equal(t, core.SeverityMedium, rule.DefaultSeverity())
}

// queryInLoopModule holds the receivers the cases call. The receiver's name
// says "repository"; whether a call can reach a database is decided by the
// package its concrete type comes from.
var queryInLoopModule = map[string]string{
	// A repository over database/sql.
	"store/store.go": `package store

import "database/sql"

type UserRepo struct{ db *sql.DB }

func (r *UserRepo) GetByID(id string) (string, error) {
	var name string
	err := r.db.QueryRow("SELECT name FROM users WHERE id = $1", id).Scan(&name)
	return name, err
}

// IsConflict classifies an error: nothing to query with.
func IsConflict(err error) bool { return err != nil }
`,
	// A repository whose own package only reaches the database through a
	// project package in between.
	"dbconn/dbconn.go": `package dbconn

import "database/sql"

type Conn struct{ DB *sql.DB }
`,
	"orders/orders.go": `package orders

import "example.com/rulestest/dbconn"

type Repo struct{ conn *dbconn.Conn }

func (r *Repo) Load(id string) error { _ = r.conn; _ = id; return nil }
`,
	// A store backed by a remote API.
	"remote/remote.go": `package remote

import "net/http"

type Store struct{ client *http.Client }

func (s *Store) Fetch(id string) error { _ = s.client; _ = id; return nil }
`,
	// A version-control repository: a git binary wrapper, not a database.
	"vcs/vcs.go": `package vcs

import "os/exec"

type Repo struct{ Root string }

func (r *Repo) Git(args ...string) (string, error) {
	out, err := exec.Command("git", args...).Output()
	return string(out), err
}
`,
	// An in-memory store.
	"memo/memo.go": `package memo

type Store struct{ items map[string]string }

func (s *Store) Get(id string) string { return s.items[id] }
`,
	"svc/service.go": `package svc

import (
	"context"
	"database/sql"
	"log"
	"time"

	"example.com/rulestest/memo"
	"example.com/rulestest/orders"
	"example.com/rulestest/remote"
	"example.com/rulestest/store"
	"example.com/rulestest/vcs"
)

type GroupRepo interface {
	GetMemberGroup(id string) (string, error)
}

type Service struct {
	repo   *store.UserRepo
	db     *sql.DB
	logger *log.Logger
}

func repoFieldInRange(s *Service, ids []string) {
	for _, id := range ids {
		s.repo.GetByID(id)
	}
}

func dbFieldInFor(ctx context.Context, s *Service) {
	for i := 0; i < 10; i++ {
		s.db.QueryRowContext(ctx, "SELECT 1")
	}
}

func interfaceRepoInLoop(groupRepo GroupRepo, ids []string) {
	for _, id := range ids {
		groupRepo.GetMemberGroup(id)
	}
}

func transitiveRepoInLoop(orderRepo *orders.Repo, ids []string) {
	for _, id := range ids {
		orderRepo.Load(id)
	}
}

func remoteStoreInLoop(remoteStore *remote.Store, ids []string) {
	for _, id := range ids {
		remoteStore.Fetch(id)
	}
}

func loggerInLoop(s *Service, ids []string) {
	for _, id := range ids {
		s.logger.Print(id)
	}
}

func repoOutsideLoop(s *Service, id string) {
	s.repo.GetByID(id)
	for i := 0; i < 3; i++ {
		_ = i
	}
}

func repoInFuncLiteral(s *Service, ids []string) {
	for _, id := range ids {
		go func() { s.repo.GetByID(id) }()
	}
}

func gitRepoInLoop(repo *vcs.Repo, remotes []string) {
	for _, remote := range remotes {
		repo.Git("push", remote)
	}
}

func memoryStoreInLoop(cacheStore *memo.Store, ids []string) {
	for _, id := range ids {
		cacheStore.Get(id)
	}
}

func (s *Service) nameOf(id string) string {
	name, _ := s.repo.GetByID(id)
	return name
}

func retryAttempts(s *Service, id string) {
	for attempt := 1; attempt <= 3; attempt++ {
		if _, err := s.repo.GetByID(id); err == nil || !store.IsConflict(err) {
			return
		}
	}
}

func worker(s *Service, ticks <-chan time.Time, stop chan struct{}) {
	for {
		select {
		case <-stop:
			return
		case <-ticks:
			s.repo.GetByID("due")
		}
	}
}

func tickWorker(s *Service, ticks <-chan time.Time) {
	for range ticks {
		s.nameOf("due")
	}
}

func (s *Service) saveResult(id string) {
	s.db.Exec("UPDATE items SET done = true WHERE id = $1", id)
}

func pipeline(s *Service, ids []string) {
	for _, id := range ids {
		s.saveResult(id)
	}
}

func firstMatch(s *Service, ids []string) (string, error) {
	for _, id := range ids {
		if id == "" {
			continue
		}
		if name, err := s.repo.GetByID(id); err != nil || name != "" {
			return name, err
		}
		return "", nil
	}
	for _, id := range ids {
		if id != "" {
			name, err := s.repo.GetByID(id)
			return name, err
		}
	}
	return "", nil
}

func pureInLoop(errs []error) {
	for _, err := range errs {
		store.IsConflict(err)
	}
}

func helperInLoop(s *Service, ids []string) {
	for _, id := range ids {
		s.nameOf(id)
	}
}
`,
}

func TestQueryInLoopRule_Detection(t *testing.T) {
	project := rulestest.Project(t, queryInLoopModule)

	violations, err := NewQueryInLoopRule().AnalyzeGoProject(project)
	require.NoError(t, err)

	var reported []string
	for _, v := range violations {
		assert.Equal(t, "query_in_loop", v.Context["pattern"])
		reported = append(reported, v.Context["function"].(string))
	}
	sort.Strings(reported)
	assert.Equal(t, []string{
		"dbFieldInFor",
		"helperInLoop",
		"interfaceRepoInLoop",
		"remoteStoreInLoop",
		"repoFieldInRange",
		"transitiveRepoInLoop",
	}, reported)
}

func TestQueryInLoopRule_TestFilesExcluded(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"svc/repo.go": `package svc

type Repo interface{ GetByID(id string) error }
`,
		"svc/service_test.go": `package svc

func ex(repo Repo, ids []string) {
	for _, id := range ids {
		repo.GetByID(id)
	}
}
`,
	})

	violations, err := NewQueryInLoopRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	assert.Empty(t, violations)
}

// The range operand and the init statement run once, before the first
// iteration; only the condition, the post statement and the body repeat.
func TestQueryInLoopRule_LoopHeaderEvaluatedOnce(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"svc/svc.go": `package svc

import (
	"context"
	"database/sql"
)

type UserRepo struct{ db *sql.DB }

func (r *UserRepo) ListUsers(ctx context.Context) []string { _ = r.db.PingContext(ctx); return nil }
func (r *UserRepo) Count(ctx context.Context) int          { _ = r.db.PingContext(ctx); return 0 }
func (r *UserRepo) Exists(ctx context.Context, i int) bool  { _ = r.db.PingContext(ctx); return i > 0 }
func (r *UserRepo) Next(ctx context.Context, i int) int     { _ = r.db.PingContext(ctx); return i - 1 }

type Svc struct{ repo *UserRepo }

func rangeOperand(ctx context.Context, s *Svc) int {
	n := 0
	for _, u := range s.repo.ListUsers(ctx) {
		n += len(u)
	}
	return n
}

func initStatement(ctx context.Context, s *Svc) int {
	n := 0
	for i := s.repo.Count(ctx); i > 0; i-- {
		n++
	}
	return n
}

func nestedRangeOperand(ctx context.Context, s *Svc, groups []int) int {
	n := 0
	for range groups {
		for _, u := range s.repo.ListUsers(ctx) {
			n += len(u)
		}
	}
	return n
}

func conditionAndPost(ctx context.Context, s *Svc) int {
	n := 0
	for i := 10; s.repo.Exists(ctx, i); i = s.repo.Next(ctx, i) {
		n++
	}
	return n
}
`,
	})

	violations, err := NewQueryInLoopRule().AnalyzeGoProject(project)
	require.NoError(t, err)

	var reported []string
	for _, v := range violations {
		call := v.Message[strings.Index(v.Message, "'")+1 : strings.LastIndex(v.Message, "'")]
		reported = append(reported, v.Context["function"].(string)+":"+call)
	}
	sort.Strings(reported)
	assert.Equal(t, []string{
		"conditionAndPost:repo.Exists",
		"conditionAndPost:repo.Next",
		"nestedRangeOperand:repo.ListUsers",
	}, reported)
}

// A loop over database files opens each one and queries it once: every
// iteration reaches a different database, there is nothing to batch. A
// helper or a loop body opening the same database on every iteration, or a
// handle shared from outside the loop, still makes one round-trip per item.
func TestQueryInLoopRule_DatabasePerIteration(t *testing.T) {
	const source = `package stats

import "database/sql"

func countIn(path string) (int, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		return 0, err
	}
	defer db.Close()
	rows, err := db.Query("select 1")
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	return 1, nil
}

func countByID(id string) (int, error) {
	db, err := sql.Open("sqlite", "file:main.db")
	if err != nil {
		return 0, err
	}
	defer db.Close()
	rows, err := db.Query("select 1 where id = ?", id)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	return 1, nil
}

func Files(paths []string) (int, error) {
	total := 0
	for _, path := range paths {
		n, err := countIn(path)
		if err != nil {
			return 0, err
		}
		total += n
	}
	return total, nil
}

func Inline(paths []string) error {
	for _, path := range paths {
		db, err := sql.Open("sqlite", path)
		if err != nil {
			return err
		}
		rows, err := db.Query("select 1")
		if err != nil {
			return err
		}
		rows.Close()
		db.Close()
	}
	return nil
}

func SameFile(paths []string) error {
	for range paths {
		if _, err := countIn("main.db"); err != nil {
			return err
		}
	}
	return nil
}

func IDs(ids []string) error {
	for _, id := range ids {
		if _, err := countByID(id); err != nil {
			return err
		}
	}
	return nil
}

func Shared(db *sql.DB, ids []string) error {
	for _, id := range ids {
		rows, err := db.Query("select 1 where id = ?", id)
		if err != nil {
			return err
		}
		rows.Close()
	}
	return nil
}
`
	violations := rulestest.RunRuleOnFiles(t, NewQueryInLoopRule(), map[string]string{"stats/stats.go": source})
	assert.Equal(t, []int{63, 72, 81}, rulestest.ViolationLines(violations))
}

// A package function can query only through what it is given. A pointer to plain
// data gives it nothing to query with; a pointer to a handle does, and so does an
// interface whose methods are those of a connection, whatever its name.
func TestQueryInLoopRule_PackageFunctionParameters(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"repository/repository.go": `package repository

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"net/http"
	"os"
	"time"
)

type Kind string

type Mark struct {
	ID    string
	Kind  *Kind
	Seen  time.Time
	Tags  map[string][]string
	Next  *Mark
	Owner struct{ Name sql.NullString }
}

type Marks struct{ db *sql.DB }

type Shards struct{ List []*sql.DB }

type Replicas struct{ Pair [2]*sql.DB }

type Tenants struct{ ByName map[string]*sql.DB }

type Digest struct{ Sum [32]byte }

// Preparer answers with a pointer to a client type.
type Preparer interface {
	Prepare(query string) (*sql.Stmt, error)
}

type Pools struct{ Names map[*sql.DB]string }

// Reader is known for a connection by its context alone.
type Reader interface {
	Name(ctx context.Context, id string) (string, error)
}

// Catalog answers with a type of no database client.
type Catalog interface{ Find(name string) fmt.Stringer }

// Settings answers with plain data of a client package.
type Settings interface{ Get(key string) sql.NullString }

type Loader struct{ marks *Marks }

type Hooks struct{ Load func(id string) error }

type Source struct{ From fmt.Stringer }

type Querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

type Execer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

type Wrapped interface{ Querier }

// Cursor is the result of a query already made, though it knows its connection.
type Cursor interface {
	Next() bool
	Scan(dest ...any) error
	Conn() *sql.Conn
}

// RowScanner reads a row it is handed.
type RowScanner interface{ ScanRow(rows *sql.Rows) error }

func ByString(id string, kind *string) Mark      { return Mark{ID: id} }
func ByInt(id string, n *int64) Mark             { return Mark{ID: id} }
func ByBool(id string, b *bool) Mark             { return Mark{ID: id} }
func ByKind(id string, kind *Kind) Mark          { return Mark{ID: id, Kind: kind} }
func ByTime(id string, at *time.Time) Mark       { return Mark{ID: id} }
func ByNull(id string, name *sql.NullString) Mark { return Mark{ID: id} }
func ByMark(id string, mark *Mark) Mark          { return *mark }
func ByPointer(id string, kind **string) Mark    { return Mark{ID: id} }
func ByStringer(id string, s fmt.Stringer) Mark  { return Mark{ID: id} }
func ByValuer(id string, v driver.Valuer) Mark { return Mark{ID: id} }
func ByWriter(id string, w http.ResponseWriter) Mark { return Mark{ID: id} }
func ByCursor(id string, c Cursor) Mark { return Mark{ID: id} }
func ByScanner(id string, s RowScanner) Mark { return Mark{ID: id} }
func ByDigest(id string, d *Digest) Mark { return Mark{ID: id} }
func ByCatalog(id string, c Catalog) Mark { return Mark{ID: id} }
func BySettings(id string, s Settings) Mark { return Mark{ID: id} }
func ByConverter(id string, c driver.ValueConverter) Mark { return Mark{ID: id} }

func FromDB(db *sql.DB, id string) error            { return db.Ping() }
func FromTx(tx *sql.Tx, id string) error            { return tx.Commit() }
func FromContext(ctx context.Context, id string) error { return ctx.Err() }
func FromQuerier(q Querier, id string) error        { _, err := q.QueryContext(context.Background(), id); return err }
func FromExecer(e Execer, id string) error          { _, err := e.Exec(id); return err }
func FromWrapped(w Wrapped, id string) error        { _, err := w.QueryContext(context.Background(), id); return err }
func FromMarks(marks *Marks, id string) error       { return marks.db.Ping() }
func FromLoader(loader *Loader, id string) error    { return loader.marks.db.Ping() }
func FromHooks(hooks *Hooks, id string) error       { return hooks.Load(id) }
func FromSource(source *Source, id string) error    { _ = source.From.String(); return nil }
func FromShards(s *Shards, id string) error { return s.List[0].Ping() }
func FromReplicas(r *Replicas, id string) error { return r.Pair[0].Ping() }
func FromTenants(t *Tenants, id string) error { return t.ByName[id].Ping() }
func FromPreparer(p Preparer, id string) error { _, err := p.Prepare(id); return err }
func FromFile(f *os.File, id string) error { _, err := f.WriteString(id); return err }
func FromPools(p *Pools, id string) error { for db := range p.Names { return db.Ping() }; return nil }
func FromReader(r Reader, id string) error { _, err := r.Name(context.Background(), id); return err }
`,
		"service/service.go": `package service

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"net/http"
	"os"
	"time"

	"example.com/rulestest/repository"
)

type in struct {
	s     *string
	n     *int64
	b     *bool
	k     *repository.Kind
	t     *time.Time
	null  *sql.NullString
	m     *repository.Mark
	pp    **string
	str   fmt.Stringer
	val   driver.Valuer
	out   http.ResponseWriter
	cur repository.Cursor
	scan repository.RowScanner
	dig *repository.Digest
	shards *repository.Shards
	reps *repository.Replicas
	tens *repository.Tenants
	prep repository.Preparer
	file *os.File
	pools *repository.Pools
	rd repository.Reader
	cat repository.Catalog
	set repository.Settings
	conv driver.ValueConverter
	db    *sql.DB
	tx    *sql.Tx
	q     repository.Querier
	e     repository.Execer
	w     repository.Wrapped
	marks *repository.Marks
	load  *repository.Loader
	hooks *repository.Hooks
	src   *repository.Source
}

func run(ctx context.Context, v in, ids []string) {
	for _, id := range ids {
		repository.ByString(id, v.s)
		repository.ByInt(id, v.n)
		repository.ByBool(id, v.b)
		repository.ByKind(id, v.k)
		repository.ByTime(id, v.t)
		repository.ByNull(id, v.null)
		repository.ByMark(id, v.m)
		repository.ByPointer(id, v.pp)
		repository.ByStringer(id, v.str)
		repository.ByValuer(id, v.val)
		repository.ByWriter(id, v.out)
		repository.ByCursor(id, v.cur)
		repository.ByScanner(id, v.scan)
		repository.ByDigest(id, v.dig)
		repository.ByCatalog(id, v.cat)
		repository.BySettings(id, v.set)
		repository.ByConverter(id, v.conv)

		repository.FromDB(v.db, id)
		repository.FromTx(v.tx, id)
		repository.FromContext(ctx, id)
		repository.FromQuerier(v.q, id)
		repository.FromExecer(v.e, id)
		repository.FromWrapped(v.w, id)
		repository.FromMarks(v.marks, id)
		repository.FromLoader(v.load, id)
		repository.FromHooks(v.hooks, id)
		repository.FromSource(v.src, id)
		repository.FromShards(v.shards, id)
		repository.FromReplicas(v.reps, id)
		repository.FromTenants(v.tens, id)
		repository.FromPreparer(v.prep, id)
		repository.FromFile(v.file, id)
		repository.FromPools(v.pools, id)
		repository.FromReader(v.rd, id)
	}
}
`,
	})

	violations, err := NewQueryInLoopRule().AnalyzeGoProject(project)
	require.NoError(t, err)

	var reported []string
	for _, v := range violations {
		reported = append(reported, v.Message)
	}
	var want []string
	for _, name := range []string{
		"FromDB", "FromTx", "FromContext", "FromQuerier", "FromExecer", "FromWrapped",
		"FromMarks", "FromLoader", "FromHooks", "FromSource",
		"FromShards", "FromReplicas", "FromTenants", "FromPreparer", "FromFile",
		"FromPools", "FromReader",
	} {
		want = append(want, "repository."+name)
	}
	require.Len(t, reported, len(want))
	for i, call := range want {
		assert.Contains(t, reported[i], call)
	}
}

// A walk over windows learns the next one from the last and saves its cursor
// after each: there is no list to query at once. A counter over a list, a
// queue of ids, a chain of rows and a list walked inside a window are queries
// per item.
func TestQueryInLoopRule_WindowWalk(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"svc/svc.go": `package svc

import (
	"context"
	"database/sql"
)

func fetchRemote(ctx context.Context, from, span int64) (int64, error) { return from + span, ctx.Err() }

func parentOf(ctx context.Context, db *sql.DB, id int64) (parent int64) {
	_ = db.QueryRowContext(ctx, "SELECT parent FROM items WHERE id = ?", id).Scan(&parent)
	return parent
}

func remoteWindows(ctx context.Context, db *sql.DB, next, end, span int64) error {
	for next < end {
		stop, err := fetchRemote(ctx, next, span)
		if err != nil {
			return err
		}
		if _, err := db.ExecContext(ctx, "UPDATE progress SET next = ?", stop); err != nil {
			return err
		}
		next = stop
	}
	return nil
}

func growingWindows(ctx context.Context, db *sql.DB, next, end, span int64) {
	for next < end {
		stop := min(end, next+span)
		db.ExecContext(ctx, "UPDATE progress SET next = ?", stop)
		next = stop
		span *= 2
	}
}

func parts(ctx context.Context, db *sql.DB, rows []int64, size int) {
	done := 0
	for done < len(rows) {
		part := rows[done:min(len(rows), done+size)]
		db.ExecContext(ctx, "UPDATE progress SET done = ?", len(part))
		done += len(part)
	}
}

func counter(ctx context.Context, db *sql.DB, ids []int64) {
	i := 0
	for i < len(ids) {
		db.ExecContext(ctx, "DELETE FROM items WHERE id = ?", ids[i])
		i++
	}
}

func counterByOne(ctx context.Context, db *sql.DB, ids []int64) {
	i := 0
	for i < len(ids) {
		db.ExecContext(ctx, "DELETE FROM items WHERE id = ?", ids[i])
		i = i + 1
	}
}

func counterByStep(ctx context.Context, db *sql.DB, ids []int64, step int) {
	i := 0
	for i < len(ids) {
		db.ExecContext(ctx, "DELETE FROM items WHERE id = ?", ids[i])
		i += step
	}
}

func queue(ctx context.Context, db *sql.DB, ids []int64) {
	for len(ids) > 0 {
		db.ExecContext(ctx, "DELETE FROM items WHERE id = ?", ids[0])
		ids = ids[1:]
	}
}

func chain(ctx context.Context, db *sql.DB, id int64) {
	for id > 0 {
		parent := parentOf(ctx, db, id)
		id = parent
	}
}

func chainUp(ctx context.Context, db *sql.DB, id, root int64) {
	for id < root {
		parent := parentOf(ctx, db, id)
		id = parent
	}
}

func listInWindow(ctx context.Context, db *sql.DB, next, end, span int64, ids []int64) {
	for next < end {
		stop := min(end, next+span)
		for _, id := range ids {
			db.ExecContext(ctx, "DELETE FROM items WHERE id = ? AND at < ?", id, stop)
		}
		next = stop
	}
}
`,
	})

	violations, err := NewQueryInLoopRule().AnalyzeGoProject(project)
	require.NoError(t, err)

	var reported []string
	for _, v := range violations {
		reported = append(reported, v.Context["function"].(string))
	}
	sort.Strings(reported)
	assert.Equal(t, []string{"chain", "chainUp", "counter", "counterByOne", "counterByStep", "listInWindow", "queue"}, reported)
}
