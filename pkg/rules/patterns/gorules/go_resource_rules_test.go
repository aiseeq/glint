package gorules

import (
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// Repro from a real project: a PNG was encoded into a created file closed by
// defer; the error of the final flush on Close was lost and the function
// reported success for a truncated image.
func TestDeferredCloseOfWrittenFile(t *testing.T) {
	assert.Equal(t, []int{15, 24}, rulestest.GoProjectRuleLines(t, NewDeferredCloseOfWrittenFileRule(), "app.go", `package app

import (
	"fmt"
	"image"
	"image/png"
	"os"
)

func Save(out string, img image.Image) error {
	f, err := os.Create(out)
	if err != nil {
		return fmt.Errorf("create: %w", err)
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		return fmt.Errorf("png: %w", err)
	}
	return nil
}

func Append(path string, line []byte) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
	defer f.Close()
	if err != nil {
		return err
	}
	_, err = f.Write(line)
	return err
}
`))
}

// A file opened for reading has nothing to flush; a written file whose Close
// result is returned, or that is closed and checked at the end besides the
// deferred close, reports the failure.
func TestDeferredCloseOfWrittenFileAccepts(t *testing.T) {
	assert.Empty(t, rulestest.GoProjectRuleLines(t, NewDeferredCloseOfWrittenFileRule(), "app.go", `package app

import (
	"io"
	"os"
)

func Read(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

func Write(path string, data []byte) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	return f.Close()
}

func WriteChecked(path string, data []byte) (err error) {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	_, err = f.Write(data)
	return err
}

func Sync(path string, data []byte) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}
`))
}

// Repro from a real project: the candidates left after a filter could be
// none, and rand.Intn(0) panicked at the start of a game.
func TestRandIndexOfFilteredSlice(t *testing.T) {
	assert.Equal(t, []int{16}, rulestest.GoProjectRuleLines(t, NewRandIndexOfFilteredSliceRule(), "app.go", `package app

import "math/rand"

func Pick(pool []string, banned string, rnd *rand.Rand) string {
	var best []string
	for _, t := range pool {
		if t == banned {
			continue
		}
		best = append(best, t)
	}
	if rnd.Intn(2) == 0 {
		return pool[0]
	}
	return best[rnd.Intn(len(best))]
}
`))
}

// A length check before the draw, or a slice that is never filtered, leaves
// nothing to report.
func TestRandIndexOfFilteredSliceAccepts(t *testing.T) {
	assert.Empty(t, rulestest.GoProjectRuleLines(t, NewRandIndexOfFilteredSliceRule(), "app.go", `package app

import "math/rand/v2"

func Pick(pool []string, banned string) string {
	var best []string
	for _, t := range pool {
		if t != banned {
			best = append(best, t)
		}
	}
	if len(best) == 0 {
		return ""
	}
	return best[rand.IntN(len(best))]
}

func All(pool []string) string {
	var all []string
	for _, t := range pool {
		all = append(all, t)
	}
	all = append(all, "default")
	return all[rand.IntN(len(all))]
}
`))
}

// Repro from a real project: a seal file was written read-only, and the next
// run could not write it again.
func TestWriteFileWithoutOwnerWrite(t *testing.T) {
	assert.Equal(t, []int{6, 10}, rulestest.GoProjectRuleLines(t, NewWriteFileWithoutOwnerWriteRule(), "app.go", `package app

import "os"

func Seal(path string, data []byte) error {
	return os.WriteFile(path, data, 0o444)
}

func Lock(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0400)
}
`))
}

// Removing the old copy first lets the write create a fresh file; a
// writable mode needs nothing.
func TestWriteFileWithoutOwnerWriteAccepts(t *testing.T) {
	assert.Empty(t, rulestest.GoProjectRuleLines(t, NewWriteFileWithoutOwnerWriteRule(), "app.go", `package app

import (
	"errors"
	"io/fs"
	"os"
)

func Seal(path string, data []byte) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return os.WriteFile(path, data, 0o444)
}

func Plain(path string, data []byte) error {
	return os.WriteFile(path, data, 0o644)
}
`))
}

// Repro from a real project: a session id read from decoded JSON with
// fmt.Sprint became the text "<nil>" when the key was missing, and that text
// was passed on as the id of a session.
func TestSprintOfAnyMapEntry(t *testing.T) {
	assert.Equal(t, []int{14, 15}, rulestest.GoProjectRuleLines(t, NewSprintOfAnyMapEntryRule(), "app.go", `package app

import (
	"encoding/json"
	"fmt"
	"os"
)

func queue(session string) error { return nil }

func Hook() error {
	var ev map[string]any
	_ = json.NewDecoder(os.Stdin).Decode(&ev)
	err := queue(fmt.Sprint(ev["session_id"]))
	path := fmt.Sprintf("%v", ev["transcript_path"])
	if fmt.Sprint(ev["stop_hook_active"]) != "true" {
		return err
	}
	_ = path
	return err
}
`))
}

// A comma-ok check first, or a typed map, keeps "<nil>" out.
func TestSprintOfAnyMapEntryAccepts(t *testing.T) {
	assert.Empty(t, rulestest.GoProjectRuleLines(t, NewSprintOfAnyMapEntryRule(), "app.go", `package app

import "fmt"

func use(string) {}

func Hook(ev map[string]any, names map[string]string) {
	if v, ok := ev["session_id"]; ok {
		use(fmt.Sprint(v))
	}
	use(fmt.Sprint(names["x"]))
}
`))
}

// Repro from a real project: the main work of a measurement failed and the
// error went to an Info line, while the function went on to report the run
// as a success.
func TestErrorLoggedAtInfo(t *testing.T) {
	assert.Equal(t, []int{14}, rulestest.GoProjectRuleLines(t, NewErrorLoggedAtInfoRule(), "app.go", `package app

import (
	"errors"
	"log/slog"
)

func scan(side int) error { return errors.New("broken") }

func Run(ok bool) error {
	if !ok {
		return errors.New("not ready")
	}
	if err := scan(2); err != nil {
		slog.Info("enemy side", "err", err)
	}
	slog.Info("match done")
	return nil
}
`))
}

// A warning or an error level is visible; a debug line marks an optional step
// on purpose; a function without an error result has no one to tell.
func TestErrorLoggedAtInfoAccepts(t *testing.T) {
	assert.Empty(t, rulestest.GoProjectRuleLines(t, NewErrorLoggedAtInfoRule(), "app.go", `package app

import (
	"errors"
	"log/slog"
)

func scan(side int) error { return errors.New("broken") }

func Run() error {
	if err := scan(2); err != nil {
		slog.Warn("enemy side", "err", err)
	}
	if err := scan(1); err != nil {
		slog.Debug("optional", "err", err)
	}
	return nil
}

func Loop() {
	if err := scan(2); err != nil {
		slog.Info("enemy side", "err", err)
	}
}
`))
}

// Repro from a real project: a batch of orders was sent and the per-order
// results were dropped; orders the server refused were taken as given.
func TestBatchStatusResultsDropped(t *testing.T) {
	assert.Equal(t, []int{21}, rulestest.GoProjectRuleLines(t, NewBatchStatusResultsDroppedRule(), "app.go", `package app

import "context"

type ActionResult int32

const (
	ActionResult_Success     ActionResult = 1
	ActionResult_NotSupported ActionResult = 2
	ActionResult_Error       ActionResult = 3
)

type Action struct{}

type Client struct{}

func (c *Client) Act(ctx context.Context, acts []*Action) ([]ActionResult, error) { return nil, nil }

func Send(ctx context.Context, c *Client, acts []*Action) error {
	_ = ctx
	if _, err := c.Act(ctx, acts); err != nil {
		return err
	}
	return nil
}
`))
}

// Statuses that are read, or a dropped slice of plain values, are fine.
func TestBatchStatusResultsDroppedAccepts(t *testing.T) {
	assert.Empty(t, rulestest.GoProjectRuleLines(t, NewBatchStatusResultsDroppedRule(), "app.go", `package app

type Status int

const (
	StatusOK Status = iota
	StatusFailed
)

func act(ids []int) ([]Status, error) { return nil, nil }
func ids() ([]int, error)             { return nil, nil }

func Send(list []int) (int, error) {
	res, err := act(list)
	if err != nil {
		return 0, err
	}
	failed := 0
	for _, s := range res {
		if s != StatusOK {
			failed++
		}
	}
	_, err = ids()
	return failed, err
}
`))
}

// A failed teardown after the work is done - leaving a game, closing a
// connection - is logged at Info on purpose.
func TestErrorLoggedAtInfoAcceptsTeardown(t *testing.T) {
	assert.Empty(t, rulestest.GoProjectRuleLines(t, NewErrorLoggedAtInfoRule(), "app.go", `package app

import (
	"errors"
	"log/slog"
)

type client struct{}

func (c *client) LeaveGame() error { return nil }
func (c *client) Play() error      { return errors.New("lost") }

func Run(c *client) error {
	err := c.Play()
	if lerr := c.LeaveGame(); lerr != nil {
		slog.Info("leave after the end", "err", lerr)
	}
	return err
}
`))
}

// Repro from a real project: a download wrote dst+".part" and renamed it onto
// dst, and a history store wrote path+".tmp" the same way. Two processes
// writing one destination truncated each other's temp file, and one of them
// renamed a half-written file into place.
func TestFixedTempNameRenamed(t *testing.T) {
	patterntest.AssertWanted(t, NewFixedTempNameRenamedRule(), `package app

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

func Download(dst string, body io.Reader) error {
	tmp := dst + ".part" // want
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, body); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func SaveTable(dir, name string, data []byte) error {
	tmp := filepath.Join(dir, name+".tmp") // want
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, name))
}

func SaveInline(path string, data []byte) error {
	if err := os.WriteFile(path+".tmp", data, 0o600); err != nil { // want
		return err
	}
	return os.Rename(path+".tmp", path)
}

func SaveUnique(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func SavePid(path string, data []byte) error {
	tmp := fmt.Sprintf("%s.%d.tmp", path, os.Getpid())
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

var mu sync.Mutex

func SaveLocked(path string, data []byte) error {
	mu.Lock()
	defer mu.Unlock()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func Backup(path string) error {
	return os.Rename(path, path+".bak")
}
`)
}

// The name written and renamed is the one the variable holds there.
func TestFixedTempNameRenamed_NameAssignedAgain(t *testing.T) {
	patterntest.AssertWanted(t, NewFixedTempNameRenamedRule(), `package app

import (
	"log"
	"os"
)

func SaveRenamed(path, unique string, data []byte) error {
	tmp := path + ".tmp"
	log.Print("next to ", tmp)
	tmp = unique
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func SaveMaybeUnique(path, unique string, data []byte) error {
	tmp := path + ".tmp" // want
	if unique != "" {
		tmp = unique
	}
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func SaveDeclared(path string, data []byte) error {
	var tmp = path + ".tmp" // want
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
`)
}

// One temp file is one name, whichever variable or statement gives it.
func TestFixedTempNameRenamed_ByName(t *testing.T) {
	const src = `package p

import "os"

func F(dst string, data []byte) error {
	BODY
}
`
	for body, want := range map[string]int{
		`a, b := dst+".tmp", dst+".part"; os.WriteFile(a, data, 0o600); return os.Rename(b, dst)`:                                 0,
		`a := dst + ".tmp"; os.WriteFile(a, data, 0o600); a = dst + ".tmp"; return os.Rename(a, dst)`:                             1,
		`a := dst + ".tmp"; os.WriteFile(a, data, 0o600); return os.Rename(dst+".tmp", dst)`:                                      1,
		`a := dst + ".tmp"; os.WriteFile(a, data, 0o600); { dst := dst + ".other"; b := dst + ".tmp"; return os.Rename(b, dst) }`: 0,
		`a := dst + ".tmp"; os.WriteFile(a, data, 0o600); dst += ".other"; return os.Rename(dst+".tmp", dst)`:                     0,
		`dst += ".other"; a := dst + ".tmp"; os.WriteFile(a, data, 0o600); return os.Rename(dst+".tmp", dst)`:                     1,
	} {
		assert.Len(t, rulestest.ProjectRulePlaces(t, NewFixedTempNameRenamedRule(), map[string]string{"p/p.go": strings.Replace(src, "BODY", body, 1)}), want, body)
	}
}

func TestStringTruncationSplitsRune_CleanedInBothBranches(t *testing.T) {
	const src = `package p

import "regexp"

var filter = regexp.MustCompile("[^a-z]+")

func Title(s string, strict bool) string {
	title := s
	if strict {
		title = filter.ReplaceAllString(s, "")
	} ELSE
	if len(title) > 50 {
		return title[:50]
	}
	return title
}
`
	assert.Empty(t, rulestest.GoProjectRuleLines(t, NewStringTruncationSplitsRuneRule(), "text.go", strings.Replace(src, "ELSE", `else { title = filter.ReplaceAllString(s, "-") }`, 1)))
	assert.Equal(t, []int{13}, rulestest.GoProjectRuleLines(t, NewStringTruncationSplitsRuneRule(), "text.go", strings.Replace(src, "ELSE", "", 1)))
}

// A return stores in the named result what the deferred cut reads.
func TestStringTruncationSplitsRune_ResultOfReturn(t *testing.T) {
	const src = `package p

import "regexp"

var filter = regexp.MustCompile("[^a-z]+")

func Title(s string) (title string) {
	title = filter.ReplaceAllString(s, "")
	defer func() {
		if len(title) > 50 {
			println(title[:50])
		}
	}()
	return RESULT
}
`
	assert.Equal(t, []int{11}, rulestest.GoProjectRuleLines(t, NewStringTruncationSplitsRuneRule(), "text.go", strings.Replace(src, "RESULT", "s", 1)))
	assert.Empty(t, rulestest.GoProjectRuleLines(t, NewStringTruncationSplitsRuneRule(), "text.go", strings.Replace(src, "RESULT", "filter.ReplaceAllString(s, \"-\")", 1)))
}
