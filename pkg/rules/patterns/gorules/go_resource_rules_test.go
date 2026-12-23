package gorules

import (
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

// Repro from a real project: -parallel 0 started no worker, the jobs waited in
// the buffer and the run reported an empty successful sample; -progress 0
// panicked in time.NewTicker; -cols 0 sliced with a negative bound.

// A flag compared with a constant after parsing is checked; a flag used only
// for text needs no check.

// Repro from a real project: a difficulty typed wrong on the command line was
// looked up in a map without ok, and the zero value silently turned the
// computer opponent into a second bot slot.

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

// False positives from a real project: the flag was validated by a comma-ok
// lookup of the same map elsewhere, or the looked-up value is tested for nil
// right away.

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

// Repro from a real project: a program loaded its result log when a run
// started and wrote the loaded list plus its own record back when it ended;
// two runs at once kept only the later writer's record.
