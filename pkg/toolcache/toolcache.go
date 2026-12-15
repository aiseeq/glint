// Package toolcache keeps what an external program (shellcheck, tsc)
// reported on an input between runs, under the user cache directory: a rule
// that runs one asks it again only when the input changed. The key names
// the input in full — the program's version, the files and the settings it
// read — so an entry is either right or never found.
package toolcache

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Disabled makes every Load miss: glint check --no-cache asks the
// programs again.
var Disabled bool

// ExecutableHash returns the process-wide SHA-256 hash of the running executable.
func ExecutableHash() (string, error) {
	return processExecutableHash()
}

var (
	readExecutableHash    = hashRunningExecutable
	processExecutableHash = onceExecutableHash()
)

// onceExecutableHash reads the executable on the first call and returns the
// same hash after it.
func onceExecutableHash() func() (string, error) {
	return sync.OnceValues(func() (string, error) { return readExecutableHash() })
}

func hashRunningExecutable() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate the running executable: %w", err)
	}
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open the running executable: %w", err)
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", fmt.Errorf("hash the running executable: %w", err)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// maxAge is how long an entry nobody read stays on disk.
const maxAge = 30 * 24 * time.Hour

// Key hashes the parts of an input; each part is length-prefixed, so
// ("ab", "c") and ("a", "bc") differ.
func Key(parts ...[]byte) string {
	hash := sha256.New()
	var size [8]byte
	for _, part := range parts {
		binary.LittleEndian.PutUint64(size[:], uint64(len(part)))
		hash.Write(size[:])
		hash.Write(part)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

// Cache holds the entries of one program.
type Cache struct {
	tool string
	// prune removes, once per process, the entries not used for maxAge.
	prune func() error
}

// New returns the cache of the program named tool.
func New(tool string) *Cache {
	return &Cache{tool: tool, prune: sync.OnceValue(func() error { return prune(tool) })}
}

// Dir returns the directory holding this tool's cache entries.
func (c *Cache) Dir() (string, error) {
	if err := c.prune(); err != nil {
		return "", err
	}
	return toolDir(c.tool)
}

// Load reads the entry under key into into and reports whether there was
// one.
func (c *Cache) Load(key string, into any) (bool, error) {
	if Disabled {
		return false, nil
	}
	path, err := entryPath(c.tool, key)
	if err != nil {
		return false, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read a cache entry: %w", err)
	}
	if err := json.Unmarshal(data, into); err != nil {
		return false, fmt.Errorf("cache entry %s: %w", path, err)
	}
	// A read keeps the entry: the pruning goes by the time of the last use.
	now := time.Now()
	if err := os.Chtimes(path, now, now); err != nil {
		return false, fmt.Errorf("mark a cache entry used: %w", err)
	}
	return true, nil
}

// Store writes v as the entry under key; a concurrent reader sees the old
// entry or the new one, never a part.
func (c *Cache) Store(key string, v any) error {
	path, err := entryPath(c.tool, key)
	if err != nil {
		return err
	}
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("encode a cache entry: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".entry-*")
	if err != nil {
		return fmt.Errorf("store a cache entry: %w", err)
	}
	_, werr := tmp.Write(data)
	if err := errors.Join(werr, tmp.Close()); err != nil {
		return errors.Join(err, os.Remove(tmp.Name()))
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return errors.Join(err, os.Remove(tmp.Name()))
	}
	return c.prune()
}

// PruneAll removes the entries of every tool not used for maxAge. A tool no
// run on this machine uses any more neither stores nor reads its entries, so
// its own pruning never comes; a run of glint calls this once.
func PruneAll() error {
	base, err := baseDir()
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(base)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("list the tool caches to prune: %w", err)
	}
	var errs []error
	for _, entry := range entries {
		if entry.IsDir() {
			errs = append(errs, prune(entry.Name()))
		}
	}
	return errors.Join(errs...)
}

// prune removes the entries of tool not used for maxAge.
func prune(tool string) error {
	dir, err := toolDir(tool)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("list the cache to prune: %w", err)
	}
	var errs []error
	for _, entry := range entries {
		info, err := entry.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue // another glint removed it
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if time.Since(info.ModTime()) > maxAge {
			if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// baseDir is where the caches live; tests point it elsewhere. GLINT_CACHE_DIR,
// the directory the result cache is told to use, holds them as well: a
// sandbox that gives glint an empty home keeps only that directory between
// runs.
var baseDir = func() (string, error) {
	if dir := os.Getenv("GLINT_CACHE_DIR"); dir != "" {
		if !filepath.IsAbs(dir) {
			return "", fmt.Errorf("GLINT_CACHE_DIR must be an absolute path: %q", dir)
		}
		return filepath.Join(dir, "tools"), nil
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("locate the user cache directory: %w", err)
	}
	return filepath.Join(base, "glint", "tools"), nil
}

func toolDir(tool string) (string, error) {
	base, err := baseDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, tool)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("create the cache directory: %w", err)
	}
	return dir, nil
}

func entryPath(tool, key string) (string, error) {
	dir, err := toolDir(tool)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, key+".json"), nil
}
