package buildmanifest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/aiseeq/akit/v2/proc"
)

type Manifest struct {
	Core     string            `json:"core"`
	Packages map[string]string `json:"packages"`
}

type Snapshot struct {
	Packages map[string]Package
	Manifest Manifest
}

type Package struct {
	ImportPath string
	Dir        string
	BuildID    string
	Imports    []string
	Sources    []string
	// Opaque says the sources do not tell the whole package: the standard
	// library, which the toolchain decides, and packages with C or assembly
	// parts, whose included files go list does not all name. Its BuildID
	// stands for it.
	Opaque bool
	// GoVersion is the language version of the package's module.
	GoVersion string
}

type listedPackage struct {
	ImportPath   string
	Dir          string
	BuildID      string
	Standard     bool
	Module       *struct{ GoVersion string }
	Imports      []string
	GoFiles      []string
	CgoFiles     []string
	CFiles       []string
	CXXFiles     []string
	MFiles       []string
	HFiles       []string
	SFiles       []string
	SwigFiles    []string
	SwigCXXFiles []string
	SysoFiles    []string
	EmbedFiles   []string
}

// opaque reports a package its listed sources do not tell in full, see
// Package.Opaque.
func (l listedPackage) opaque() bool {
	return l.Standard || len(l.CgoFiles)+len(l.CFiles)+len(l.CXXFiles)+len(l.MFiles)+
		len(l.SwigFiles)+len(l.SwigCXXFiles)+len(l.SFiles)+len(l.SysoFiles) > 0
}

func Capture(ctx context.Context, root string) (Snapshot, error) {
	listed, err := commandOutput(ctx, root, "go", "list", "-trimpath", "-export", "-deps", "-json", "./...")
	if err != nil {
		return Snapshot{}, fmt.Errorf("go list -export: %w", err)
	}
	module, err := commandOutput(ctx, root, "go", "list", "-m")
	if err != nil {
		return Snapshot{}, fmt.Errorf("go list -m: %w", err)
	}
	modulePath := strings.TrimSpace(string(module))
	if modulePath == "" || strings.Contains(modulePath, "\n") {
		return Snapshot{}, fmt.Errorf("go list -m reported %q, want one main module", modulePath)
	}
	packages := make(map[string]Package)
	decoder := json.NewDecoder(bytes.NewReader(listed))
	for {
		var listed listedPackage
		err := decoder.Decode(&listed)
		if err == io.EOF {
			break
		}
		if err != nil {
			return Snapshot{}, fmt.Errorf("decode go list output: %w", err)
		}
		if listed.ImportPath == "" {
			return Snapshot{}, fmt.Errorf("go list omitted import path")
		}
		if listed.BuildID == "" {
			continue
		}
		pkg := Package{
			ImportPath: listed.ImportPath,
			Dir:        listed.Dir,
			BuildID:    listed.BuildID,
			Imports:    listed.Imports,
			Sources: slices.Concat(listed.GoFiles, listed.CgoFiles, listed.CFiles, listed.CXXFiles, listed.MFiles,
				listed.HFiles, listed.SFiles, listed.SwigFiles, listed.SwigCXXFiles, listed.EmbedFiles),
			Opaque: listed.opaque(),
		}
		if listed.Module != nil {
			pkg.GoVersion = listed.Module.GoVersion
		}

		packages[pkg.ImportPath] = pkg
	}

	goEnv, err := commandOutput(ctx, root, "go", "env", "-json", "GOFLAGS", "GOOS", "GOARCH", "CGO_ENABLED", "GOEXPERIMENT", "GOVERSION")
	if err != nil {
		return Snapshot{}, fmt.Errorf("read build environment: %w", err)
	}
	var environment map[string]string
	if err := json.Unmarshal(goEnv, &environment); err != nil {
		return Snapshot{}, fmt.Errorf("decode build environment: %w", err)
	}
	manifest, err := BuildManifest(modulePath, packages, environment)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{Packages: packages, Manifest: manifest}, nil
}

func BuildManifest(modulePath string, packages map[string]Package, environment map[string]string) (Manifest, error) {
	contents := contentIDs{packages: packages, ids: make(map[string]string, len(packages))}
	manifest := Manifest{Packages: make(map[string]string)}
	commandPath := modulePath + "/cmd/glint"
	linked := linkedInto(commandPath, packages)
	coreParts := make([]string, 0, len(packages)+8)
	for path := range packages {
		if !withinModule(path, modulePath) {
			continue
		}
		if isRulePackage(path, modulePath) {
			id, err := contents.of(path)
			if err != nil {
				return Manifest{}, err
			}
			manifest.Packages[path] = id
			continue
		}
		// Module packages the binary does not link (build tools, test
		// helpers) cannot change what it reports.
		if path != commandPath && linked[path] {
			id, err := contents.of(path)
			if err != nil {
				return Manifest{}, err
			}
			coreParts = append(coreParts, path+" "+id)
		}
	}
	command, ok := packages[commandPath]
	if !ok {
		return Manifest{}, fmt.Errorf("go list did not include %s", commandPath)
	}
	sources, err := sourceHash(command)
	if err != nil {
		return Manifest{}, err
	}
	coreParts = append(coreParts, "cmd/glint sources "+sources)
	for _, imported := range command.Imports {
		if isRulePackage(imported, modulePath) || isCommand(imported, modulePath) {
			continue
		}
		id, err := contents.of(imported)
		if err != nil {
			return Manifest{}, err
		}
		coreParts = append(coreParts, "cmd/glint dependency "+imported+" "+id)
	}
	environmentJSON, err := json.Marshal(environment)
	if err != nil {
		return Manifest{}, fmt.Errorf("encode build environment: %w", err)
	}
	coreParts = append(coreParts, "build environment "+string(environmentJSON))
	sort.Strings(coreParts)
	coreHash := sha256.Sum256([]byte(strings.Join(coreParts, "\n")))
	manifest.Core = hex.EncodeToString(coreHash[:])[:16]
	return manifest, nil
}

// contentIDs names packages by what they are compiled from: their sources and
// the packages they import. A BuildID also holds the module version, so a
// raised dependency whose used packages did not change would throw away every
// result kept by the previous build.
type contentIDs struct {
	packages map[string]Package
	ids      map[string]string
}

func (c contentIDs) of(path string) (string, error) {
	if id, ok := c.ids[path]; ok {
		return id, nil
	}
	pkg, ok := c.packages[path]
	if !ok {
		return "", nil // "C" and "unsafe" are not compiled
	}
	if pkg.Opaque {
		c.ids[path] = pkg.BuildID
		return pkg.BuildID, nil
	}
	sources, err := sourceHash(pkg)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	_, _ = fmt.Fprintf(hash, "%s go%s\n%s\n", path, pkg.GoVersion, sources)
	for _, imported := range slices.Sorted(slices.Values(pkg.Imports)) {
		id, err := c.of(imported)
		if err != nil {
			return "", err
		}
		_, _ = fmt.Fprintf(hash, "%s %s\n", imported, id)
	}
	id := hex.EncodeToString(hash.Sum(nil))
	c.ids[path] = id
	return id, nil
}

// sourceHash is the hash of the names and contents of a package's sources.
func sourceHash(pkg Package) (string, error) {
	hash := sha256.New()
	for _, name := range slices.Sorted(slices.Values(pkg.Sources)) {
		data, err := readFile(filepath.Join(pkg.Dir, name))
		if err != nil {
			return "", fmt.Errorf("read %s source %s: %w", pkg.ImportPath, name, err)
		}
		_, _ = fmt.Fprintf(hash, "%s %d\x00", name, len(data))
		_, _ = hash.Write(data)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func VerifyStable(before, after Snapshot) error {
	changed := make([]string, 0)
	for path, previous := range before.Packages {
		current, ok := after.Packages[path]
		if !ok || previous.BuildID != current.BuildID {
			changed = append(changed, path)
		}
	}
	for path := range after.Packages {
		if _, ok := before.Packages[path]; !ok {
			changed = append(changed, path)
		}
	}
	if len(changed) == 0 {
		return nil
	}
	sort.Strings(changed)
	return fmt.Errorf("package BuildIDs changed during the graft build: %s", strings.Join(changed, ", "))
}

// linkedInto returns the packages root imports, directly or transitively.
func linkedInto(root string, packages map[string]Package) map[string]bool {
	linked := make(map[string]bool)
	pending := []string{root}
	for len(pending) > 0 {
		path := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		for _, imported := range packages[path].Imports {
			if !linked[imported] {
				linked[imported] = true
				pending = append(pending, imported)
			}
		}
	}
	return linked
}

func withinModule(importPath, modulePath string) bool {
	return importPath == modulePath || strings.HasPrefix(importPath, modulePath+"/")
}

func isRulePackage(importPath, modulePath string) bool {
	if !withinModule(importPath, modulePath) {
		return false
	}
	relative := strings.TrimPrefix(strings.TrimPrefix(importPath, modulePath), "/")
	return strings.HasPrefix(relative, "pkg/rules/") &&
		!strings.HasPrefix(relative, "pkg/rules/patterns/internal/") &&
		!strings.HasPrefix(relative, "pkg/rules/helpers")
}

func isCommand(importPath, modulePath string) bool {
	return importPath == modulePath+"/cmd/glint"
}

var readFile = os.ReadFile

func commandOutput(ctx context.Context, dir, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir, cmd.Stderr = dir, os.Stderr
	if err := proc.CancelByStop(cmd, time.Second, syscall.SIGTERM); err != nil {
		return nil, fmt.Errorf("configure command cancellation: %w", err)
	}
	return cmd.Output()
}
