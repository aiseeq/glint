package core

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/aiseeq/akit/v2/gitroot"
	"github.com/go-git/go-git/v5/plumbing/format/gitignore"
)

// runGitLsFiles lists the files git tracks under rel; a test replaces it to
// count the runs.
var runGitLsFiles = func(root, rel string) ([]byte, error) {
	cmd := exec.Command("git", "-C", root, "ls-files", "-z", "--", ":(literal)"+filepath.ToSlash(rel))
	return cmd.Output()
}

// skipDirectoryCacheKey names one answer of shouldSkipDirectory: the
// directory and the state of the git index it was read from.
type skipDirectoryCacheKey struct {
	root       string
	rel        string
	indexSize  int64
	indexMtime int64
	hasIndex   bool
}

// skipDirectoryCache keeps the answers for the process: every walk of a run
// asks about the same build directories.
var skipDirectoryCache = struct {
	sync.Mutex
	answers map[skipDirectoryCacheKey]bool
}{answers: make(map[skipDirectoryCacheKey]bool)}

var gitRootCache = struct {
	sync.Mutex
	answers map[string]gitRootAnswer
}{answers: make(map[string]gitRootAnswer)}

type gitRootAnswer struct {
	repo gitroot.Repository
	err  error
}

// gitignoreIndex накапливает паттерны .gitignore по мере обхода проекта и
// отвечает, игнорирует ли git данный путь. Семантика паттернов (якоря,
// каталоги, отрицания, порядок) — из go-git; здесь только сбор файлов.
//
// Паттерны применяются относительно корня git-репозитория, а не projectRoot:
// glint часто запускают на подкаталоге (glint check backend frontend), а
// паттерн вида /frontend/report/ лежит в корневом .gitignore. Поэтому при
// создании индекс поднимается до каталога с .git и загружает info/exclude
// репозитория и .gitignore всех предков projectRoot; .gitignore посещаемых каталогов добавляет walker через
// addDir. Паттерн несёт домен своего каталога, так что накопление паттернов
// из уже пройденных веток не влияет на соседние.
type gitignoreIndex struct {
	root     string // абсолютный корень применения паттернов
	patterns map[string][]gitignore.Pattern
}

// GitIgnoreChecker checks paths against the repository's .gitignore files.
// It loads each directory's rules once as paths are checked.
type GitIgnoreChecker struct {
	mu     sync.Mutex
	index  *gitignoreIndex
	loaded map[string]bool
}

// NewGitIgnoreChecker creates a checker rooted at projectRoot. A directory
// without a repository has no Git ignore rules and is checked without error.
func NewGitIgnoreChecker(projectRoot string) (*GitIgnoreChecker, error) {
	absProject, err := filepath.Abs(projectRoot)
	if err != nil {
		return nil, fmt.Errorf("resolve project root %q: %w", projectRoot, err)
	}
	index, err := newGitignoreIndex(absProject)
	if err != nil {
		return nil, err
	}
	checker := &GitIgnoreChecker{index: index, loaded: make(map[string]bool)}
	chain, err := ancestorChain(index.root, filepath.Dir(absProject))
	if err != nil {
		return nil, err
	}
	for _, dir := range chain {
		checker.loaded[dir] = true
	}
	return checker, nil
}

// Ignored reports whether path is ignored by the rules applicable to it.
func (c *GitIgnoreChecker) Ignored(path string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	abs, err := filepath.Abs(path)
	if err != nil {
		return false, fmt.Errorf("resolve %q: %w", path, err)
	}
	chain, err := ancestorChain(c.index.root, filepath.Dir(abs))
	if err != nil {
		return false, err
	}
	for _, dir := range chain {
		if c.loaded[dir] {
			continue
		}
		if err := c.index.addDir(dir); err != nil {
			return false, err
		}
		c.loaded[dir] = true
	}
	return c.index.ignored(abs, false)
}

// newGitignoreIndex строит индекс для projectRoot: находит корень репозитория
// и загружает .gitignore каждого предка projectRoot (сам projectRoot загрузит
// walker при входе в каталог).
func newGitignoreIndex(projectRoot string) (*gitignoreIndex, error) {
	absProject, err := filepath.Abs(projectRoot)
	if err != nil {
		return nil, fmt.Errorf("resolve project root %q: %w", projectRoot, err)
	}
	repoRoot, err := findGitRepoRoot(absProject)
	if err != nil {
		return nil, err
	}
	idx := &gitignoreIndex{root: repoRoot}
	if err := idx.addGitExclude(); err != nil {
		return nil, err
	}

	chain, err := ancestorChain(idx.root, filepath.Dir(absProject))
	if err != nil {
		return nil, err
	}
	for _, dir := range chain {
		if err := idx.addDir(dir); err != nil {
			return nil, err
		}
	}
	return idx, nil
}

// findGitRepoRoot поднимается от start до каталога, содержащего .git
// (каталог или файл — worktree). Если репозитория нет, корнем остаётся start:
// одиночный .gitignore без git тоже выражает волю проекта. Корень записан так
// же, как start: путь через символическую ссылку остаётся путём через неё.
func findGitRepoRoot(start string) (string, error) {
	root := repositoryTop(ReadRepository(start))
	if root == "" {
		return start, nil
	}
	resolved, err := filepath.EvalSymlinks(start)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", start, err)
	}
	if resolved == start {
		return root, nil
	}
	rel, err := filepath.Rel(resolved, root)
	if err != nil {
		return "", fmt.Errorf("place %s in its repository: %w", start, err)
	}
	// A link into the middle of a repository has no path of its own to the top.
	given := filepath.Join(start, rel)
	resolved, err = filepath.EvalSymlinks(given)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("resolve %s: %w", given, err)
	}
	if resolved != root {
		return start, nil
	}
	return given, nil
}

// repositoryTop returns the top of the tree readGitRoot found, that of a
// worktree whose repository is gone too. It is empty without a repository and
// for one too damaged for git.
func repositoryTop(repo gitroot.Repository, err error) string {
	var dangling *gitroot.DanglingGitfileError
	if errors.As(err, &dangling) {
		return dangling.Root
	}
	return repo.Root
}

// readGitRoot keeps the answers for the process: the walk asks about the same
// root for every directory.
func readGitRoot(root string) (gitroot.Repository, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return gitroot.Repository{}, err
	}
	gitRootCache.Lock()
	defer gitRootCache.Unlock()
	if answer, ok := gitRootCache.answers[abs]; ok {
		return answer.repo, answer.err
	}
	repo, readErr := gitroot.Read(abs)
	gitRootCache.answers[abs] = gitRootAnswer{repo: repo, err: readErr}
	return repo, readErr
}

// ErrDamagedRepository is a .git file that names no repository. Git refuses to
// work under one.
var ErrDamagedRepository = errors.New("damaged repository")

// ReadRepository returns the repository that holds dir, found as git finds it:
// a .git directory that is no repository, a copy without HEAD for one, and a
// link to nothing are passed by for the directories above.
func ReadRepository(dir string) (gitroot.Repository, error) {
	repo, err := readGitRoot(dir)
	if err == nil || errors.Is(err, gitroot.ErrNotRepository) || errors.Is(err, gitroot.ErrDanglingGitfile) ||
		errors.Is(err, fs.ErrPermission) {
		return repo, err
	}
	holder, holderErr := gitMarkerHolder(dir)
	if holderErr != nil {
		return gitroot.Repository{}, errors.Join(err, holderErr)
	}
	info, statErr := os.Stat(filepath.Join(holder, ".git"))
	switch {
	case statErr != nil && !noTarget(statErr):
		return gitroot.Repository{}, err
	case statErr == nil && !info.IsDir():
		return gitroot.Repository{}, fmt.Errorf("%w: %w", ErrDamagedRepository, err)
	}
	above := filepath.Dir(holder)
	if above == holder {
		return gitroot.Repository{}, fmt.Errorf("%s: %w", dir, gitroot.ErrNotRepository)
	}
	return ReadRepository(above)
}

// gitMarkerHolder returns the nearest directory from dir up with a .git entry
// of any kind.
func gitMarkerHolder(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	at, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	for {
		_, err := os.Lstat(filepath.Join(at, ".git"))
		if err == nil {
			return at, nil
		}
		if !errors.Is(err, fs.ErrNotExist) || filepath.Dir(at) == at {
			return "", err
		}
		at = filepath.Dir(at)
	}
}

// noTarget reports the error of a link to nothing, through a file or into a loop.
func noTarget(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP)
}

// hasOwnGit reports whether dir holds a .git entry of its own: a directory,
// or a file as a linked worktree and a submodule have. A link is followed: one
// to nothing or into a loop makes no repository, for git either, and neither
// does an empty directory. A damaged entry still marks a tree apart.
func hasOwnGit(dir string) (bool, error) {
	info, err := os.Stat(filepath.Join(dir, ".git"))
	if noTarget(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("look for a repository in %s: %w", dir, err)
	}
	if !info.IsDir() {
		return true, nil
	}
	repo, err := readGitRoot(dir)
	if errors.Is(err, gitroot.ErrNotRepository) {
		return false, nil
	}
	top := repositoryTop(repo, err)
	if top == "" {
		return true, nil
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return false, fmt.Errorf("look for a repository in %s: %w", dir, err)
	}
	return top == resolved, nil
}

// insideRepository reports whether dir or a directory above it is the top of
// a git repository or worktree. Inside one, a directory with a .git of its
// own is another repository, whose files git does not list as the project's;
// outside any, such directories are what the walk was pointed at.
func insideRepository(dir string) (bool, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return false, fmt.Errorf("make %s absolute: %w", dir, err)
	}
	top, err := findGitRepoRoot(abs)
	if err != nil {
		return false, err
	}
	return hasOwnGit(top)
}

// InProject reports whether dir belongs to a project although no configuration
// of glint governs it: a git repository holds it, or a go.mod, a package.json
// or a tsconfig.json lies in it or above. What cannot be looked up counts as a
// project: the run then reads the directory and reports what it needs of it.
func InProject(dir string) bool {
	if inside, err := insideRepository(dir); err != nil || inside {
		return true
	}
	for ; ; dir = filepath.Dir(dir) {
		for _, name := range []string{"go.mod", "package.json", "tsconfig.json"} {
			info, err := os.Stat(filepath.Join(dir, name))
			if err == nil && !info.IsDir() || err != nil && !errors.Is(err, fs.ErrNotExist) {
				return true
			}
		}
		if filepath.Dir(dir) == dir {
			return false
		}
	}
}

// NestedRepositories returns a test of a path relative to root: whether it
// lies in a directory below root that holds a repository of its own, the
// directories a walk of root inside a repository leaves out. Outside any
// repository the walk enters them, and the test is always false.
func NestedRepositories(root string) (func(rel string) (bool, error), error) {
	inside, err := insideRepository(root)
	if err != nil || !inside {
		return func(string) (bool, error) { return false, nil }, err
	}
	known := map[string]bool{}
	var nested func(dir string) (bool, error)
	nested = func(dir string) (bool, error) {
		if dir == "." || dir == "/" || dir == "" {
			return false, nil
		}
		if result, ok := known[dir]; ok {
			return result, nil
		}
		result, err := nested(filepath.Dir(dir))
		if err == nil && !result {
			result, err = hasOwnGit(filepath.Join(root, dir))
		}
		if err != nil {
			return false, err
		}
		known[dir] = result
		return result, nil
	}
	return func(rel string) (bool, error) {
		return nested(filepath.Dir(filepath.FromSlash(rel)))
	}, nil
}

// RepositoryTree tells a rule that walks the project itself (migrations, env
// files, package.json scripts, templates) the directories the run's walk
// leaves out by settings.skip_dirs and the repository, in the walk's order
// (Walker.visitDirectory):
// first a directory git ignores (unless settings.respect_gitignore is off,
// and the walk enters it too), then, while the root lies inside a
// repository, one holding a repository of its own (an agent's worktree, a
// submodule, a checkout of another project). An ignored directory is never
// opened, so one the walk cannot read (a database volume owned by another
// user) does not fail it. The root is the caller's choice and is never left
// out. Files are not filtered: what a rule reads of a directory it enters is
// its own decision.
// settings.exclude is deliberately not a directory filter here: SQL rules
// may need migrations from paths excluded only from file analysis.
//
// SkipWholeTree among the skip dirs leaves out the root as well: the files of
// the run have no project around them for a rule to read.
type RepositoryTree struct {
	root string
	// ignore is nil when settings.respect_gitignore is off.
	ignore     *gitignoreIndex
	skipNested bool
	skipDirs   []string
}

// SkipWholeTree is the entry of the skip dirs under which a RepositoryTree
// reads and enters nothing. No directory can have this name, and a
// configuration that names it is refused.
const SkipWholeTree = "\x00"

// NewRepositoryTree tells whether root lies inside a repository and, with
// respectGitignore (settings.respect_gitignore of the run), loads the ignore
// files above it. skipDirs is the explicit settings.skip_dirs override; when
// omitted, the walker's shared default directory policy applies.
func NewRepositoryTree(root string, respectGitignore bool, skipDirs ...string) (*RepositoryTree, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("make %s absolute: %w", root, err)
	}
	if slices.Contains(skipDirs, SkipWholeTree) {
		return &RepositoryTree{root: abs, skipDirs: slices.Clone(skipDirs)}, nil
	}
	inside, err := insideRepository(abs)
	if err != nil {
		return nil, err
	}
	tree := &RepositoryTree{root: abs, skipNested: inside}
	tree.skipDirs = slices.Clone(skipDirs)
	if respectGitignore {
		if tree.ignore, err = newGitignoreIndex(abs); err != nil {
			return nil, fmt.Errorf("load gitignore patterns for %s: %w", abs, err)
		}
	}
	return tree, nil
}

// Enter returns filepath.SkipDir for a directory the walk leaves out, and
// loads the .gitignore of one it enters, returning nil. Ask it of every
// directory a walk from the root reaches, the root first and each before its
// entries, as filepath.WalkDir visits them; its result is the one to return
// from the WalkDir function.
func (t *RepositoryTree) Enter(dir string) error {
	if slices.Contains(t.skipDirs, SkipWholeTree) {
		return filepath.SkipDir
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("make %s absolute: %w", dir, err)
	}
	if abs != t.root {
		skip, err := shouldSkipDirectory(filepath.Base(abs), abs, t.root, t.skipDirs, t.skipNested)
		if err != nil {
			return err
		}
		if skip {
			return filepath.SkipDir
		}
		// Сначала .gitignore: игнорируемый каталог не открывается вовсе.
		if err := t.skipIgnored(abs); err != nil {
			return err
		}
		if t.skipNested {
			nested, err := hasOwnGit(abs)
			if err != nil {
				return err
			}
			if nested {
				return filepath.SkipDir
			}
		}
	}
	if t.ignore == nil {
		return nil
	}
	return t.ignore.addDir(abs)
}

// shouldSkipDirectory makes the directory decision shared by the file walker
// and rules that traverse the project tree themselves. An explicit list is
// verbatim; otherwise the defaults skip artifact directories unless Git tracks
// something below build, out, dist, or bin.
func shouldSkipDirectory(name, path, root string, explicit []string, insideRepo bool) (bool, error) {
	if len(explicit) > 0 {
		return slices.Contains(explicit, name), nil
	}
	if !slices.Contains(DefaultSkipDirs, name) {
		return false, nil
	}
	if name != "out" && name != "dist" && name != "build" && name != "bin" {
		return true, nil
	}
	if !insideRepo {
		return true, nil
	}
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false, fmt.Errorf("make %q relative to project root %q: %w", path, root, err)
	}
	key := skipDirectoryCacheKey{root: root, rel: rel}
	// The state of the index joins the key: a file added to git between two
	// runs in one process changes the answer.
	if repo, readErr := ReadRepository(root); readErr == nil {
		if info, statErr := os.Stat(filepath.Join(repo.GitDir, "index")); statErr == nil {
			key.hasIndex = true
			key.indexSize = info.Size()
			key.indexMtime = info.ModTime().UnixNano()
		}
	}
	skipDirectoryCache.Lock()
	defer skipDirectoryCache.Unlock()
	if answer, ok := skipDirectoryCache.answers[key]; ok {
		return answer, nil
	}
	output, err := runGitLsFiles(root, rel)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return true, nil
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && strings.Contains(string(exitErr.Stderr), "not a git repository") {
			return true, nil
		}
		return false, fmt.Errorf("list tracked files in %q: %w", path, err)
	}
	answer := len(output) == 0
	skipDirectoryCache.answers[key] = answer
	return answer, nil
}

// skipIgnored returns filepath.SkipDir for a directory git ignores while the
// run respects .gitignore.
func (t *RepositoryTree) skipIgnored(dir string) error {
	if t.ignore == nil {
		return nil
	}
	ignored, err := t.ignore.ignored(dir, true)
	if err != nil {
		return err
	}
	if ignored {
		return filepath.SkipDir
	}
	return nil
}

// ancestorChain возвращает каталоги от root (включительно) до last
// (включительно) сверху вниз; пустой срез, если last выше root.
func ancestorChain(root, last string) ([]string, error) {
	rel, err := filepath.Rel(root, last)
	if err != nil {
		return nil, fmt.Errorf("relate %q to %q: %w", last, root, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return []string{}, nil
	}
	chain := []string{root}
	if rel == "." {
		return chain, nil
	}
	dir := root
	for part := range strings.SplitSeq(rel, string(filepath.Separator)) {
		dir = filepath.Join(dir, part)
		chain = append(chain, dir)
	}
	return chain, nil
}

// addGitExclude загружает info/exclude репозитория — локальные исключения
// клона, которые не попадают в .gitignore (например, git worktree внутри
// репы). Их паттерны действуют от корня репозитория и слабее любого
// .gitignore, поэтому загружаются первыми: в go-git побеждает последний
// подходящий паттерн. В worktree .git — файл со ссылкой на свой git-dir, а
// exclude общий и лежит в основном git-dir (commondir).
func (g *gitignoreIndex) addGitExclude() error {
	repo, err := ReadRepository(g.root)
	if errors.Is(err, gitroot.ErrNotRepository) || errors.Is(err, gitroot.ErrDanglingGitfile) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read gitdir metadata: %w", err)
	}
	top, err := filepath.EvalSymlinks(g.root)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", g.root, err)
	}
	if top != repo.Root {
		return nil // a link into the middle: the patterns are read from the top
	}
	excludePath := filepath.Join(repo.CommonDir, "info", "exclude")
	content, err := os.ReadFile(excludePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read %s: %w", excludePath, err)
	}
	g.addPatterns(string(content), []string{})
	return nil
}

// OtherWorktreePaths returns the paths that path stands for in the other
// worktrees of its repository, the main worktree first: the same path relative
// to the top of each. There are none for a path outside a repository and in a
// repository without a main worktree (bare, or a submodule's git directory).
func OtherWorktreePaths(path string) ([]string, error) {
	// A missing path, such as a file removed by the change, is in the worktree
	// of the nearest directory left above it.
	dir := path
	for {
		info, err := os.Stat(dir)
		if err == nil && info.IsDir() {
			break
		}
		if err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("stat %s: %w", dir, err)
		}
		dir = filepath.Dir(dir)
	}
	repo, err := ReadRepository(dir)
	if errors.Is(err, gitroot.ErrNotRepository) || errors.Is(err, gitroot.ErrDanglingGitfile) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the worktree of %s: %w", path, err)
	}
	if repo.MainRoot == "" {
		return nil, nil
	}
	below, err := filepath.Rel(dir, path)
	if err != nil {
		return nil, fmt.Errorf("path %s in directory %s: %w", path, dir, err)
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", dir, err)
	}
	rel, err := filepath.Rel(repo.Root, filepath.Join(resolved, below))
	if err != nil {
		return nil, fmt.Errorf("path %s in worktree %s: %w", path, repo.Root, err)
	}
	tops, err := worktreeTops(repo.MainRoot, repo.CommonDir)
	if err != nil {
		return nil, err
	}
	var others []string
	for _, other := range tops {
		if other != repo.Root {
			others = append(others, filepath.Join(other, rel))
		}
	}
	return others, nil
}

// worktreeTops returns the tops of the worktrees of a repository, main
// first, then the linked ones git keeps a record of.
func worktreeTops(main, common string) ([]string, error) {
	tops := []string{main}
	records, err := filepath.Glob(filepath.Join(common, "worktrees", "*", "gitdir"))
	if err != nil {
		return nil, fmt.Errorf("list worktrees of %s: %w", common, err)
	}
	for _, record := range records {
		content, err := os.ReadFile(record)
		if os.IsNotExist(err) {
			continue // removed since the listing
		}
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", record, err)
		}
		dotGit := strings.TrimSpace(string(content))
		if dotGit == "" {
			continue
		}
		if !filepath.IsAbs(dotGit) {
			dotGit = filepath.Join(filepath.Dir(record), dotGit)
		}
		tops = append(tops, filepath.Dir(dotGit))
	}
	return tops, nil
}

// addDir загружает .gitignore каталога, если он там есть. Каталог задаёт
// домен паттернов: они действуют только внутри него.
func (g *gitignoreIndex) addDir(dir string) error {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("resolve dir %q: %w", dir, err)
	}
	content, err := os.ReadFile(filepath.Join(absDir, ".gitignore"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read %s: %w", filepath.Join(absDir, ".gitignore"), err)
	}

	domain, err := g.split(absDir)
	if err != nil {
		return err
	}
	g.addPatterns(string(content), domain)
	return nil
}

// addPatterns разбирает содержимое ignore-файла с доменом domain (сегменты
// каталога от корня индекса).
func (g *gitignoreIndex) addPatterns(content string, domain []string) {
	if g.patterns == nil {
		g.patterns = make(map[string][]gitignore.Pattern)
	}
	key := strings.Join(domain, string(filepath.Separator))
	for line := range strings.SplitSeq(content, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		g.patterns[key] = append(g.patterns[key], gitignore.ParsePattern(line, domain))
	}
}

// ignored сообщает, исключает ли git этот путь. Сам корень не проверяется:
// запуск glint на игнорируемом каталоге — явное решение пользователя.
func (g *gitignoreIndex) ignored(path string, isDir bool) (bool, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return false, fmt.Errorf("resolve %q: %w", path, err)
	}
	parts, err := g.split(absPath)
	if err != nil {
		return false, err
	}
	if len(parts) == 0 || len(g.patterns) == 0 {
		return false, nil
	}
	// Patterns only match files below the directory whose .gitignore declared
	// them. Collect those domains from the repository root to the target's
	// parent, preserving Git's last-match-wins order.
	applicable := make([]gitignore.Pattern, 0)
	for depth := range parts {
		key := strings.Join(parts[:depth], string(filepath.Separator))
		applicable = append(applicable, g.patterns[key]...)
	}
	if len(applicable) == 0 {
		return false, nil
	}
	return gitignore.NewMatcher(applicable).Match(parts, isDir), nil
}

// split переводит абсолютный путь в сегменты относительно корня индекса;
// пустой срез — путь вне корня или сам корень.
func (g *gitignoreIndex) split(absPath string) ([]string, error) {
	rel, err := filepath.Rel(g.root, absPath)
	if err != nil {
		return nil, fmt.Errorf("relate %q to %q: %w", absPath, g.root, err)
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return []string{}, nil
	}
	return strings.Split(rel, string(filepath.Separator)), nil
}

// IgnoredFiles обходит каталог dir и возвращает пути (относительно dir)
// файлов и каталогов, которые git оставляет вне репозитория по info/exclude
// и .gitignore от корня репозитория вниз. Исключённый каталог называется целиком, без
// содержимого.
func IgnoredFiles(dir string) ([]string, error) {
	idx, err := newGitignoreIndex(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	err = filepath.WalkDir(dir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path != dir {
			ignored, err := idx.ignored(path, d.IsDir())
			if err != nil {
				return err
			}
			if ignored {
				rel, err := filepath.Rel(dir, path)
				if err != nil {
					return fmt.Errorf("relate %q to %q: %w", path, dir, err)
				}
				out = append(out, filepath.ToSlash(rel))
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}
		if d.IsDir() {
			return idx.addDir(path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %s: %w", dir, err)
	}
	return out, nil
}
