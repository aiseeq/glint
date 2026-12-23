package crossrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/dbrules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/patterns/shellrules"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// Repro from a real project: -parallel 0 started no worker, the jobs waited in
// the buffer and the run reported an empty successful sample; -progress 0
// panicked in time.NewTicker; -cols 0 sliced with a negative bound.
func TestCLINumberFlagUnchecked(t *testing.T) {
	assert.Equal(t, []string{
		`23: Flag -parallel reaches a worker loop bound with no check that it is positive — a zero or negative value from the command line makes the program fail or quietly do nothing`,
		`26: Flag -progress reaches time.NewTicker with no check that it is positive — a zero or negative value from the command line makes the program fail or quietly do nothing`,
		`32: Flag -cols reaches a slice bound with no check that it is positive — a zero or negative value from the command line makes the program fail or quietly do nothing`,
	}, patterntest.AppRuleMessages(t, shellrules.NewCLINumberFlagUncheckedRule(), `package main

import (
	"flag"
	"time"
)

type config struct {
	parallel int
	repeat   int
}

type opts struct{ cols int }

func main() {
	var cfg config
	flag.IntVar(&cfg.parallel, "parallel", 1, "workers")
	flag.IntVar(&cfg.repeat, "repeat", 1, "runs")
	progress := flag.Duration("progress", time.Second, "report every")
	cols := flag.Int("cols", 4, "columns")
	flag.Parse()
	jobs := make(chan int, 16)
	for i := 0; i < cfg.parallel; i++ {
		go func() { <-jobs }()
	}
	tick := time.NewTicker(*progress)
	defer tick.Stop()
	film(opts{cols: *cols - 1}, []int{1, 2, 3})
}

func film(o opts, frames []int) []int {
	return frames[:o.cols]
}
`))
}

// A flag compared with a constant after parsing is checked; a flag used only
// for text needs no check.
func TestCLINumberFlagUncheckedAccepts(t *testing.T) {
	assert.Empty(t, rulestest.GoProjectRuleLines(t, shellrules.NewCLINumberFlagUncheckedRule(), "app.go", `package main

import (
	"flag"
	"fmt"
	"os"
	"time"
)

type config struct{ parallel int }

func main() {
	var cfg config
	flag.IntVar(&cfg.parallel, "parallel", 1, "workers")
	every := flag.Duration("every", time.Second, "")
	label := flag.Int("label", 1, "")
	flag.Parse()
	if cfg.parallel <= 0 {
		fmt.Println("-parallel must be > 0")
		os.Exit(2)
	}
	if *every < time.Millisecond {
		os.Exit(2)
	}
	for i := 0; i < cfg.parallel; i++ {
		go func() {}()
	}
	t := time.NewTicker(*every)
	t.Stop()
	fmt.Println(*label)
}
`))
}

// Repro from a real project: a difficulty typed wrong on the command line was
// looked up in a map without ok, and the zero value silently turned the
// computer opponent into a second bot slot.
func TestCLIFlagMapLookupWithoutOK(t *testing.T) {
	assert.Equal(t, []int{15}, rulestest.GoProjectRuleLines(t, shellrules.NewCLIFlagMapLookupWithoutOKRule(), "app.go", `package main

import (
	"flag"
	"fmt"
)

type Difficulty int

var Difficulties = map[string]Difficulty{"easy": 1, "hard": 2}

func main() {
	diff := flag.String("diff", "hard", "")
	flag.Parse()
	fmt.Println(Difficulties[*diff])
}
`))
}

func TestCLIFlagMapAppendOnlySkipsBuiltinAppend(t *testing.T) {
	assert.Equal(t, []int{10}, rulestest.GoProjectRuleLines(t, shellrules.NewCLIFlagMapLookupWithoutOKRule(), "app.go", `package main

import "flag"

var groups = map[string]int{}

func main() {
	name := flag.String("name", "", "")
	flag.Parse()
	groups[*name] = max(groups[*name], 1)
}
`))
}

func TestCLIFlagMapAppendRequiresSameKey(t *testing.T) {
	assert.Equal(t, []int{11}, rulestest.GoProjectRuleLines(t, shellrules.NewCLIFlagMapLookupWithoutOKRule(), "app.go", `package main

import "flag"

var groups = map[string][]int{}

func main() {
	a := flag.String("a", "", "")
	b := flag.String("b", "", "")
	flag.Parse()
	groups[*a] = append(groups[*b], 1)
}
`))
}

func TestCLIFlagMapLookupWithoutOKAccepts(t *testing.T) {
	assert.Empty(t, rulestest.GoProjectRuleLines(t, shellrules.NewCLIFlagMapLookupWithoutOKRule(), "app.go", `package main

import (
	"flag"
	"fmt"
	"os"
)

var Difficulties = map[string]int{"easy": 1, "hard": 2}
var known = map[string]bool{"a": true}

func main() {
	diff := flag.String("diff", "hard", "")
	name := flag.String("name", "a", "")
	flag.Parse()
	d, ok := Difficulties[*diff]
	if !ok {
		os.Exit(2)
	}
	if known[*name] {
		fmt.Println(d)
	}
}
`))
}

// False positives from a real project: the flag was validated by a comma-ok
// lookup of the same map elsewhere, or the looked-up value is tested for nil
// right away.
func TestCLIFlagMapLookupValidatedElsewhere(t *testing.T) {
	assert.Empty(t, rulestest.GoProjectRuleLines(t, shellrules.NewCLIFlagMapLookupWithoutOKRule(), "app.go", `package main

import (
	"flag"
	"fmt"
	"os"
)

type ctl struct{ name string }

var ctls = map[string]*ctl{"a": {"a"}}
var scenes = map[string]*ctl{"x": {"x"}}

type config struct{ ctl, scene string }

func parse() config {
	var cfg config
	flag.StringVar(&cfg.ctl, "ctl", "a", "")
	flag.StringVar(&cfg.scene, "scene", "x", "")
	flag.Parse()
	if _, ok := ctls[cfg.ctl]; !ok {
		os.Exit(2)
	}
	return cfg
}

func main() {
	cfg := parse()
	fmt.Println(ctls[cfg.ctl].name)
	if layout := scenes[cfg.scene]; layout == nil {
		os.Exit(2)
	}
}
`))
}

// Repro from a real project: a program loaded its result log when a run
// started and wrote the loaded list plus its own record back when it ended;
// two runs at once kept only the later writer's record.
func TestSnapshotAppendedAndRewritten(t *testing.T) {
	patterntest.AssertWanted(t, dbrules.NewSnapshotAppendedAndRewrittenRule(), `package app

import (
	"encoding/json"
	"os"
	"syscall"
)

type Record struct{ Build, Result string }

type Picker struct {
	path string
	past []Record
}

func (s *Picker) load() ([]Record, error) {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return nil, err
	}
	var past []Record
	if err := json.Unmarshal(raw, &past); err != nil {
		return nil, err
	}
	return past, nil
}

func (s *Picker) save(past []Record) error {
	raw, err := json.Marshal(past)
	if err != nil {
		return err
	}
	return os.WriteFile(s.path, raw, 0o644)
}

func (s *Picker) Begin() error {
	past, err := s.load()
	if err != nil {
		return err
	}
	s.past = past
	return nil
}

func (s *Picker) End(rec Record) error {
	return s.save(append(s.past, rec)) // want
}

type ResultLog struct {
	Results []Record
}

func ReadLog(path string) (*ResultLog, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var h ResultLog
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, err
	}
	return &h, nil
}

func (h *ResultLog) Save(path string) error {
	raw, err := json.Marshal(h)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", raw, 0o644); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func AddResult(past *ResultLog, path string, rec Record) error {
	past.Results = append(past.Results, rec)
	return past.Save(path) // want
}

// AppendResult re-reads the file under a lock: the record of another process
// written since the start is kept.
func AppendResult(path string, rec Record) error {
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	h, err := ReadLog(path)
	if err != nil {
		return err
	}
	h.Results = append(h.Results, rec)
	return h.Save(path)
}

func appendLine(path string, line []byte) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(line); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func (s *Picker) Log(line []byte) error {
	return appendLine(s.path+".log", append(line, '\n'))
}
`)
}
