package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
)

// A baseline is the list of findings a project has accepted: check --baseline
// FILE reports only the findings beyond it, check --write-baseline FILE writes
// the list of the current run. It is a text file kept under version control,
// so a finding is accepted by a change a reviewer sees.
//
// A line of the file is one kind of finding: the file relative to the working
// directory, the rule, a hash of the code line, how many times the finding
// occurs, and the message. Neither line numbers nor the numbers inside a message are
// part of it: an old finding moved by an edit above it stays old, the same
// finding in another file or on another code line is new.
const baselineHeader = "# glint baseline: file, rule, code hash, count, message; written by glint check --write-baseline"

const baselineFields = 5

var digitRuns = regexp.MustCompile(`[0-9]+`)

// baselineEntry is what makes two findings of two runs the same one.
type baselineEntry struct {
	rule, file, code, message string
}

// baseline filters the findings of a run by an accepted list and collects the
// list of the run itself.
type baseline struct {
	// base is the directory the files of the entries are relative to.
	base string
	// left counts the accepted findings the run has not met yet; nil when the
	// run has no accepted list.
	left map[baselineEntry]int
	// met counts the findings of this run, accepted or not.
	met map[baselineEntry]int
	// accepted remembers the answer for a finding: overlapping roots report
	// the same one twice, and it takes one place of the list.
	accepted map[findingKey]bool
}

// newBaseline prepares the filter of a run; path is the accepted list, empty
// when the run has none.
func newBaseline(path string) (*baseline, error) {
	base, err := resolvedWorkingDir()
	if err != nil {
		return nil, err
	}
	b := &baseline{base: base, met: make(map[baselineEntry]int), accepted: make(map[findingKey]bool)}
	if path == "" {
		return b, nil
	}
	b.left, err = readBaseline(path)
	return b, err
}

// beyond returns the findings of a root that the accepted list does not hold.
func (b *baseline) beyond(root string, found core.ViolationList) (core.ViolationList, error) {
	if b == nil {
		return found, nil
	}
	var fresh core.ViolationList
	for _, v := range found {
		key := keyOfFinding(root, v)
		accepted, seen := b.accepted[key]
		if !seen {
			entry, err := b.entry(key.file, v)
			if err != nil {
				return nil, err
			}
			b.met[entry]++
			if accepted = b.left[entry] > 0; accepted {
				b.left[entry]--
			}
			b.accepted[key] = accepted
		}
		if !accepted {
			fresh = append(fresh, v)
		}
	}
	return fresh, nil
}

func (b *baseline) entry(file string, v *core.Violation) (baselineEntry, error) {
	rel, err := filepath.Rel(b.base, file)
	if err != nil {
		return baselineEntry{}, fmt.Errorf("baseline: name %s relative to %s: %w", file, b.base, err)
	}
	sum := sha256.Sum256([]byte(oneLine(v.Code)))
	return baselineEntry{
		rule:    v.Rule,
		file:    filepath.ToSlash(rel),
		code:    hex.EncodeToString(sum[:6]),
		message: digitRuns.ReplaceAllString(oneLine(v.Message), "#"),
	}, nil
}

func oneLine(text string) string { return strings.Join(strings.Fields(text), " ") }

// summary tells how the run compares with the accepted list.
func (b *baseline) summary(path string) string {
	fresh, known, gone := 0, 0, 0
	for _, accepted := range b.accepted {
		if accepted {
			known++
		} else {
			fresh++
		}
	}
	for _, count := range b.left {
		gone += count
	}
	return fmt.Sprintf("baseline %s: %d new, %d accepted, %d of the list not met in this run", path, fresh, known, gone)
}

// write saves the findings of the run as an accepted list.
func (b *baseline) write(path string) error {
	lines := make([]string, 0, len(b.met)+1)
	for entry, count := range b.met {
		lines = append(lines, strings.Join([]string{entry.file, entry.rule, entry.code, strconv.Itoa(count), entry.message}, "\t"))
	}
	slices.Sort(lines)
	text := strings.Join(slices.Insert(lines, 0, baselineHeader), "\n") + "\n"
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		return fmt.Errorf("write baseline: %w", err)
	}
	return nil
}

func readBaseline(path string) (map[baselineEntry]int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read baseline: %w", err)
	}
	header, rest, _ := strings.Cut(string(data), "\n")
	if header != baselineHeader {
		return nil, fmt.Errorf("read baseline %s: the first line is not %q", path, baselineHeader)
	}
	entries := make(map[baselineEntry]int)
	number := 1
	for line := range strings.Lines(rest) {
		number++
		fields := strings.SplitN(strings.TrimSuffix(line, "\n"), "\t", baselineFields)
		if len(fields) != baselineFields {
			return nil, fmt.Errorf("read baseline %s:%d: %d fields instead of %d", path, number, len(fields), baselineFields)
		}
		count, err := strconv.Atoi(fields[3])
		if err != nil || count < 1 {
			return nil, fmt.Errorf("read baseline %s:%d: the count %q is not a positive number", path, number, fields[3])
		}
		entries[baselineEntry{file: fields[0], rule: fields[1], code: fields[2], message: fields[4]}] += count
	}
	return entries, nil
}

// runBaseline opens the baseline of --baseline; with only --write-baseline it
// is empty. No flag — nil: findings are not compared.
func runBaseline() (*baseline, error) {
	if flagBaseline == "" && flagWriteBaseline == "" {
		return nil, nil
	}
	return newBaseline(flagBaseline)
}

// finishBaseline prints how the run met --baseline and writes --write-baseline.
func finishBaseline(b *baseline) error {
	if flagBaseline != "" {
		fmt.Fprintln(os.Stderr, b.summary(flagBaseline))
	}
	if flagWriteBaseline == "" {
		return nil
	}
	return b.write(flagWriteBaseline)
}
