package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunGlintFullAndOldCompatibility(t *testing.T) {
	for _, old := range []bool{false, true} {
		t.Run(map[bool]string{false: "full", true: "old"}[old], func(t *testing.T) {
			dir := t.TempDir()
			script := filepath.Join(dir, "glint")
			body := "#!/bin/sh\ncase \" $* \" in *' --full '*) "
			if old {
				body += "echo 'Error: unknown flag: --full' >&2; exit 1"
			} else {
				body += "echo '{\"issues\":[],\"advisories\":[]}'; exit 0"
			}
			body += ";; esac\n"
			if old {
				body += "echo '{\"issues\":[],\"advisories\":[]}'\n"
			} else {
				body += "echo missing-full >&2; exit 1\n"
			}
			if err := os.WriteFile(script, []byte(body), 0700); err != nil {
				t.Fatal(err)
			}
			if _, _, err := runGlint(script, dir, "", "", "", true); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Both builds run in full mode, so a rule that changes its place between the
// ordinary and the full check keeps its findings there; the gate of a consumer
// gains or loses them, and the comparison says so.
func TestRuleMovedBetweenModesIsADifference(t *testing.T) {
	const ordinary, full = "alpha  Detects alpha [HIGH]", "alpha  Detects alpha [HIGH] (full only)"
	for name, test := range map[string]struct{ old, new, want string }{
		"back to the ordinary check": {full, ordinary, "+ a.go:3 alpha"},
		"to the full check":          {ordinary, full, "- a.go:3 alpha"},
		"full in both":               {full, full, ""},
		"ordinary in both":           {ordinary, ordinary, ""},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			t.Chdir(root) // outside git: the run marks the tree it stands in
			for path, text := range map[string]string{"alpha/.glint.yaml": "version: 1\n", "consumers.txt": "root " + root + "\n"} {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(root, path)), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(root, path), []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for bin, rule := range map[string]string{"old": test.old, "new": test.new} {
				script := "#!/bin/sh\nif [ \"$1\" = rules ]; then echo '  " + rule + "'; exit; fi\n" + fillsCache +
					"echo '{\"issues\":[{\"rule\":\"alpha\",\"file\":\"a.go\",\"line\":3,\"message\":\"m\"}]}'\nexit 1\n"
				if err := os.WriteFile(filepath.Join(root, bin), []byte(script), 0o700); err != nil { //nolint:gosec // an executable test double
					t.Fatal(err)
				}
			}
			var stdout, stderr strings.Builder
			run([]string{"-config", filepath.Join(root, "consumers.txt"), "-old", filepath.Join(root, "old"), "-new", filepath.Join(root, "new")}, &stdout, &stderr)
			var got []string
			for line := range strings.Lines(stdout.String()) {
				if line = strings.TrimSpace(line); strings.HasPrefix(line, "+ ") || strings.HasPrefix(line, "- ") {
					got = append(got, line)
				}
			}
			if joined := strings.Join(got, "|"); test.want == "" && joined != "" || !strings.HasPrefix(joined, test.want) {
				t.Fatalf("differences %q, want %q; stdout %q, stderr %q", joined, test.want, stdout.String(), stderr.String())
			}
		})
	}
}
