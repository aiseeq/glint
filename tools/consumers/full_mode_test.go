package main

import (
	"os"
	"path/filepath"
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
