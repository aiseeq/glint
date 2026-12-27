package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// listMarkdownLinks runs the command on a path of root and returns its links
// with the paths relative to root.
func listMarkdownLinks(t *testing.T, root string, args ...string) []markdownLink {
	t.Helper()
	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	require.NoError(t, runMarkdownLinks(cmd, args))
	var links []markdownLink
	require.NoError(t, json.Unmarshal(out.Bytes(), &links))
	for i := range links {
		for _, path := range []*string{&links[i].Document, &links[i].Target} {
			require.True(t, filepath.IsAbs(*path), *path)
			rel, err := filepath.Rel(root, *path)
			require.NoError(t, err)
			*path = rel
		}
	}
	return links
}

func writeMarkdownTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	for name, content := range files {
		path := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	}
	return root
}

func TestMarkdownLinksCommand(t *testing.T) {
	root := writeMarkdownTree(t, map[string]string{
		".glint.yaml":     "version: 1\n",
		"README.md":       "# projectA\n\n[outer](../projectB/notes.md#top) and [inner](docs/guide.md?v=2)\n",
		"docs/guide.md":   "[root](/README.md), [percent](a%b.md), [space](my%20file.md)\n[code in text: `a[0]`](../../x.md)\n![image](<img (1).png>)\n",
		"docs/reached.md": "[built](../out/report.md) [link](alias.md) [missing](nowhere.md)\n",
		"docs/code.md": "```\n[fenced](fenced.md)\n```\n\n    [indented](indented.md)\n\nInline `[span](span.md)` <!-- [hidden](hidden.md) -->\n" +
			"[web](https://example.com/a.md) [mail](mailto:a@example.com) [anchor](#top)\n",
		"docs/notes.txt": "[text](text.md)\n",
		"out/report.md":  "built\n",
	})
	require.NoError(t, os.Symlink("guide.md", filepath.Join(root, "docs", "alias.md")))
	t.Chdir(root)

	guide := func(document string) []markdownLink {
		return []markdownLink{
			{Document: document, Line: 1, Target: "README.md"},
			{Document: document, Line: 1, Target: "docs/a%b.md"},
			{Document: document, Line: 1, Target: "docs/my file.md"},
			{Document: document, Line: 2, Target: "../x.md"},
			{Document: document, Line: 3, Target: "docs/img (1).png"},
		}
	}
	docs := append(guide("docs/alias.md"), guide("docs/guide.md")...)
	docs = append(docs,
		markdownLink{Document: "docs/reached.md", Line: 1, Target: "out/report.md"},
		markdownLink{Document: "docs/reached.md", Line: 1, Target: "docs/alias.md"},
		markdownLink{Document: "docs/reached.md", Line: 1, Target: "docs/nowhere.md"},
	)
	whole := append([]markdownLink{
		{Document: "README.md", Line: 3, Target: "../projectB/notes.md"},
		{Document: "README.md", Line: 3, Target: "docs/guide.md"},
	}, docs...)
	assert.Equal(t, whole, listMarkdownLinks(t, root))
	assert.Equal(t, guide("docs/guide.md"), listMarkdownLinks(t, root, "docs/guide.md"))
}

// The documents are the ones check reads: a path is resolved by the
// configuration above it, and an excluded document is not listed.
func TestMarkdownLinksFollowTheConfiguration(t *testing.T) {
	root := writeMarkdownTree(t, map[string]string{
		".glint.yaml":        "version: 1\nsettings:\n  exclude:\n    - \"docs/old/*\"\n",
		"docs/new.md":        "[root](/README.md)\n",
		"docs/old/legacy.md": "[gone](gone.md)\n",
		"README.md":          "[outer](../notes.md)\n",
	})
	t.Chdir(root)
	assert.Equal(t, []markdownLink{{Document: "docs/new.md", Line: 1, Target: "README.md"}}, listMarkdownLinks(t, root, "docs"))
}

// A tree without links is an empty list, not null.
func TestMarkdownLinksEmptyList(t *testing.T) {
	t.Chdir(writeMarkdownTree(t, map[string]string{"README.md": "# projectA\n"}))
	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	require.NoError(t, runMarkdownLinks(cmd, nil))
	assert.Equal(t, "[]\n", out.String())
}

// The command is one of glint, reads the documents of every root it is given
// and fails, without a list, when a document cannot be read.
func TestMarkdownLinksOfSeveralRoots(t *testing.T) {
	command, _, err := rootCmd.Find([]string{"md-links"})
	require.NoError(t, err)
	require.Same(t, markdownLinksCmd, command)

	first := writeMarkdownTree(t, map[string]string{"a.md": "[one](one.md)\n"})
	second := writeMarkdownTree(t, map[string]string{"b.md": "[two](two.md)\n"})
	links := listMarkdownLinks(t, first, first, second)
	require.Len(t, links, 2)
	assert.Equal(t, markdownLink{Document: "a.md", Line: 1, Target: "one.md"}, links[0])
	assert.Equal(t, "two.md", filepath.Base(links[1].Target))

	require.NoError(t, os.Symlink("nowhere", filepath.Join(second, "broken.md")))
	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	require.Error(t, runMarkdownLinks(cmd, []string{first, second}))
	assert.Empty(t, out.String())
}
