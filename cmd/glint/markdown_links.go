package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"

	"github.com/spf13/cobra"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/doccheck"
)

var markdownLinksCmd = &cobra.Command{
	Use:   "md-links [paths...]",
	Short: "List the files Markdown links name, as JSON",
	Long: `List the local targets of the links in the Markdown documents glint check reads
under the paths, as the rule md-broken-link resolves them: a JSON array of
objects with the absolute paths "document" and "target" and the "line" of the
link. Targets that do not exist and targets outside the project are listed too;
links in code and comments, web links and anchors of the same page are not.`,
	RunE: runMarkdownLinks,
}

// markdownLink is one link in the output of glint md-links.
type markdownLink struct {
	Document string `json:"document"`
	Line     int    `json:"line"`
	Target   string `json:"target"`
}

func runMarkdownLinks(cmd *cobra.Command, args []string) error {
	roots, err := analysisRoots(args)
	if err != nil {
		return err
	}
	links := []markdownLink{}
	for _, root := range roots {
		cfg, _, err := loadConfig(root.dir)
		if err != nil {
			return err
		}
		walker := core.NewWalker(root.dir, cfg).WithGoParsing(false).WithScopes(root.walkScopes()).
			WithRequiredFilePredicate(func(path string) bool { return filepath.Ext(path) == ".md" })
		documents, walkErrors := walker.WalkSync()
		if len(walkErrors) > 0 {
			return fmt.Errorf("walk Markdown documents: %w", errors.Join(walkErrors...))
		}
		sort.Slice(documents, func(i, j int) bool { return documents[i].Path < documents[j].Path })
		for _, document := range documents {
			for _, link := range doccheck.LocalMarkdownLinks(document) {
				links = append(links, markdownLink{Document: document.Path, Line: link.Line, Target: link.Path})
			}
		}
	}
	encoder := json.NewEncoder(cmd.OutOrStdout())
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(links); err != nil {
		return fmt.Errorf("write Markdown links: %w", err)
	}
	return nil
}
