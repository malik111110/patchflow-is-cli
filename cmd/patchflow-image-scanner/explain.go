package cmd

import (
	"context"
	"fmt"
	"os"
	"sort"
	"text/tabwriter"
	"time"

	"github.com/patchflow/patchflow-is-cli/internal/config"
	"github.com/patchflow/patchflow-is-cli/internal/model"
	"github.com/patchflow/patchflow-is-cli/internal/scan"
	vulndb "github.com/patchflow/patchflow-is-cli/internal/vuln/db"
	"github.com/patchflow/patchflow-is-cli/internal/vuln/matcher"
	"github.com/spf13/cobra"
)

var (
	explainImage    string
	explainPlatform string
	explainInput    string
)

var explainCmd = &cobra.Command{
	Use:   "explain CVE-YYYY-NNNNN",
	Short: "Explain why a vulnerability matches an image and how to fix it",
	Long: `Explain a specific vulnerability in the context of an image.

Shows the match reasoning (which advisory tier matched, confidence score,
evidence), the installed vs fixed version, and a fix-path recommendation.

Examples:
  patchflow-image-scanner explain CVE-2023-42363 --image alpine:3.20
  patchflow-image-scanner explain GHSA-xxxx-xxxx --image ubuntu:22.04
  patchflow-image-scanner explain CVE-2024-12345  # lookup-only (no image)`,
	Args: cobra.ExactArgs(1),
	RunE: runExplain,
}

func init() {
	explainCmd.Flags().StringVar(&explainImage, "image", "", "Image reference to check the vuln against")
	explainCmd.Flags().StringVar(&explainPlatform, "platform", "", "Platform for multi-arch images")
	explainCmd.Flags().StringVar(&explainInput, "input", "", "Local tarball or OCI layout path")
	rootCmd.AddCommand(explainCmd)
}

func runExplain(cmd *cobra.Command, args []string) error {
	ctx, cancel := context.WithTimeout(persistentCtx(cmd), 5*time.Minute)
	defer cancel()

	vulnID := args[0]

	dbPath := config.VulnDBPath()
	database, err := vulndb.OpenReadOnly(dbPath)
	if err != nil {
		if isDBNotFound(err) {
			return fmt.Errorf("vulnerability database not found — run 'pf-db-builder' first")
		}
		return fmt.Errorf("open vuln db: %w", err)
	}
	defer database.Close()

	m := matcher.New(database, 0) // threshold 0 = show all tiers

	// Advisory lookup — always shown.
	rows, err := m.ExplainVuln(ctx, vulnID)
	if err != nil {
		return fmt.Errorf("lookup %s: %w", vulnID, err)
	}
	if len(rows) == 0 {
		fmt.Fprintf(os.Stderr, "No advisory records found for %s in local DB.\n", vulnID)
		fmt.Fprintf(os.Stderr, "Run 'pf-db-builder' to refresh the database.\n")
		return nil
	}

	fmt.Fprintf(os.Stdout, "Advisory: %s\n", vulnID)
	if len(rows) > 0 && rows[0].Summary != "" {
		fmt.Fprintf(os.Stdout, "Summary:  %s\n", rows[0].Summary)
	}
	fmt.Fprintln(os.Stdout)

	// Affected packages table.
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ECOSYSTEM\tPACKAGE\tDISTRO\tFIXED IN\tSTATUS\tSOURCE\tCONF")
	for _, r := range rows {
		fixed := r.FixedVersion
		if fixed == "" {
			fixed = "(none)"
		}
		fmt.Fprintf(w, "%s\t%s\t%s/%s\t%s\t%s\t%s\t%d\n",
			"deb/alpine", // ecosystem field not in AffectedRow — use source
			r.SourcePackage,
			"", "",
			fixed,
			r.Status,
			r.SourceName,
			r.Confidence,
		)
	}
	_ = w.Flush()

	// If an image was specified, scan it and show per-package match results.
	if explainImage == "" && explainInput == "" {
		return nil
	}

	fmt.Fprintln(os.Stdout, "\n--- Image match ---")
	ref := explainImage

	scanner := scan.New()
	out, err := scanner.Scan(ctx, scan.Request{
		Ref:      ref,
		Input:    explainInput,
		Platform: explainPlatform,
	})
	if err != nil {
		return fmt.Errorf("scan image: %w", err)
	}
	defer out.Close()

	result := out.Result
	if result.OS == nil {
		fmt.Fprintln(os.Stdout, "OS not detected — cannot perform distro-aware matching.")
		return nil
	}

	fmt.Fprintf(os.Stdout, "Image: %s  OS: %s %s  Packages: %d\n\n",
		displayRef(result.Image), result.OS.Name, result.OS.VersionID, len(result.Packages))

	type hit struct {
		pkg     model.Package
		results []matcher.MatchResult
	}
	var hits []hit

	for _, pkg := range result.Packages {
		matches, err := m.ExplainPackage(ctx, pkg, *result.OS)
		if err != nil {
			continue
		}
		for _, mr := range matches {
			if mr.VulnID == vulnID {
				hits = append(hits, hit{pkg: pkg, results: matches})
				break
			}
		}
	}

	if len(hits) == 0 {
		fmt.Fprintf(os.Stdout, "✓  %s not found in this image's packages.\n", vulnID)
		return nil
	}

	// Sort by confidence descending.
	sort.Slice(hits, func(i, j int) bool {
		ci, cj := 0, 0
		for _, mr := range hits[i].results {
			if mr.Confidence > ci {
				ci = mr.Confidence
			}
		}
		for _, mr := range hits[j].results {
			if mr.Confidence > cj {
				cj = mr.Confidence
			}
		}
		return ci > cj
	})

	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "PACKAGE\tINSTALLED\tFIXED\tMATCH TYPE\tCONF\tLAYER")
	for _, h := range hits {
		for _, mr := range h.results {
			if mr.VulnID != vulnID {
				continue
			}
			layer := truncate(mr.LayerCreatedBy, 50)
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\n",
				mr.PackageName, mr.InstalledVersion,
				mr.FixedVersion, mr.Type, mr.Confidence, layer)
		}
	}
	_ = tw.Flush()

	return nil
}
