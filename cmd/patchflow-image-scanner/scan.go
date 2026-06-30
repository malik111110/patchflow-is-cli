package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/patchflow/patchflow-is-cli/internal/config"
	"github.com/patchflow/patchflow-is-cli/internal/exitcode"
	"github.com/patchflow/patchflow-is-cli/internal/model"
	"github.com/patchflow/patchflow-is-cli/internal/scan"
	"github.com/patchflow/patchflow-is-cli/internal/sbom/cyclonedx"
	vulndb "github.com/patchflow/patchflow-is-cli/internal/vuln/db"
	"github.com/patchflow/patchflow-is-cli/internal/vuln/matcher"
	"github.com/spf13/cobra"
)

var (
	scanFormat     string
	scanOutput     string
	scanInput      string
	scanPlatform   string
	scanTimeout    time.Duration
	scanShowLayers bool
	// Phase 2 vulnerability flags
	scanVulns      bool   // --vulns: run the vulnerability matcher
	scanFailOn     string // --fail-on: critical|high|medium|low|any
	scanSeverities string // --severities: comma-separated filter
)

var scanCmd = &cobra.Command{
	Use:   "scan [IMAGE]",
	Short: "Scan a container image: catalog packages and emit an SBOM",
	Long: `Scan a container image using the native PatchFlow engine.

Resolves the image (registry, digest, tarball, OCI layout, Docker/Podman
daemon), reconstructs the layered filesystem, detects the OS, catalogs OS
packages with layer attribution, and emits a PatchFlow-native JSON or
CycloneDX SBOM.

Examples:
  patchflow-image-scanner scan alpine:3.20
  patchflow-image-scanner scan ghcr.io/org/api@sha256:abc... --format json
  patchflow-image-scanner scan --input image.tar --format cyclonedx -o sbom.json
  patchflow-image-scanner scan docker-daemon:myapp:latest
  patchflow-image-scanner scan podman:myapp:latest --platform linux/arm64`,
	Args: cobra.MaximumNArgs(1),
	RunE: runScan,
}

func init() {
	scanCmd.Flags().StringVarP(&scanFormat, "format", "f", "table", "Output format: table, json, cyclonedx")
	scanCmd.Flags().StringVarP(&scanOutput, "output", "o", "", "Write report to file (stdout if omitted)")
	scanCmd.Flags().StringVar(&scanInput, "input", "", "Local tarball or OCI layout path (instead of a registry ref)")
	scanCmd.Flags().StringVar(&scanPlatform, "platform", "", "Platform for multi-arch manifests (e.g. linux/amd64)")
	scanCmd.Flags().DurationVar(&scanTimeout, "timeout", 10*time.Minute, "Scan timeout")
	scanCmd.Flags().BoolVar(&scanShowLayers, "show-layers", false, "List layer provenance in the output")
	// Phase 2 flags
	scanCmd.Flags().BoolVar(&scanVulns, "vulns", false, "Run vulnerability matching after cataloging (requires local vuln DB)")
	scanCmd.Flags().StringVar(&scanFailOn, "fail-on", "", "Exit non-zero if findings at or above this severity: critical|high|medium|low|any")
	scanCmd.Flags().StringVar(&scanSeverities, "severities", "", "Filter findings to these severities (comma-separated, e.g. critical,high)")
	rootCmd.AddCommand(scanCmd)
}

func runScan(cmd *cobra.Command, args []string) error {
	ctx, cancel := context.WithTimeout(persistentCtx(cmd), scanTimeout)
	defer cancel()

	ref := ""
	if len(args) == 1 {
		ref = args[0]
	}
	if ref == "" && scanInput == "" {
		return cmd.Usage()
	}

	scanner := scan.New()

	// Phase 2: attach vulnerability matcher if --vulns requested or a DB exists.
	if scanVulns {
		dbPath := config.VulnDBPath()
		database, err := vulndb.OpenReadOnly(dbPath)
		if err != nil {
			if isDBNotFound(err) {
				fmt.Fprintf(os.Stderr,
					"Warning: vuln DB not found at %s — skipping vulnerability matching.\n"+
						"Run 'pf-db-builder' to build it.\n", dbPath)
			} else {
				return fmt.Errorf("open vuln db: %w", err)
			}
		} else {
			defer database.Close()
			scanner.Matcher = matcher.New(database, 70)
		}
	}

	out, err := scanner.Scan(ctx, scan.Request{
		Ref:      ref,
		Input:    scanInput,
		Platform: scanPlatform,
	})
	if err != nil {
		return exitErr{err: err, code: classifyErr(err)}
	}
	defer out.Close()

	res := out.Result

	// Apply severity filter.
	if scanSeverities != "" {
		res.Findings = filterFindings(res.Findings, parseSeverityList(scanSeverities))
	}

	var writeErr error
	if scanOutput != "" {
		writeErr = writeScanToFile(res, scanOutput, scanFormat)
	} else {
		writeErr = printScanTo(os.Stdout, res, scanFormat, isJSON(ctx), isQuiet(ctx))
	}

	// CI gate: fail if findings at or above --fail-on severity.
	if writeErr == nil && scanFailOn != "" {
		if count := countAboveSeverity(res.Findings, scanFailOn); count > 0 {
			fmt.Fprintf(os.Stderr, "\n%d finding(s) at or above %s severity — failing.\n", count, strings.ToUpper(scanFailOn))
			return exitErr{err: fmt.Errorf("findings threshold exceeded"), code: exitcode.FindingsFound}
		}
	}
	return writeErr
}

// filterFindings returns only findings whose Severity is in allowedSeverities.
func filterFindings(findings []model.Finding, allowed map[string]bool) []model.Finding {
	if len(allowed) == 0 {
		return findings
	}
	out := findings[:0]
	for _, f := range findings {
		if allowed[strings.ToUpper(string(f.Severity))] {
			out = append(out, f)
		}
	}
	return out
}

// countAboveSeverity counts findings at or above the given severity level.
func countAboveSeverity(findings []model.Finding, level string) int {
	order := map[string]int{"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "ANY": 0}
	threshold := order[strings.ToUpper(level)]
	count := 0
	for _, f := range findings {
		if sev, ok := order[strings.ToUpper(string(f.Severity))]; ok && sev >= threshold {
			count++
		}
	}
	return count
}

// parseSeverityList splits "critical,high" → map{"CRITICAL":true,"HIGH":true}.
func parseSeverityList(s string) map[string]bool {
	m := make(map[string]bool)
	for _, sv := range strings.Split(s, ",") {
		sv = strings.TrimSpace(strings.ToUpper(sv))
		if sv != "" {
			m[sv] = true
		}
	}
	return m
}

// writeScanToFile writes the scan result to a file in the requested format.
func writeScanToFile(res *model.ScanResult, path, format string) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	defer f.Close()
	return printScanTo(f, res, format, false, false)
}

// printScanTo renders the scan result to w in the requested format.
func printScanTo(w io.Writer, res *model.ScanResult, format string, jsonMode, quiet bool) error {
	switch format {
	case "json":
		return writeJSON(w, res)
	case "cyclonedx":
		if res.SBOM == nil {
			return fmt.Errorf("no SBOM available")
		}
		return cyclonedx.WriteJSON(w, res.SBOM)
	default: // table
		if jsonMode {
			return writeJSON(w, res)
		}
		return printScanTable(w, res, quiet)
	}
}

// printScanTable renders a human-readable summary to w.
func printScanTable(w io.Writer, res *model.ScanResult, quiet bool) error {
	fmt.Fprintf(w, "Image:    %s\n", displayRef(res.Image))
	fmt.Fprintf(w, "Digest:   %s\n", res.Image.Digest)
	if res.OS != nil {
		osStr := res.OS.Name
		if res.OS.VersionID != "" {
			osStr += " " + res.OS.VersionID
		}
		if res.OS.Codename != "" {
			osStr += " (" + res.OS.Codename + ")"
		}
		fmt.Fprintf(w, "OS:       %s\n", osStr)
	} else {
		fmt.Fprintf(w, "OS:       (unknown / distroless)\n")
	}
	fmt.Fprintf(w, "Layers:   %d\n", len(res.Layers))
	fmt.Fprintf(w, "Packages: %d\n", len(res.Packages))
	if !quiet {
		fmt.Fprintf(w, "Scan time: %s\n", res.EndedAt.Sub(res.StartedAt).Round(time.Millisecond))
	}

	if scanShowLayers && len(res.Layers) > 0 {
		fmt.Fprintln(w, "\nLayers:")
		for i, l := range res.Layers {
			created := ""
			if !l.Created.IsZero() {
				created = l.Created.Format(time.RFC3339)
			}
			fmt.Fprintf(w, "  %d. %s  %s\n", i+1, shortDigestLine(l.LayerDigest), created)
			if l.CreatedBy != "" {
				fmt.Fprintf(w, "     %s\n", truncate(l.CreatedBy, 100))
			}
		}
	}

	// Group packages by type for a compact summary.
	byType := map[string]int{}
	for _, p := range res.Packages {
		byType[p.Type+"/"+p.Ecosystem]++
	}
	if len(byType) > 0 {
		fmt.Fprintln(w, "\nBy ecosystem:")
		keys := make([]string, 0, len(byType))
		for k := range byType {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(w, "  %-20s %d\n", k, byType[k])
		}
	}

	// Show a sample of packages (first 30, sorted by name).
	if len(res.Packages) > 0 && !quiet {
		sample := make([]model.Package, len(res.Packages))
		copy(sample, res.Packages)
		sort.Slice(sample, func(i, j int) bool { return sample[i].Name < sample[j].Name })
		limit := 30
		if len(sample) < limit {
			limit = len(sample)
		}
		fmt.Fprintf(w, "\nPackages (showing %d of %d):\n", limit, len(sample))
		for i := 0; i < limit; i++ {
			p := sample[i]
			fmt.Fprintf(w, "  %-30s %-20s %s\n", p.Name, p.Version, p.Ecosystem)
		}
		if len(sample) > limit {
			fmt.Fprintf(w, "  ... and %d more\n", len(sample)-limit)
		}
	}

	// Findings table (Phase 2 + Phase 4).
	if len(res.Findings) > 0 {
		sorted := make([]model.Finding, len(res.Findings))
		copy(sorted, res.Findings)
		sort.Slice(sorted, func(i, j int) bool {
			oi := severityOrder(string(sorted[i].Severity))
			oj := severityOrder(string(sorted[j].Severity))
			if oi != oj {
				return oi > oj
			}
			if sorted[i].Type != sorted[j].Type {
				return sorted[i].Type < sorted[j].Type
			}
			return sorted[i].ID < sorted[j].ID
		})

		// Summary counts by severity and type.
		sevCounts := map[string]int{}
		typeCounts := map[string]int{}
		for _, f := range sorted {
			sevCounts[string(f.Severity)]++
			typeCounts[string(f.Type)]++
		}
		fmt.Fprintf(w, "\nFindings: %d", len(sorted))
		for _, sev := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"} {
			if n := sevCounts[sev]; n > 0 {
				fmt.Fprintf(w, "  %s:%d", sev, n)
			}
		}
		fmt.Fprintln(w)
		for _, typ := range []string{"VULNERABILITY", "SECRET", "IMAGE_HARDENING", "MISCONFIGURATION"} {
			if n := typeCounts[typ]; n > 0 {
				fmt.Fprintf(w, "  %s:%d", typ, n)
			}
		}
		fmt.Fprintln(w)

		if !quiet {
			// Vulnerability block.
			var vulns []model.Finding
			var other []model.Finding
			for _, f := range sorted {
				if f.Type == model.FindingTypeVulnerability {
					vulns = append(vulns, f)
				} else {
					other = append(other, f)
				}
			}
			if len(vulns) > 0 {
				tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
				fmt.Fprintln(tw, "\nSEVERITY\tVULN ID\tPACKAGE\tINSTALLED\tFIXED IN\tCONF\tMATCH")
				for _, f := range vulns {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\n",
						f.Severity, f.VulnerabilityID,
						f.PackageName, f.PackageVersion,
						f.FixedVersion,
						f.Confidence,
						f.MatchType,
					)
				}
				_ = tw.Flush()
			}
			if len(other) > 0 {
				tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
				fmt.Fprintln(tw, "\nSEVERITY\tTYPE\tID\tTITLE\tDESCRIPTION")
				for _, f := range other {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
						f.Severity, f.Type, f.ID,
						truncate(f.Title, 40),
						truncate(f.Description, 60),
					)
				}
				_ = tw.Flush()
			}
		}
	} else if scanVulns {
		fmt.Fprintln(w, "\nFindings: 0  (no vulnerabilities matched)")
	}

	return nil
}

func severityOrder(sev string) int {
	switch strings.ToUpper(sev) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	}
	return 0
}

// writeJSON writes the result as indented JSON.
func writeJSON(w io.Writer, v interface{}) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// displayRef returns the most human-friendly reference for an image.
func displayRef(id model.ImageIdentity) string {
	if id.Repository != "" {
		if id.Tag != "" {
			return id.Registry + "/" + id.Repository + ":" + id.Tag
		}
		return id.Registry + "/" + id.Repository
	}
	return id.OriginalRef
}

// shortDigestLine trims a digest to "sha256:abcd…".
func shortDigestLine(d string) string {
	if len(d) > 19 {
		return d[:19] + "…"
	}
	return d
}

// truncate cuts s to n runes, appending "…" if shortened.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// exitErr wraps an error with a structured exit code.
type exitErr struct {
	err  error
	code int
}

func (e exitErr) Error() string { return e.err.Error() }
func (e exitErr) ExitCode() int { return e.code }

// classifyErr maps a scan error to a structured exit code.
func classifyErr(err error) int {
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "timeout"), strings.Contains(msg, "deadline"):
		return exitcode.Timeout
	case strings.Contains(msg, "unauthorized"), strings.Contains(msg, "forbidden"):
		return exitcode.AuthError
	case strings.Contains(msg, "no such host"), strings.Contains(msg, "connection"), strings.Contains(msg, "pull"):
		return exitcode.NetworkError
	default:
		return exitcode.InternalError
	}
}
