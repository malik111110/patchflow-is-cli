package cmd

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/patchflow/patchflow-is-cli/internal/config"
	"github.com/patchflow/patchflow-is-cli/internal/exitcode"
	"github.com/patchflow/patchflow-is-cli/internal/model"
	"github.com/patchflow/patchflow-is-cli/internal/scan"
	vulndb "github.com/patchflow/patchflow-is-cli/internal/vuln/db"
	"github.com/patchflow/patchflow-is-cli/internal/vuln/matcher"
	"github.com/spf13/cobra"
)

var (
	diffFormat    string
	diffOutput    string
	diffPlatform  string
	diffTimeout   time.Duration
	diffVulns     bool
	diffFailOn    string
	diffInput     string
)

var diffCmd = &cobra.Command{
	Use:   "diff [OLD] [NEW]",
	Short: "Compare two images and surface what changed (packages, layers, and vulns)",
	Long: `Compare two container images and report the delta: packages added,
removed, or upgraded, layers introduced, and newly introduced vulnerabilities.

This is the killer command for CI/CD delta analysis: it shows only what
changed between image versions, with layer attribution for each new package
and vulnerability.

Examples:
  patchflow-image-scanner diff old@sha256:aaa new@sha256:bbb
  patchflow-image-scanner diff alpine:3.19 alpine:3.20 --format json
  patchflow-image-scanner diff old@sha256:aaa new@sha256:bbb --vulns --fail-on new-high
  patchflow-image-scanner diff --input image.tar --input image.tar --vulns`,
	Args: func(cmd *cobra.Command, args []string) error {
		if diffInput != "" {
			// When --input is provided, no positional arguments are required.
			return nil
		}
		return cobra.ExactArgs(2)(cmd, args)
	},
	RunE: runDiff,
}

func init() {
	diffCmd.Flags().StringVarP(&diffFormat, "format", "f", "table", "Output format: table, json")
	diffCmd.Flags().StringVarP(&diffOutput, "output", "o", "", "Write diff to file (stdout if omitted)")
	diffCmd.Flags().StringVar(&diffPlatform, "platform", "", "Platform for multi-arch manifests")
	diffCmd.Flags().DurationVar(&diffTimeout, "timeout", 15*time.Minute, "Scan timeout (applies to both images)")
	diffCmd.Flags().BoolVar(&diffVulns, "vulns", false, "Run vulnerability matching on both images and report new findings")
	diffCmd.Flags().StringVar(&diffFailOn, "fail-on", "", "Exit non-zero if new findings at or above this severity: new-critical|new-high|new-medium|new-low|any")
	diffCmd.Flags().StringVar(&diffInput, "input", "", "Local tarball or OCI layout path to diff against itself (use with a single image argument or none)")
	rootCmd.AddCommand(diffCmd)
}

func runDiff(cmd *cobra.Command, args []string) error {
	ctx, cancel := context.WithTimeout(persistentCtx(cmd), diffTimeout)
	defer cancel()

	oldRef, newRef := "", ""
	if len(args) >= 2 {
		oldRef, newRef = args[0], args[1]
	} else if len(args) == 1 {
		oldRef, newRef = args[0], args[0]
	}

	oldRes, err := scanOne(ctx, oldRef)
	if err != nil {
		return fmt.Errorf("scan old image: %w", err)
	}
	defer oldRes.Close()

	newRes, err := scanOne(ctx, newRef)
	if err != nil {
		return fmt.Errorf("scan new image: %w", err)
	}
	defer newRes.Close()

	delta := computeDelta(oldRes.Result, newRes.Result)

	w := os.Stdout
	if diffOutput != "" {
		f, err := os.Create(diffOutput)
		if err != nil {
			return fmt.Errorf("create %s: %w", diffOutput, err)
		}
		defer f.Close()
		w = f
	}

	var writeErr error
	if diffFormat == "json" || isJSON(ctx) {
		writeErr = writeJSON(w, delta)
	} else {
		writeErr = printDeltaTable(w, delta, oldRes.Result, newRes.Result)
	}

	if writeErr == nil && diffFailOn != "" {
		if count := countNewAboveSeverity(delta.NewVulns, diffFailOn); count > 0 {
			fmt.Fprintf(os.Stderr, "\n%d new finding(s) at or above %s severity — failing.\n", count, strings.ToUpper(diffFailOn))
			return exitErr{err: fmt.Errorf("new finding threshold exceeded"), code: exitcode.FindingsFound}
		}
	}
	return writeErr
}

// scanOne runs a single scan for the diff command. If --vulns is set, it
// attaches the vulnerability matcher to the scanner.
func scanOne(ctx context.Context, ref string) (*scan.ScanOutput, error) {
	scanner := scan.New()
	if diffVulns {
		dbPath := config.VulnDBPath()
		database, err := vulndb.OpenReadOnly(dbPath)
		if err != nil {
			if isDBNotFound(err) {
				fmt.Fprintf(os.Stderr,
					"Warning: vuln DB not found at %s — skipping vulnerability matching.\n"+
						"Run 'pf-db-builder' to build it.\n", dbPath)
			} else {
				return nil, fmt.Errorf("open vuln db: %w", err)
			}
		} else {
			defer database.Close()
			scanner.Matcher = matcher.New(database, 70)
		}
	}
	input := ""
	if diffInput != "" {
		input = diffInput
	}
	return scanner.Scan(ctx, scan.Request{Ref: ref, Input: input, Platform: diffPlatform})
}

// Delta is the structured diff between two scan results.
type Delta struct {
	Old            model.ImageIdentity `json:"old"`
	New            model.ImageIdentity `json:"new"`
	Added          []model.Package     `json:"added"`
	Removed        []model.Package     `json:"removed"`
	Upgraded       []PackageUpgrade    `json:"upgraded"`
	Layers         LayerDelta          `json:"layers"`
	NewVulns       []model.Finding     `json:"new_vulnerabilities"`
	RemovedVulns   []model.Finding     `json:"removed_vulnerabilities"`
	UnchangedVulns []model.Finding     `json:"unchanged_vulnerabilities"`
}

// PackageUpgrade records a version change for an existing package.
type PackageUpgrade struct {
	Name         string `json:"name"`
	Ecosystem    string `json:"ecosystem"`
	OldVersion   string `json:"old_version"`
	NewVersion   string `json:"new_version"`
	LayerDigest  string `json:"layer_digest,omitempty"`
}

// LayerDelta summarizes added/removed layers.
type LayerDelta struct {
	Added   []model.LayerProvenance `json:"added"`
	Removed []model.LayerProvenance `json:"removed"`
}

// computeDelta builds a Delta from two scan results, keyed by
// ecosystem:name.
func computeDelta(old, new *model.ScanResult) *Delta {
	oldMap := indexPackages(old.Packages)
	newMap := indexPackages(new.Packages)

	d := &Delta{Old: old.Image, New: new.Image}

	seen := map[string]bool{}
	for key, np := range newMap {
		seen[key] = true
		op, existed := oldMap[key]
		switch {
		case !existed:
			d.Added = append(d.Added, np)
		case op.Version != np.Version:
			d.Upgraded = append(d.Upgraded, PackageUpgrade{
				Name:        np.Name,
				Ecosystem:   np.Ecosystem,
				OldVersion:  op.Version,
				NewVersion:  np.Version,
				LayerDigest: np.LayerDigest,
			})
		}
	}
	for key, op := range oldMap {
		if !seen[key] {
			d.Removed = append(d.Removed, op)
		}
	}

	d.Layers = LayerDelta{
		Added:   layerDiff(new.Layers, old.Layers),
		Removed: layerDiff(old.Layers, new.Layers),
	}

	oldVulns := filterByType(old.Findings, model.FindingTypeVulnerability)
	newVulns := filterByType(new.Findings, model.FindingTypeVulnerability)
	d.NewVulns, d.RemovedVulns, d.UnchangedVulns = vulnDelta(oldVulns, newVulns)

	sort.Slice(d.Added, func(i, j int) bool { return d.Added[i].Name < d.Added[j].Name })
	sort.Slice(d.Removed, func(i, j int) bool { return d.Removed[i].Name < d.Removed[j].Name })
	sort.Slice(d.Upgraded, func(i, j int) bool { return d.Upgraded[i].Name < d.Upgraded[j].Name })
	sort.Slice(d.NewVulns, func(i, j int) bool { return d.NewVulns[i].ID < d.NewVulns[j].ID })
	sort.Slice(d.RemovedVulns, func(i, j int) bool { return d.RemovedVulns[i].ID < d.RemovedVulns[j].ID })
	sort.Slice(d.UnchangedVulns, func(i, j int) bool { return d.UnchangedVulns[i].ID < d.UnchangedVulns[j].ID })
	return d
}

// filterByType returns only findings of the given type.
func filterByType(findings []model.Finding, typ model.FindingType) []model.Finding {
	out := make([]model.Finding, 0, len(findings))
	for _, f := range findings {
		if f.Type == typ {
			out = append(out, f)
		}
	}
	return out
}

// vulnKey returns a stable identifier for a finding for delta purposes.
// (vuln_id, package_name, package_type) is sufficient because the matcher
// already deduplicates multiple sources for the same package.
func vulnKey(f model.Finding) string {
	return f.VulnerabilityID + "\x00" + f.PackageName + "\x00" + f.PackageType
}

// vulnDelta categorizes findings into new, removed, and unchanged.
func vulnDelta(old, new []model.Finding) (newVulns, removedVulns, unchanged []model.Finding) {
	oldMap := make(map[string]model.Finding, len(old))
	for _, f := range old {
		oldMap[vulnKey(f)] = f
	}
	seen := make(map[string]bool, len(new))
	for _, f := range new {
		k := vulnKey(f)
		seen[k] = true
		if _, existed := oldMap[k]; existed {
			unchanged = append(unchanged, f)
		} else {
			newVulns = append(newVulns, f)
		}
	}
	for _, f := range old {
		if !seen[vulnKey(f)] {
			removedVulns = append(removedVulns, f)
		}
	}
	return
}

// indexPackages keys packages by ecosystem:name for diffing.
func indexPackages(pkgs []model.Package) map[string]model.Package {
	m := make(map[string]model.Package, len(pkgs))
	for _, p := range pkgs {
		m[p.Ecosystem+":"+p.Name] = p
	}
	return m
}

// layerDiff returns layers present in a but not in b, by digest.
func layerDiff(a, b []model.LayerProvenance) []model.LayerProvenance {
	bset := make(map[string]bool, len(b))
	for _, l := range b {
		bset[l.LayerDigest] = true
	}
	var out []model.LayerProvenance
	for _, l := range a {
		if !bset[l.LayerDigest] {
			out = append(out, l)
		}
	}
	return out
}

// printDeltaTable renders a human-readable diff.
func printDeltaTable(w *os.File, d *Delta, old, new *model.ScanResult) error {
	fmt.Fprintf(w, "Old: %s (%s)\n", displayRef(old.Image), old.Image.Digest)
	fmt.Fprintf(w, "New: %s (%s)\n", displayRef(new.Image), new.Image.Digest)
	fmt.Fprintln(w)

	if len(d.Added) > 0 {
		fmt.Fprintf(w, "Added packages (%d):\n", len(d.Added))
		for _, p := range d.Added {
			fmt.Fprintf(w, "  + %-30s %-20s %s\n", p.Name, p.Version, p.Ecosystem)
			if p.LayerDigest != "" {
				fmt.Fprintf(w, "    layer: %s\n", shortDigestLine(p.LayerDigest))
			}
		}
		fmt.Fprintln(w)
	}
	if len(d.Removed) > 0 {
		fmt.Fprintf(w, "Removed packages (%d):\n", len(d.Removed))
		for _, p := range d.Removed {
			fmt.Fprintf(w, "  - %-30s %-20s %s\n", p.Name, p.Version, p.Ecosystem)
		}
		fmt.Fprintln(w)
	}
	if len(d.Upgraded) > 0 {
		fmt.Fprintf(w, "Upgraded packages (%d):\n", len(d.Upgraded))
		for _, u := range d.Upgraded {
			fmt.Fprintf(w, "  ~ %-30s %s -> %s  (%s)\n", u.Name, u.OldVersion, u.NewVersion, u.Ecosystem)
			if u.LayerDigest != "" {
				fmt.Fprintf(w, "    layer: %s\n", shortDigestLine(u.LayerDigest))
			}
		}
		fmt.Fprintln(w)
	}
	if len(d.Layers.Added) > 0 {
		fmt.Fprintf(w, "Layers added (%d):\n", len(d.Layers.Added))
		for _, l := range d.Layers.Added {
			fmt.Fprintf(w, "  + %s\n", shortDigestLine(l.LayerDigest))
			if l.CreatedBy != "" {
				fmt.Fprintf(w, "    %s\n", truncate(l.CreatedBy, 100))
			}
		}
		fmt.Fprintln(w)
	}
	if len(d.Layers.Removed) > 0 {
		fmt.Fprintf(w, "Layers removed (%d):\n", len(d.Layers.Removed))
		for _, l := range d.Layers.Removed {
			fmt.Fprintf(w, "  - %s\n", shortDigestLine(l.LayerDigest))
		}
		fmt.Fprintln(w)
	}
	if len(d.NewVulns) > 0 {
		fmt.Fprintf(w, "New vulnerabilities (%d):\n", len(d.NewVulns))
		for _, f := range d.NewVulns {
			fmt.Fprintf(w, "  + %-18s %-10s %-15s %s\n", f.VulnerabilityID, f.Severity, f.PackageType, f.PackageName)
			if f.Recommendation != "" {
				fmt.Fprintf(w, "    %s\n", truncate(f.Recommendation, 100))
			}
		}
		fmt.Fprintln(w)
	}
	if len(d.RemovedVulns) > 0 {
		fmt.Fprintf(w, "Removed vulnerabilities (%d):\n", len(d.RemovedVulns))
		for _, f := range d.RemovedVulns {
			fmt.Fprintf(w, "  - %-18s %-10s %-15s %s\n", f.VulnerabilityID, f.Severity, f.PackageType, f.PackageName)
		}
		fmt.Fprintln(w)
	}
	if len(d.UnchangedVulns) > 0 {
		fmt.Fprintf(w, "Unchanged vulnerabilities (%d):\n", len(d.UnchangedVulns))
		for _, f := range d.UnchangedVulns {
			fmt.Fprintf(w, "  = %-18s %-10s %-15s %s\n", f.VulnerabilityID, f.Severity, f.PackageType, f.PackageName)
		}
		fmt.Fprintln(w)
	}
	if len(d.Added)+len(d.Removed)+len(d.Upgraded)+len(d.Layers.Added)+len(d.Layers.Removed)+len(d.NewVulns)+len(d.RemovedVulns)+len(d.UnchangedVulns) == 0 {
		fmt.Fprintln(w, "No differences detected.")
	}
	return nil
}

// countNewAboveSeverity counts new findings at or above the given diff severity
// level. "new-*" levels map to the matching severity; "any" counts all.
func countNewAboveSeverity(findings []model.Finding, level string) int {
	level = strings.ToLower(level)
	if level == "any" {
		return len(findings)
	}
	level = strings.TrimPrefix(level, "new-")
	order := map[string]int{"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "ANY": 0}
	threshold, ok := order[strings.ToUpper(level)]
	if !ok {
		return 0
	}
	count := 0
	for _, f := range findings {
		if sev, ok := order[strings.ToUpper(string(f.Severity))]; ok && sev >= threshold {
			count++
		}
	}
	return count
}
