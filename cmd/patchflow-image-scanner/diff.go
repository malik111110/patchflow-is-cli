package cmd

import (
	"context"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/patchflow/patchflow-is-cli/internal/model"
	"github.com/patchflow/patchflow-is-cli/internal/scan"
	"github.com/spf13/cobra"
)

var (
	diffFormat   string
	diffOutput   string
	diffPlatform string
	diffTimeout  time.Duration
)

var diffCmd = &cobra.Command{
	Use:   "diff [OLD] [NEW]",
	Short: "Compare two images and surface what changed (packages and layers)",
	Long: `Compare two container images and report the delta: packages added,
removed, or upgraded, and layers introduced.

This is the killer command for CI/CD delta analysis: it shows only what
changed between image versions, with layer attribution for each new package.

Examples:
  patchflow-image-scanner diff old@sha256:aaa new@sha256:bbb
  patchflow-image-scanner diff alpine:3.19 alpine:3.20 --format json`,
	Args: cobra.ExactArgs(2),
	RunE: runDiff,
}

func init() {
	diffCmd.Flags().StringVarP(&diffFormat, "format", "f", "table", "Output format: table, json")
	diffCmd.Flags().StringVarP(&diffOutput, "output", "o", "", "Write diff to file (stdout if omitted)")
	diffCmd.Flags().StringVar(&diffPlatform, "platform", "", "Platform for multi-arch manifests")
	diffCmd.Flags().DurationVar(&diffTimeout, "timeout", 15*time.Minute, "Scan timeout (applies to both images)")
	rootCmd.AddCommand(diffCmd)
}

func runDiff(cmd *cobra.Command, args []string) error {
	ctx, cancel := context.WithTimeout(persistentCtx(cmd), diffTimeout)
	defer cancel()

	oldRes, err := scanOne(ctx, args[0])
	if err != nil {
		return fmt.Errorf("scan old image: %w", err)
	}
	defer oldRes.Close()

	newRes, err := scanOne(ctx, args[1])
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

	if diffFormat == "json" || isJSON(ctx) {
		return writeJSON(w, delta)
	}
	return printDeltaTable(w, delta, oldRes.Result, newRes.Result)
}

// scanOne runs a single scan for the diff command.
func scanOne(ctx context.Context, ref string) (*scan.ScanOutput, error) {
	scanner := scan.New()
	return scanner.Scan(ctx, scan.Request{Ref: ref, Platform: diffPlatform})
}

// Delta is the structured diff between two scan results.
type Delta struct {
	Old      model.ImageIdentity `json:"old"`
	New      model.ImageIdentity `json:"new"`
	Added    []model.Package     `json:"added"`
	Removed  []model.Package     `json:"removed"`
	Upgraded []PackageUpgrade    `json:"upgraded"`
	Layers   LayerDelta          `json:"layers"`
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

	sort.Slice(d.Added, func(i, j int) bool { return d.Added[i].Name < d.Added[j].Name })
	sort.Slice(d.Removed, func(i, j int) bool { return d.Removed[i].Name < d.Removed[j].Name })
	sort.Slice(d.Upgraded, func(i, j int) bool { return d.Upgraded[i].Name < d.Upgraded[j].Name })
	return d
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
	}
	if len(d.Layers.Removed) > 0 {
		fmt.Fprintf(w, "Layers removed (%d):\n", len(d.Layers.Removed))
		for _, l := range d.Layers.Removed {
			fmt.Fprintf(w, "  - %s\n", shortDigestLine(l.LayerDigest))
		}
	}
	if len(d.Added)+len(d.Removed)+len(d.Upgraded)+len(d.Layers.Added)+len(d.Layers.Removed) == 0 {
		fmt.Fprintln(w, "No differences detected.")
	}
	return nil
}
