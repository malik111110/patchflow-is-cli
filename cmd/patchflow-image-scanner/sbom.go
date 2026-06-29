package cmd

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/patchflow/patchflow-is-cli/internal/scan"
	"github.com/patchflow/patchflow-is-cli/internal/sbom/cyclonedx"
	"github.com/spf13/cobra"
)

var (
	sbomFormat   string
	sbomOutput   string
	sbomInput    string
	sbomPlatform string
	sbomTimeout  time.Duration
)

var sbomCmd = &cobra.Command{
	Use:   "sbom [IMAGE]",
	Short: "Generate an SBOM (CycloneDX or PatchFlow-native) from an image",
	Long: `Generate a Software Bill of Materials from a container image.

The default output is CycloneDX 1.6 JSON. Use --format patchflow for the
PatchFlow-native JSON envelope (includes layer provenance and scan metadata).

Examples:
  patchflow-image-scanner sbom alpine:3.20
  patchflow-image-scanner sbom debian:bookworm-slim --format cyclonedx -o sbom.json
  patchflow-image-scanner sbom --input image.tar --format patchflow`,
	Args: cobra.MaximumNArgs(1),
	RunE: runSBOM,
}

func init() {
	sbomCmd.Flags().StringVarP(&sbomFormat, "format", "f", "cyclonedx", "SBOM format: cyclonedx, patchflow")
	sbomCmd.Flags().StringVarP(&sbomOutput, "output", "o", "", "Write SBOM to file (stdout if omitted)")
	sbomCmd.Flags().StringVar(&sbomInput, "input", "", "Local tarball or OCI layout path")
	sbomCmd.Flags().StringVar(&sbomPlatform, "platform", "", "Platform for multi-arch manifests")
	sbomCmd.Flags().DurationVar(&sbomTimeout, "timeout", 10*time.Minute, "Scan timeout")
	rootCmd.AddCommand(sbomCmd)
}

func runSBOM(cmd *cobra.Command, args []string) error {
	ctx, cancel := context.WithTimeout(persistentCtx(cmd), sbomTimeout)
	defer cancel()

	ref := ""
	if len(args) == 1 {
		ref = args[0]
	}
	if ref == "" && sbomInput == "" {
		return cmd.Usage()
	}

	scanner := scan.New()
	out, err := scanner.Scan(ctx, scan.Request{
		Ref:      ref,
		Input:    sbomInput,
		Platform: sbomPlatform,
	})
	if err != nil {
		return exitErr{err: err, code: classifyErr(err)}
	}
	defer out.Close()

	w := os.Stdout
	if sbomOutput != "" {
		f, err := os.Create(sbomOutput)
		if err != nil {
			return fmt.Errorf("create %s: %w", sbomOutput, err)
		}
		defer f.Close()
		w = f
	}

	switch sbomFormat {
	case "cyclonedx":
		if out.Result.SBOM == nil {
			return fmt.Errorf("no SBOM available")
		}
		return cyclonedx.WriteJSON(w, out.Result.SBOM)
	case "patchflow":
		return writeJSON(w, out.Result)
	default:
		return fmt.Errorf("unknown SBOM format %q (use cyclonedx or patchflow)", sbomFormat)
	}
}
