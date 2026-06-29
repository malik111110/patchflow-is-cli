// Package cmd wires the PatchFlow Image Scanner cobra command tree.
//
// The binary exposes a `patchflow image …` UX: `scan`, `sbom`, and `diff`
// subcommands backed by the native engine in internal/. Phase 1 implements
// scan (catalog + SBOM) and sbom (catalog + CycloneDX export); diff is a
// skeleton that compares two ScanResults.
package cmd

import (
	"context"
	"os"

	"github.com/patchflow/patchflow-is-cli/pkg/version"
	"github.com/spf13/cobra"
	"go.uber.org/zap"
)

// ExitCoder is implemented by errors that wish to control the process exit
// code. main.go uses it to map domain failures to structured exit codes.
type ExitCoder interface {
	error
	ExitCode() int
}

type contextKey string

const (
	loggerKey contextKey = "logger"
	quietKey  contextKey = "quiet"
	jsonKey   contextKey = "json"
)

var rootCmd = &cobra.Command{
	Use:   "patchflow-image-scanner",
	Short: "PatchFlow Image Intelligence Engine — native OCI image scanner",
	Long: `patchflow-image-scanner is a native Go, OCI-first, digest-first, layer-aware
container image scanner. It produces confidence-ranked, layer-attributed,
policy-ready findings with explainable matching and CI/CD delta analysis.

Image input supports:
  registry:   ghcr.io/org/api:1.2.3
  digest:     ghcr.io/org/api@sha256:...
  tarball:    --input image.tar  (docker save / OCI archive)
  oci-layout: --input ./oci-image/
  docker:     docker-daemon:api:latest
  podman:     podman:api:latest   (via Podman Docker-compatible API)

Examples:
  patchflow-image-scanner scan ghcr.io/org/api:1.2.3
  patchflow-image-scanner scan alpine:3.20 --format json
  patchflow-image-scanner sbom debian:bookworm-slim --format cyclonedx
  patchflow-image-scanner diff old@sha256:aaa new@sha256:bbb`,
	SilenceUsage: true,
}

var (
	flagJSON   bool
	flagQuiet  bool
	flagVerbose bool
	flagNoColor bool
)

func init() {
	rootCmd.PersistentFlags().BoolVar(&flagJSON, "json", false, "Emit machine-readable JSON")
	rootCmd.PersistentFlags().BoolVarP(&flagQuiet, "quiet", "q", false, "Suppress non-essential output")
	rootCmd.PersistentFlags().BoolVarP(&flagVerbose, "verbose", "v", false, "Verbose logging")
	rootCmd.PersistentFlags().BoolVar(&flagNoColor, "no-color", false, "Disable color output")

	rootCmd.AddCommand(versionCmd)
}

func persistentCtx(cmd *cobra.Command) context.Context {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	logger := newLogger(flagVerbose)
	ctx = context.WithValue(ctx, loggerKey, logger)
	ctx = context.WithValue(ctx, quietKey, flagQuiet)
	ctx = context.WithValue(ctx, jsonKey, flagJSON)
	return ctx
}

func newLogger(verbose bool) *zap.Logger {
	if verbose {
		l, _ := zap.NewDevelopment()
		return l
	}
	l, _ := zap.NewProduction()
	return l
}

// Execute runs the root command. It is the single entry point invoked by
// main.go.
func Execute() error {
	// cobra does not call PersistentPreRun for the root when subcommands
	// define their own; we attach context in each subcommand instead.
	return rootCmd.Execute()
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print build version and exit",
	RunE: func(cmd *cobra.Command, _ []string) error {
		cmd.Println(version.BuildInfo())
		return nil
	},
}

// loggerFromContext fetches the zap logger injected by persistentCtx, or
// falls back to a no-op discard logger.
func loggerFromContext(ctx context.Context) *zap.Logger {
	if l, ok := ctx.Value(loggerKey).(*zap.Logger); ok && l != nil {
		return l
	}
	return zap.NewNop()
}

// isJSON reports whether the active request should emit JSON.
func isJSON(ctx context.Context) bool {
	v, _ := ctx.Value(jsonKey).(bool)
	return v
}

// isQuiet reports whether non-essential output should be suppressed.
func isQuiet(ctx context.Context) bool {
	v, _ := ctx.Value(quietKey).(bool)
	return v
}

// stdout returns the writer used for human-readable output.
func stdout() *os.File { return os.Stdout }
