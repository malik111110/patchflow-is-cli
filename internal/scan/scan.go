// Package scan orchestrates the full image scan pipeline: resolve the
// image, reconstruct the layered filesystem, detect the OS, catalog
// packages, and assemble a model.ScanResult. It is the single entry point
// used by the CLI subcommands.
//
// Phase 1 produces a catalog + SBOM result with no vulnerability findings;
// later phases insert the vulnerability matcher and policy evaluator between
// cataloging and result assembly.
package scan

import (
	"context"
	"fmt"
	"time"

	"github.com/patchflow/patchflow-is-cli/internal/catalog"
	"github.com/patchflow/patchflow-is-cli/internal/catalog/apk"
	"github.com/patchflow/patchflow-is-cli/internal/catalog/dpkg"
	gocatalog "github.com/patchflow/patchflow-is-cli/internal/catalog/go"
	"github.com/patchflow/patchflow-is-cli/internal/catalog/java"
	"github.com/patchflow/patchflow-is-cli/internal/catalog/npm"
	"github.com/patchflow/patchflow-is-cli/internal/catalog/osdetect"
	"github.com/patchflow/patchflow-is-cli/internal/catalog/python"
	"github.com/patchflow/patchflow-is-cli/internal/catalog/rust"
	"github.com/patchflow/patchflow-is-cli/internal/filesystem/extractor"
	"github.com/patchflow/patchflow-is-cli/internal/image/resolver"
	"github.com/patchflow/patchflow-is-cli/internal/model"
	"github.com/patchflow/patchflow-is-cli/pkg/version"
)

// VulnMatcher is the optional Phase 2 vulnerability matching interface.
// When set on Scanner, it is called after package cataloging and populates
// ScanResult.Findings. Using an interface here keeps internal/scan free of
// a direct dependency on internal/vuln/matcher, which simplifies the
// dependency graph and eases testing.
type VulnMatcher interface {
	MatchAll(ctx context.Context, result *model.ScanResult) (int, error)
}

// Scanner is the top-level engine. It composes a resolver, an extractor, and
// a cataloger pipeline. Matcher is optional; set it to enable Phase 2 vuln matching.
type Scanner struct {
	Resolver  resolver.Resolver
	Extractor *extractor.Extractor
	Catalog   *catalog.Pipeline
	// Matcher runs after cataloging when non-nil. Populates ScanResult.Findings.
	Matcher   VulnMatcher
}

// New returns a Scanner with the default Phase 1 configuration: all
// supported input sources and the APK + DPKG catalogers.
func New() *Scanner {
	return &Scanner{
		Resolver:  resolver.New(),
		Extractor: extractor.New(),
		Catalog: catalog.NewPipeline(
			apk.New(),
			dpkg.New(),
			npm.New(),
			python.New(),
			java.New(),
			gocatalog.New(),
			rust.New(),
		),
	}
}

// Request is the input to a scan.
type Request struct {
	// Ref is the image reference (registry, digest, docker-daemon:, podman:).
	// May be empty if Input is set.
	Ref string
	// Input is a local tarball or OCI layout path (used when Ref is empty).
	Input string
	// Platform selects a platform for multi-arch manifests (e.g. linux/amd64).
	Platform string
}

// Scan runs the full pipeline and returns the result. The returned
// FileSystemView must be closed by the caller to release the snapshot dir.
func (s *Scanner) Scan(ctx context.Context, req Request) (*ScanOutput, error) {
	started := time.Now().UTC()

	ri, err := s.Resolver.Resolve(ctx, req.Ref, resolver.Options{
		Platform: req.Platform,
		Input:    req.Input,
	})
	if err != nil {
		return nil, err
	}

	built, err := s.Extractor.Build(ctx, ri.Image)
	if err != nil {
		return nil, fmt.Errorf("reconstruct filesystem: %w", err)
	}

	osInfo, err := osdetect.Detect(ctx, built.FS)
	if err != nil {
		return nil, fmt.Errorf("detect os: %w", err)
	}

	pkgs, err := s.Catalog.Run(ctx, built.FS)
	if err != nil {
		return nil, fmt.Errorf("catalog packages: %w", err)
	}

	// Stamp distro context and layer provenance onto packages so the matcher
	// and SBOM exporter can use them without re-reading os-release.
	if osInfo != nil {
		stampDistro(pkgs, osInfo)
	}
	stampLayerCreatedBy(pkgs, built.Layers)

	ended := time.Now().UTC()

	result := &model.ScanResult{
		Image:     ri.Identity,
		OS:        osInfo,
		Layers:    built.Layers,
		Packages:  pkgs,
		Findings:  []model.Finding{},
		Scanner: model.ScannerInfo{
			Version:          version.Short(),
			CatalogerVersion: "2",
		},
		StartedAt: started,
		EndedAt:   ended,
	}
	result.SBOM = &model.SBOM{
		Image:       ri.Identity,
		OS:          osInfo,
		Packages:    pkgs,
		GeneratedAt: ended,
	}

	// Phase 2: run the vulnerability matcher if one was configured.
	if s.Matcher != nil {
		if _, err := s.Matcher.MatchAll(ctx, result); err != nil {
			// Non-fatal: return partial result with a warning in ScannerInfo.
			result.Scanner.VulnDBVersion = fmt.Sprintf("error: %v", err)
		}
	}

	return &ScanOutput{Result: result, FS: built.FS}, nil
}

// ScanOutput bundles the scan result with the filesystem view so the caller
// can close the snapshot dir when done.
type ScanOutput struct {
	Result *model.ScanResult
	FS     *extractor.View
}

// Close releases the filesystem snapshot. It is safe to call multiple times.
func (o *ScanOutput) Close() error {
	if o.FS == nil {
		return nil
	}
	return o.FS.Close()
}

// stampDistro copies OS identity onto every package (not just Type=="os") so
// downstream matching is distro-aware without re-parsing os-release.
func stampDistro(pkgs []model.Package, os *model.OperatingSystem) {
	for i := range pkgs {
		if pkgs[i].DistroName == "" {
			pkgs[i].DistroName = os.Name
		}
		if pkgs[i].DistroVersion == "" {
			pkgs[i].DistroVersion = os.VersionID
		}
	}
}

// stampLayerCreatedBy populates Package.LayerCreatedBy by looking up the
// package's LayerDigest in the image's layer provenance list. This allows
// the matcher and output formatters to include the RUN command that
// introduced a vulnerable package.
func stampLayerCreatedBy(pkgs []model.Package, layers []model.LayerProvenance) {
	byDigest := make(map[string]string, len(layers))
	for _, l := range layers {
		byDigest[l.LayerDigest] = l.CreatedBy
	}
	for i := range pkgs {
		if pkgs[i].LayerCreatedBy == "" && pkgs[i].LayerDigest != "" {
			pkgs[i].LayerCreatedBy = byDigest[pkgs[i].LayerDigest]
		}
	}
}
