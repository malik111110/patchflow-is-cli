// pf-db-builder builds the PatchFlow Image Scanner vulnerability database by
// running all configured advisory importers against their upstream feeds and
// writing the results into a local SQLite database.
//
// Usage:
//
//	pf-db-builder [flags]
//
// Flags:
//
//	--db        Path to the SQLite database (default: $PATCHFLOW_VULNDB_PATH
//	            or ~/.config/patchflow-image-scanner/vulndb/sqlite.db)
//	--sources   Comma-separated list of sources to sync (default: all)
//	            Valid names: osv, alpine-secdb, debian-security-tracker,
//	                         ubuntu-oval, nvd
//	--dry-run   Parse feeds but do not write to the database
//	--verbose   Print progress details
//	--timeout   Maximum total run time (default: 4h)
//
// Environment variables:
//
//	NVD_API_KEY   NVD API key (optional; increases NVD rate limit from
//	              5 req/30s to 50 req/30s when set)
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/patchflow/patchflow-is-cli/internal/config"
	vulndb "github.com/patchflow/patchflow-is-cli/internal/vuln/db"
	"github.com/patchflow/patchflow-is-cli/internal/vuln/db/alpine"
	"github.com/patchflow/patchflow-is-cli/internal/vuln/db/debian"
	"github.com/patchflow/patchflow-is-cli/internal/vuln/db/nvd"
	"github.com/patchflow/patchflow-is-cli/internal/vuln/db/osv"
	"github.com/patchflow/patchflow-is-cli/internal/vuln/db/ubuntu"
)

func main() {
	os.Exit(run())
}

func run() int {
	var (
		dbPath  = flag.String("db", "", "Path to SQLite database (default: XDG config dir)")
		sources = flag.String("sources", "", "Comma-separated sources to run (default: all)")
		dryRun  = flag.Bool("dry-run", false, "Parse feeds but do not write to DB")
		verbose = flag.Bool("verbose", false, "Print verbose progress")
		timeout = flag.Duration("timeout", 4*time.Hour, "Maximum total run time")
	)
	flag.Parse()

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	path := *dbPath
	if path == "" {
		path = config.VulnDBPath()
	}
	if err := config.EnsureDir(filepath.Dir(path)); err != nil {
		slog.Error("cannot create db directory", "path", path, "err", err)
		return 1
	}

	importers := buildImporters(*sources)
	if len(importers) == 0 {
		slog.Error("no importers matched --sources filter", "sources", *sources)
		return 1
	}

	if *dryRun {
		slog.Info("dry-run mode: feeds will be listed but DB will not be written")
		for _, imp := range importers {
			fmt.Printf("[dry-run] would run importer: %s\n", imp.Name())
		}
		return 0
	}

	slog.Info("opening vulnerability database", "path", path)
	database, err := vulndb.Open(path)
	if err != nil {
		slog.Error("open db", "err", err)
		return 1
	}
	defer database.Close()

	exitCode := 0
	for _, imp := range importers {
		if ctx.Err() != nil {
			slog.Warn("context cancelled — stopping early")
			break
		}
		slog.Info("running importer", "source", imp.Name())
		started := time.Now()
		stats, err := imp.Import(ctx, database)
		stats.Duration = time.Since(started)
		if err != nil {
			slog.Error("importer failed", "source", imp.Name(), "err", err)
			exitCode = 1
			continue
		}
		slog.Info("importer complete",
			"source", stats.Source,
			"inserted", stats.Inserted,
			"updated", stats.Updated,
			"skipped", stats.Skipped,
			"errors", stats.Errors,
			"duration", stats.Duration.Round(time.Second),
		)
		fmt.Printf("[%s] inserted=%d updated=%d skipped=%d errors=%d (%s)\n",
			stats.Source, stats.Inserted, stats.Updated, stats.Skipped, stats.Errors,
			stats.Duration.Round(time.Second))
	}

	return exitCode
}

// buildImporters returns the importers to run, in the recommended execution
// order (cheapest / most focused first, NVD last as it is the slowest).
// When sourcesFlag is non-empty only the named importers are returned.
func buildImporters(sourcesFlag string) []vulndb.Importer {
	all := []vulndb.Importer{
		osv.New(),          // OSV batch ZIPs — broad language + OS ecosystem
		alpine.New(),       // Alpine SecDB — alpine-specific CVE feed
		debian.New(),       // Debian Security Tracker — JSON feed
		ubuntu.New(),       // Ubuntu OVAL — bzip2 XML per release
		nvd.New(),          // NVD API v2 — CVSS / CPE enrichment (slowest)
	}

	if sourcesFlag == "" {
		return all
	}

	wanted := make(map[string]bool)
	for _, s := range strings.Split(sourcesFlag, ",") {
		wanted[strings.TrimSpace(s)] = true
	}
	var filtered []vulndb.Importer
	for _, imp := range all {
		if wanted[imp.Name()] {
			filtered = append(filtered, imp)
		}
	}
	return filtered
}
