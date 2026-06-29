package cmd

import (
	"context"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/patchflow/patchflow-is-cli/internal/config"
	vulndb "github.com/patchflow/patchflow-is-cli/internal/vuln/db"
	"github.com/spf13/cobra"
)

// vulndbCmd is the parent for all vuln DB management subcommands.
var vulndbCmd = &cobra.Command{
	Use:   "vulndb",
	Short: "Manage the local vulnerability database",
	Long: `Manage the embedded SQLite vulnerability database.

The scanner uses a local database built from upstream advisory feeds
(OSV, Alpine SecDB, Debian Security Tracker, Ubuntu OVAL, NVD).
Use 'vulndb sync' to download and import the latest advisories, and
'vulndb status' to inspect what has been synced.`,
}

var vulndbStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show the status of each advisory source in the local DB",
	RunE:  runVulndbStatus,
}

func init() {
	vulndbCmd.AddCommand(vulndbStatusCmd)
	rootCmd.AddCommand(vulndbCmd)
}

func runVulndbStatus(cmd *cobra.Command, _ []string) error {
	ctx, cancel := context.WithTimeout(persistentCtx(cmd), 30*time.Second)
	defer cancel()

	dbPath := config.VulnDBPath()
	database, err := vulndb.OpenReadOnly(dbPath)
	if err != nil {
		if isDBNotFound(err) {
			fmt.Fprintf(os.Stderr,
				"Vulnerability database not found at %s\n"+
					"Run 'pf-db-builder' to build it from upstream advisory feeds.\n", dbPath)
			return exitErr{err: err, code: 1}
		}
		return err
	}
	defer database.Close()

	sources, err := database.ListSources(ctx)
	if err != nil {
		return fmt.Errorf("list sources: %w", err)
	}

	if len(sources) == 0 {
		fmt.Fprintln(os.Stdout, "No advisory sources synced yet.")
		return nil
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "SOURCE\tRECORDS\tLAST SYNCED\tCHECKSUM")
	for _, s := range sources {
		synced := "never"
		if !s.LastSyncedAt.IsZero() {
			synced = s.LastSyncedAt.UTC().Format(time.RFC3339)
		}
		chk := s.Checksum
		if len(chk) > 12 {
			chk = chk[:12] + "…"
		}
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\n", s.Name, s.RecordCount, synced, chk)
	}
	_ = w.Flush()

	v, _ := database.VulnDBVersion(ctx)
	fmt.Fprintf(os.Stdout, "\nDB: %s\nPath: %s\n", v, dbPath)
	return nil
}

// isDBNotFound reports whether err wraps ErrDBNotFound.
func isDBNotFound(err error) bool {
	if err == nil {
		return false
	}
	return err == vulndb.ErrDBNotFound ||
		contains(err.Error(), "vulnerability database not found") ||
		contains(err.Error(), "no such file")
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr ||
		func() bool {
			for i := 0; i <= len(s)-len(substr); i++ {
				if s[i:i+len(substr)] == substr {
					return true
				}
			}
			return false
		}())
}
