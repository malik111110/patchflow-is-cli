// Command patchflow-image-scanner is the native PatchFlow Image Intelligence
// Engine: an OCI-first, digest-first, layer-aware container image scanner.
//
// Unlike a broad CVE-listing scanner, it produces confidence-ranked,
// layer-attributed, policy-ready findings with explainable matching and
// CI/CD delta analysis. The binary exposes a `patchflow image …` UX.
package main

import (
	"fmt"
	"os"

	"github.com/patchflow/patchflow-is-cli/cmd/patchflow-image-scanner"
	"github.com/patchflow/patchflow-is-cli/internal/exitcode"
)

func main() {
	if err := cmd.Execute(); err != nil {
		// Surface the error message for actionable feedback, then exit
		// with a structured code when the error advertises one.
		fmt.Fprintln(os.Stderr, err)
		if ec, ok := err.(cmd.ExitCoder); ok {
			os.Exit(ec.ExitCode())
		}
		os.Exit(exitcode.InternalError)
	}
}
