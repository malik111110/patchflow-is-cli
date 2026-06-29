// Package patchflow emits the PatchFlow-native JSON representation of a
// scan result. This is the canonical, platform-facing format; CycloneDX and
// (later) SARIF are secondary projections from the same ScanResult.
package patchflow

import (
	"encoding/json"
	"io"
)

// WriteJSON writes the scan result as indented JSON to w.
func WriteJSON(w io.Writer, result interface{}) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(result)
}
