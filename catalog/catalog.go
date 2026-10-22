// Package catalog embeds the default PO-owned profile catalog.
package catalog

import _ "embed"

// DefaultName is the file name used in error messages for Default.
const DefaultName = "catalog/profiles.cue"

// Default is the source of catalog/profiles.cue.
//
//go:embed profiles.cue
var Default []byte
