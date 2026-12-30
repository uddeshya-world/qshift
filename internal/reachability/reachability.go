// Package reachability defines the one reachability enum used across qshift
// (AGENTS.md rule 7). There are no other values: an asset that cannot be
// placed is UNKNOWN.
package reachability

// Reachability says whether a cryptographic asset is exercised.
type Reachability string

const (
	// ReachableProduction: a live endpoint was observed using the asset.
	ReachableProduction Reachability = "REACHABLE_PRODUCTION"
	// ReachableStatic: found in source code (a CBOM ingested with
	// `qshift correlate --cbom-in`), with no runtime evidence.
	ReachableStatic Reachability = "REACHABLE_STATIC"
	// DormantLibrary is reserved for dependencies that are present but never
	// called; no qshift command produces it yet.
	DormantLibrary Reachability = "DORMANT_LIBRARY"
	// Unknown: no evidence either way.
	Unknown Reachability = "UNKNOWN"
)

// All lists every value, in declaration order.
func All() []Reachability {
	return []Reachability{ReachableProduction, ReachableStatic, DormantLibrary, Unknown}
}

// Valid reports whether r is one of the four values.
func (r Reachability) Valid() bool {
	for _, v := range All() {
		if r == v {
			return true
		}
	}
	return false
}

func (r Reachability) String() string { return string(r) }
