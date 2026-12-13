// Package knowledge embeds qshift's curated, sourced knowledge files. They
// live outside internal/ because go:embed cannot reach a parent directory.
package knowledge

import "embed"

// InteropRules holds knowledge/interop_rules/*.yaml. The schema and loader are
// in internal/planner; a test there validates every file (AGENTS.md rule 3:
// every rule carries sources and verified_by).
//
//go:embed interop_rules/*.yaml
var InteropRules embed.FS

// InteropRulesDir is the directory inside InteropRules.
const InteropRulesDir = "interop_rules"
