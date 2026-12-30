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

// Frameworks holds knowledge/frameworks/*.yaml: regulatory and standards texts
// whose controls map to the evidence a qshift evidence pack contains. The
// schema and loader are in internal/frameworks. The directory also holds a
// README.md, which the loader ignores, so the embed compiles when no framework
// file exists yet.
//
//go:embed frameworks
var Frameworks embed.FS

// FrameworksDir is the directory inside Frameworks.
const FrameworksDir = "frameworks"
