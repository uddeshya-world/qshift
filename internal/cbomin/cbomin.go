// Package cbomin reads a CycloneDX 1.6 or 1.7 CBOM written by CBOMkit / PQCA
// sonar-cryptography (source-code crypto findings for Java, Python and Go) and
// extracts the algorithm assets qshift correlates and plans (AGENTS.md rule
// 10: ingest, do not rebuild).
//
// The parser is tolerant: unknown fields are ignored, an unknown assetType or
// a component without cryptoProperties is skipped and counted, and a property
// that is absent stays empty. Nothing is inferred except the quantum-
// vulnerability classification, which uses the same rules as qshift's own
// assets (see Classify).
package cbomin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/uddeshya-world/qshift/internal/reachability"
)

// MaxInput bounds an input document.
const MaxInput = 256 << 20

// Roles of a quantum-vulnerable asset.
const (
	RoleKeyExchange = "key-exchange" // key agreement, KEM or public-key encryption
	RoleSignature   = "signature"
)

// Occurrence is one place in source code where an asset was detected.
type Occurrence struct {
	Path    string `json:"path"`
	Line    int    `json:"line,omitempty"`
	Offset  int    `json:"offset,omitempty"`
	Context string `json:"context,omitempty"` // evidence.occurrences[].additionalContext
}

// Asset is one cryptographic algorithm asset found in source code. Its JSON
// form is also the "codeAssets" element of the correlation report.
type Asset struct {
	Ref                      string                    `json:"ref"` // content hash; the source bom-ref is a random UUID
	Name                     string                    `json:"name"`
	Primitive                string                    `json:"primitive,omitempty"`
	Family                   string                    `json:"family,omitempty"`
	ParameterSet             string                    `json:"parameterSet,omitempty"`
	KeySize                  int                       `json:"keySize,omitempty"` // from a linked related-crypto-material asset
	Curve                    string                    `json:"curve,omitempty"`
	OID                      string                    `json:"oid,omitempty"`
	CryptoFunctions          []string                  `json:"cryptoFunctions,omitempty"`
	ClassicalSecurityLevel   *int                      `json:"classicalSecurityLevel,omitempty"`
	NISTQuantumSecurityLevel *int                      `json:"nistQuantumSecurityLevel,omitempty"`
	QuantumVulnerable        bool                      `json:"quantumVulnerable"`
	Role                     string                    `json:"role,omitempty"` // key-exchange | signature; empty when undetermined
	Jose                     bool                      `json:"jose,omitempty"` // a JWS algorithm id, or the occurrence context names a JWT/JOSE API
	Occurrences              []Occurrence              `json:"occurrences,omitempty"`
	Source                   string                    `json:"source,omitempty"` // the --cbom-in file
	Reachability             reachability.Reachability `json:"reachability"`
}

// Doc is a parsed CBOM.
type Doc struct {
	SpecVersion string
	Assets      []Asset
	// Skipped counts components that are not algorithm assets (certificates,
	// protocols, related material) or have no cryptoProperties.
	Skipped int
	// Warnings are deterministic notes: duplicate bom-refs, unknown asset types.
	Warnings []string
}

// raw document model: only what we read.
type rawBOM struct {
	BOMFormat   string         `json:"bomFormat"`
	SpecVersion string         `json:"specVersion"`
	Components  []rawComponent `json:"components"`
}

type rawComponent struct {
	BOMRef   string `json:"bom-ref"`
	Name     string `json:"name"`
	Evidence *struct {
		Occurrences []struct {
			Location          string `json:"location"`
			Line              int    `json:"line"`
			Offset            int    `json:"offset"`
			AdditionalContext string `json:"additionalContext"`
		} `json:"occurrences"`
	} `json:"evidence"`
	CryptoProperties *struct {
		AssetType           string `json:"assetType"`
		OID                 string `json:"oid"`
		AlgorithmProperties *struct {
			Primitive                string   `json:"primitive"`
			AlgorithmFamily          string   `json:"algorithmFamily"`
			ParameterSetIdentifier   string   `json:"parameterSetIdentifier"`
			Curve                    string   `json:"curve"`         // 1.6 (deprecated in 1.7)
			EllipticCurve            string   `json:"ellipticCurve"` // 1.7
			CryptoFunctions          []string `json:"cryptoFunctions"`
			ClassicalSecurityLevel   *int     `json:"classicalSecurityLevel"`
			NISTQuantumSecurityLevel *int     `json:"nistQuantumSecurityLevel"`
		} `json:"algorithmProperties"`
		RelatedCryptoMaterialProperties *struct {
			Size                       int    `json:"size"`
			AlgorithmRef               string `json:"algorithmRef"`
			RelatedCryptographicAssets []struct {
				Type string `json:"type"`
				Ref  string `json:"ref"`
			} `json:"relatedCryptographicAssets"`
		} `json:"relatedCryptoMaterialProperties"`
	} `json:"cryptoProperties"`
	Components []rawComponent `json:"components"`
}

// Load reads and parses a CBOM file.
func Load(path string) (*Doc, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxInput+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxInput {
		return nil, fmt.Errorf("%s: larger than %d MiB", path, MaxInput>>20)
	}
	d, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for i := range d.Assets {
		d.Assets[i].Source = path
	}
	return d, nil
}

// Parse extracts the algorithm assets of a CycloneDX 1.6 or 1.7 CBOM. Assets
// are sorted by Ref, so output is deterministic.
func Parse(data []byte) (*Doc, error) {
	var b rawBOM
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("cbom: %w", err)
	}
	if b.BOMFormat != "CycloneDX" {
		return nil, errors.New(`cbom: bomFormat is not "CycloneDX"`)
	}
	if b.SpecVersion != "1.6" && b.SpecVersion != "1.7" {
		return nil, fmt.Errorf("cbom: specVersion %q is not supported (need 1.6 or 1.7; earlier versions have no cryptographic assets)", b.SpecVersion)
	}
	d := &Doc{SpecVersion: b.SpecVersion}

	// Flatten nested components in document order.
	var flat []rawComponent
	var walk func(cs []rawComponent)
	walk = func(cs []rawComponent) {
		for _, c := range cs {
			flat = append(flat, c)
			walk(c.Components)
		}
	}
	walk(b.Components)

	seen := map[string]bool{}
	sizes := map[string]int{} // algorithm bom-ref -> key size
	for _, c := range flat {
		if c.BOMRef != "" {
			if seen[c.BOMRef] {
				d.Warnings = append(d.Warnings, fmt.Sprintf("duplicate bom-ref %q: later component ignored", c.BOMRef))
				d.Skipped++
				continue
			}
			seen[c.BOMRef] = true
		}
		cp := c.CryptoProperties
		if cp == nil {
			d.Skipped++
			continue
		}
		switch cp.AssetType {
		case "algorithm":
		case "related-crypto-material":
			if rm := cp.RelatedCryptoMaterialProperties; rm != nil && rm.Size > 0 {
				refs := []string{rm.AlgorithmRef}
				for _, r := range rm.RelatedCryptographicAssets {
					if r.Type == "algorithm" {
						refs = append(refs, r.Ref)
					}
				}
				for _, r := range refs {
					if r != "" && rm.Size > sizes[r] {
						sizes[r] = rm.Size
					}
				}
			}
			d.Skipped++
			continue
		case "certificate", "protocol":
			d.Skipped++
			continue
		default:
			d.Warnings = append(d.Warnings, fmt.Sprintf("component %q: unknown assetType %q skipped", c.Name, cp.AssetType))
			d.Skipped++
			continue
		}
		a := Asset{Name: c.Name, OID: cp.OID, Reachability: reachability.ReachableStatic}
		if ap := cp.AlgorithmProperties; ap != nil {
			a.Primitive, a.Family, a.ParameterSet = ap.Primitive, ap.AlgorithmFamily, ap.ParameterSetIdentifier
			a.Curve = ap.EllipticCurve
			if a.Curve == "" {
				a.Curve = ap.Curve
			}
			a.CryptoFunctions = append([]string(nil), ap.CryptoFunctions...)
			a.ClassicalSecurityLevel, a.NISTQuantumSecurityLevel = ap.ClassicalSecurityLevel, ap.NISTQuantumSecurityLevel
		}
		if c.Evidence != nil {
			for _, o := range c.Evidence.Occurrences {
				a.Occurrences = append(a.Occurrences, Occurrence{Path: o.Location, Line: o.Line, Offset: o.Offset, Context: o.AdditionalContext})
			}
		}
		sortOccurrences(a.Occurrences)
		a.KeySize = sizes[c.BOMRef] // set again below for materials listed after the algorithm
		a.Ref = c.BOMRef            // temporarily, to resolve key sizes
		d.Assets = append(d.Assets, a)
	}
	for i := range d.Assets {
		a := &d.Assets[i]
		if sz := sizes[a.Ref]; sz > a.KeySize {
			a.KeySize = sz
		}
		Classify(a)
		a.Ref = contentRef(*a)
	}
	// Identical assets (same algorithm, same places) collapse to one.
	byRef := map[string]bool{}
	out := d.Assets[:0]
	for _, a := range d.Assets {
		if byRef[a.Ref] {
			continue
		}
		byRef[a.Ref] = true
		out = append(out, a)
	}
	d.Assets = out
	sort.SliceStable(d.Assets, func(i, j int) bool { return d.Assets[i].Ref < d.Assets[j].Ref })
	sort.Strings(d.Warnings)
	return d, nil
}

func sortOccurrences(os []Occurrence) {
	sort.SliceStable(os, func(i, j int) bool {
		a, b := os[i], os[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Offset != b.Offset {
			return a.Offset < b.Offset
		}
		return a.Context < b.Context
	})
}

// Merge concatenates assets from several documents, dropping exact duplicates
// (same Ref), and sorts them. When the same asset comes from two files the
// first Source wins.
func Merge(docs ...*Doc) []Asset {
	seen := map[string]bool{}
	var out []Asset
	for _, d := range docs {
		for _, a := range d.Assets {
			if !seen[a.Ref] {
				seen[a.Ref] = true
				out = append(out, a)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Ref < out[j].Ref })
	return out
}
