package cbom

import (
	_ "embed"
	"encoding/json"
	"sort"
	"strconv"

	"github.com/uddeshya-world/qshift/internal/cbomin"
)

// The CycloneDX 1.7 enums for algorithmFamily and ellipticCurve, read from the
// vendored schema (the same file the tests validate against). Ingested CBOMs
// may be 1.6, whose curve is free text; a value outside the 1.7 enum is left
// out of the 1.7 CBOM rather than approximated (it stays in the correlation
// report).
//
//go:embed schema/cryptography-defs.schema.json
var cryptographyDefs []byte

var primitives = set("drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf",
	"key-agree", "kem", "ae", "combiner", "key-wrap", "other", "unknown")

var cryptoFunctions = set("generate", "keygen", "encrypt", "decrypt", "digest", "tag", "keyderive", "sign", "verify",
	"encapsulate", "decapsulate", "other", "unknown")

var families, curves = func() (map[string]bool, map[string]bool) {
	var d struct {
		Definitions struct {
			Families struct {
				Enum []string `json:"enum"`
			} `json:"algorithmFamiliesEnum"`
			Curves struct {
				Enum []string `json:"enum"`
			} `json:"ellipticCurvesEnum"`
		} `json:"definitions"`
	}
	if err := json.Unmarshal(cryptographyDefs, &d); err != nil {
		panic("cbom: embedded cryptography-defs schema: " + err.Error())
	}
	return set(d.Definitions.Families.Enum...), set(d.Definitions.Curves.Enum...)
}()

func set(v ...string) map[string]bool {
	m := make(map[string]bool, len(v))
	for _, s := range v {
		m[s] = true
	}
	return m
}

// AddCode adds the code assets ingested with `qshift correlate --cbom-in` to b
// and returns the result. Each becomes an algorithm component whose
// evidence.occurrences hold the source locations, with qshift:reachability and
// qshift:source properties. A field the source CBOM lacked, or whose value is
// not in the CycloneDX 1.7 enum, is omitted. Components are keyed by the
// asset's content hash; the output stays sorted.
func AddCode(b BOM, assets []cbomin.Asset) BOM {
	if len(assets) == 0 {
		return b
	}
	for _, a := range assets {
		ap := &AlgorithmProperties{ParameterSetIdentifier: a.ParameterSet, NISTQuantumSecurityLevel: a.NISTQuantumSecurityLevel,
			ClassicalSecurityLevel: a.ClassicalSecurityLevel}
		if primitives[a.Primitive] {
			ap.Primitive = a.Primitive
		}
		if families[a.Family] {
			ap.AlgorithmFamily = a.Family
		}
		if curves[a.Curve] {
			ap.EllipticCurve = a.Curve
		}
		for _, f := range a.CryptoFunctions {
			if cryptoFunctions[f] {
				ap.CryptoFunctions = append(ap.CryptoFunctions, f)
			}
		}
		props := []Property{
			{"qshift:code:quantum-vulnerable", strconv.FormatBool(a.QuantumVulnerable)},
			{"qshift:reachability", string(a.Reachability)},
			{"qshift:source", "cbom-in"},
		}
		if a.Role != "" {
			props = append(props, Property{"qshift:code:role", a.Role})
		}
		if a.KeySize > 0 {
			props = append(props, Property{"qshift:code:key-size", strconv.Itoa(a.KeySize)})
		}
		c := Component{
			Type: "cryptographic-asset", BOMRef: a.Ref, Name: a.Name,
			CryptoProperties: CryptoProperties{AssetType: "algorithm", AlgorithmProperties: ap, OID: a.OID},
			Properties:       mergeProps(props, nil),
		}
		for _, o := range a.Occurrences {
			if o.Path != "" {
				if c.Evidence == nil {
					c.Evidence = &Evidence{}
				}
				c.Evidence.Occurrences = append(c.Evidence.Occurrences, Occurrence{Location: o.Path, Line: o.Line, Offset: o.Offset})
			}
		}
		if c.Evidence != nil {
			c.Evidence.Occurrences = mergeOcc(c.Evidence.Occurrences, nil)
		}
		b.Components = append(b.Components, c)
	}
	sort.SliceStable(b.Components, func(i, j int) bool { return b.Components[i].BOMRef < b.Components[j].BOMRef })
	return b
}
