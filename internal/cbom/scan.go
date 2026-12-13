package cbom

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"time"

	"github.com/uddeshya-world/qshift/internal/discovery/files"
)

// FromScan builds a CBOM from an on-disk scan. Certificates and keys become
// cryptographic assets with evidence.occurrences[].location set to the file
// path (line for PEM blocks). Keystores and unknown PEM blocks have no exact
// CycloneDX 1.7 representation and are omitted; their count is recorded in
// metadata so the omission is visible.
func FromScan(rep files.Report, generatedAt time.Time) BOM {
	b := &builder{comps: map[string]Component{}, deps: map[string]map[string]bool{}}
	occ := map[string][]Occurrence{}
	omitted := 0
	for _, f := range rep.Findings {
		o := Occurrence{Location: f.Path, Line: f.Line, Offset: f.Offset}
		var ref string
		switch {
		case f.Kind == files.KindCertificate && f.Cert != nil:
			ref = b.certificate(*f.Cert, nil)
		case f.Kind == files.KindPublicKey && f.PublicKeySHA256 != "":
			ref = b.keyMaterial("public-key", "crypto/key/spki-sha256:"+f.PublicKeySHA256, f)
		case f.Kind == files.KindPrivateKey:
			ref = ScanRef(f)
			ref = b.keyMaterial("private-key", ref, f)
		default:
			omitted++
			continue
		}
		occ[ref] = append(occ[ref], o)
	}

	bom := BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: SpecVersion,
		Version:     1,
		Metadata: Metadata{
			Timestamp: generatedAt.UTC().Format(time.RFC3339),
			Tools:     Tools{Components: []ToolComponent{{Type: "application", Name: "qshift", Version: rep.Version}}},
			Properties: []Property{
				{"qshift:source", "scan"},
				{"qshift:summary:files-scanned", strconv.Itoa(rep.Summary.FilesScanned)},
				{"qshift:summary:findings", strconv.Itoa(rep.Summary.Findings)},
				{"qshift:summary:omitted-from-cbom", strconv.Itoa(omitted)},
				{"qshift:summary:p256-ca", strconv.Itoa(rep.Summary.P256CA)},
				{"qshift:summary:skipped", strconv.Itoa(rep.Summary.Skipped)},
			},
		},
	}
	for _, ref := range sortedKeysC(b.comps) {
		c := b.comps[ref]
		if os := occ[ref]; len(os) > 0 {
			sort.Slice(os, func(i, j int) bool {
				if os[i].Location != os[j].Location {
					return os[i].Location < os[j].Location
				}
				return os[i].Offset < os[j].Offset
			})
			c.Evidence = &Evidence{Occurrences: os}
		}
		bom.Components = append(bom.Components, c)
	}
	froms := make([]string, 0, len(b.deps))
	for f := range b.deps {
		froms = append(froms, f)
	}
	sort.Strings(froms)
	for _, f := range froms {
		bom.Dependencies = append(bom.Dependencies, Dependency{Ref: f, DependsOn: sortedKeys(b.deps[f])})
	}
	if bom.Components == nil {
		bom.Components = []Component{}
	}
	return bom
}

// keyMaterial adds a related-crypto-material component for a key file finding.
func (b *builder) keyMaterial(typ, ref string, f files.Finding) string {
	rcm := &RelatedCryptoMaterialProperties{Type: typ, ID: f.PublicKeySHA256}
	name := f.Algorithm + " " + typ
	var deps []string
	if f.Algorithm != "unknown" && f.PublicKeySHA256 != "" {
		alg := keyAlgorithm(f.Algorithm, f.KeyBits)
		// Only link algorithms the catalogue actually knows (not the "unknown" fallback).
		if alg.Primitive != "unknown" {
			rcm.AlgorithmRef = b.algorithm(alg)
			deps = append(deps, rcm.AlgorithmRef)
		}
		rcm.Size = f.KeyBits
	}
	props := []Property{{"qshift:encrypted", strconv.FormatBool(f.Encrypted)}, {"qshift:format", f.Format}}
	if f.Encrypted && f.Cipher != "" {
		props = append(props, Property{"qshift:cipher", f.Cipher})
	}
	if f.Algorithm != "" {
		props = append(props, Property{"qshift:algorithm", f.Algorithm})
	}
	sort.Slice(props, func(i, j int) bool { return props[i].Name < props[j].Name })
	b.add(Component{
		Type:   "cryptographic-asset",
		BOMRef: ref,
		Name:   name,
		CryptoProperties: CryptoProperties{
			AssetType:                       "related-crypto-material",
			RelatedCryptoMaterialProperties: rcm,
		},
		Properties: props,
	})
	b.edge(ref, deps...)
	return ref
}

// ScanRef returns the bom-ref FromScan gives the component for a certificate
// or key finding, or "" for findings that are not part of the CBOM.
func ScanRef(f files.Finding) string {
	switch {
	case f.Kind == files.KindCertificate && f.Cert != nil:
		return certRef(*f.Cert)
	case f.Kind == files.KindPublicKey && f.PublicKeySHA256 != "":
		return "crypto/key/spki-sha256:" + f.PublicKeySHA256
	case f.Kind == files.KindPrivateKey:
		if f.PublicKeySHA256 != "" {
			return "crypto/key/private/spki-sha256:" + f.PublicKeySHA256
		}
		// Encrypted or unparsed: no key identity, so key the asset by location.
		sum := sha256.Sum256([]byte(f.Path + "#" + strconv.Itoa(f.Offset)))
		return "crypto/key/private/file-sha256:" + hex.EncodeToString(sum[:])
	}
	return ""
}
