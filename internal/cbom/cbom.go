// Package cbom converts qshift findings into a CycloneDX 1.7 Cryptography Bill
// of Materials. Output is deterministic: components are sorted by bom-ref and
// every array is sorted, so repeated scans diff cleanly in git.
package cbom

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/uddeshya-world/qshift/internal/discovery/probe"
)

// SpecVersion is the CycloneDX version emitted.
const SpecVersion = "1.7"

// BOM is the subset of the CycloneDX 1.7 document model qshift emits.
type BOM struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	Version      int          `json:"version"`
	Metadata     Metadata     `json:"metadata"`
	Components   []Component  `json:"components"`
	Dependencies []Dependency `json:"dependencies,omitempty"`
}

type Metadata struct {
	Timestamp  string     `json:"timestamp"`
	Tools      Tools      `json:"tools"`
	Properties []Property `json:"properties,omitempty"`
}

type Tools struct {
	Components []ToolComponent `json:"components"`
}

type ToolComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Component struct {
	Type             string           `json:"type"`
	BOMRef           string           `json:"bom-ref"`
	Name             string           `json:"name"`
	CryptoProperties CryptoProperties `json:"cryptoProperties"`
	Properties       []Property       `json:"properties,omitempty"`
	Evidence         *Evidence        `json:"evidence,omitempty"`
}

// Evidence records where a component was found (CycloneDX component evidence).
type Evidence struct {
	Occurrences []Occurrence `json:"occurrences"`
}

type Occurrence struct {
	Location string `json:"location"`
	Line     int    `json:"line,omitempty"`
	Offset   int    `json:"offset,omitempty"`
}

type CryptoProperties struct {
	AssetType                       string                           `json:"assetType"`
	AlgorithmProperties             *AlgorithmProperties             `json:"algorithmProperties,omitempty"`
	CertificateProperties           *CertificateProperties           `json:"certificateProperties,omitempty"`
	RelatedCryptoMaterialProperties *RelatedCryptoMaterialProperties `json:"relatedCryptoMaterialProperties,omitempty"`
	ProtocolProperties              *ProtocolProperties              `json:"protocolProperties,omitempty"`
	OID                             string                           `json:"oid,omitempty"`
}

type AlgorithmProperties struct {
	Primitive                string   `json:"primitive,omitempty"`
	AlgorithmFamily          string   `json:"algorithmFamily,omitempty"`
	ParameterSetIdentifier   string   `json:"parameterSetIdentifier,omitempty"`
	EllipticCurve            string   `json:"ellipticCurve,omitempty"`
	Mode                     string   `json:"mode,omitempty"`
	CryptoFunctions          []string `json:"cryptoFunctions,omitempty"`
	ClassicalSecurityLevel   *int     `json:"classicalSecurityLevel,omitempty"`
	NISTQuantumSecurityLevel *int     `json:"nistQuantumSecurityLevel,omitempty"`
}

type CertificateProperties struct {
	SerialNumber          string `json:"serialNumber,omitempty"`
	SubjectName           string `json:"subjectName"`
	IssuerName            string `json:"issuerName"`
	NotValidBefore        string `json:"notValidBefore"`
	NotValidAfter         string `json:"notValidAfter"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef"`
	SubjectPublicKeyRef   string `json:"subjectPublicKeyRef"`
	CertificateFormat     string `json:"certificateFormat"`
}

type RelatedCryptoMaterialProperties struct {
	Type         string `json:"type"`
	ID           string `json:"id,omitempty"`
	AlgorithmRef string `json:"algorithmRef,omitempty"`
	Size         int    `json:"size,omitempty"`
}

type ProtocolProperties struct {
	Type                       string         `json:"type"`
	Version                    string         `json:"version"`
	CipherSuites               []CipherSuite  `json:"cipherSuites,omitempty"`
	RelatedCryptographicAssets []RelatedAsset `json:"relatedCryptographicAssets,omitempty"`
}

type CipherSuite struct {
	Name                string   `json:"name"`
	Algorithms          []string `json:"algorithms,omitempty"`
	Identifiers         []string `json:"identifiers,omitempty"`
	TLSGroups           []string `json:"tlsGroups,omitempty"`
	TLSSignatureSchemes []string `json:"tlsSignatureSchemes,omitempty"`
}

type RelatedAsset struct {
	Type string `json:"type"`
	Ref  string `json:"ref"`
}

type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// builder accumulates de-duplicated components and dependency edges.
type builder struct {
	comps map[string]Component
	deps  map[string]map[string]bool
}

func (b *builder) add(c Component) string {
	if _, ok := b.comps[c.BOMRef]; !ok {
		b.comps[c.BOMRef] = c
	}
	return c.BOMRef
}

func (b *builder) edge(from string, to ...string) {
	if b.deps[from] == nil {
		b.deps[from] = map[string]bool{}
	}
	for _, t := range to {
		if t != "" && t != from {
			b.deps[from][t] = true
		}
	}
}

func (b *builder) algorithm(a Algorithm) string {
	return b.add(Component{
		Type:   "cryptographic-asset",
		BOMRef: a.Ref(),
		Name:   a.Name,
		CryptoProperties: CryptoProperties{
			AssetType: "algorithm",
			OID:       a.OID,
			AlgorithmProperties: &AlgorithmProperties{
				Primitive:                a.Primitive,
				AlgorithmFamily:          a.Family,
				ParameterSetIdentifier:   a.ParameterSet,
				EllipticCurve:            a.EllipticCurve,
				Mode:                     a.Mode,
				CryptoFunctions:          a.CryptoFunctions,
				ClassicalSecurityLevel:   a.Classical,
				NISTQuantumSecurityLevel: bits(a.QSL),
			},
		},
	})
}

func certRef(c probe.CertInfo) string { return "crypto/certificate/sha256:" + c.SHA256 }

func certRole(c probe.CertInfo) string {
	switch {
	case !c.IsCA:
		return "leaf"
	case c.Subject == c.Issuer:
		return "root"
	default:
		return "intermediate"
	}
}

// certificate adds a certificate, its public key and its signature algorithm.
func (b *builder) certificate(c probe.CertInfo, issuer *probe.CertInfo) string {
	keyAlg := keyAlgorithm(c.KeyAlgorithm, c.KeyBits)
	keyAlgRef := b.algorithm(keyAlg)
	keyRef := b.add(Component{
		Type:   "cryptographic-asset",
		BOMRef: "crypto/key/spki-sha256:" + c.PublicKeySHA256,
		Name:   c.KeyAlgorithm + " public key (" + c.Subject + ")",
		CryptoProperties: CryptoProperties{
			AssetType: "related-crypto-material",
			RelatedCryptoMaterialProperties: &RelatedCryptoMaterialProperties{
				Type: "public-key", ID: c.PublicKeySHA256, AlgorithmRef: keyAlgRef, Size: c.KeyBits,
			},
		},
	})
	b.edge(keyRef, keyAlgRef)
	sigRef := b.algorithm(signatureAlgorithm(c.SignatureAlgorithm))

	ref := certRef(c)
	props := []Property{
		{"qshift:certificate:role", certRole(c)},
		{"qshift:certificate:sha256", c.SHA256},
		{"qshift:certificate:p256-ca", strconv.FormatBool(c.IsCA && c.KeyAlgorithm == "ECDSA-P256")},
	}
	if issuer != nil {
		props = append(props, Property{"qshift:certificate:issuer-ref", certRef(*issuer)})
	}
	b.add(Component{
		Type:   "cryptographic-asset",
		BOMRef: ref,
		Name:   c.Subject,
		CryptoProperties: CryptoProperties{
			AssetType: "certificate",
			CertificateProperties: &CertificateProperties{
				SerialNumber:          c.SerialNumber,
				SubjectName:           c.Subject,
				IssuerName:            c.Issuer,
				NotValidBefore:        c.NotBefore.UTC().Format(time.RFC3339),
				NotValidAfter:         c.NotAfter.UTC().Format(time.RFC3339),
				SignatureAlgorithmRef: sigRef,
				SubjectPublicKeyRef:   keyRef,
				CertificateFormat:     "X.509",
			},
		},
		Properties: props,
	})
	b.edge(ref, keyRef, sigRef)
	return ref
}

// endpoint adds the TLS protocol asset for one probed endpoint.
func (b *builder) endpoint(r probe.Result) {
	if r.Error != "" || r.TLS == nil {
		return
	}
	ver := strings.TrimPrefix(r.TLS.Version, "TLS ")
	ref := "crypto/protocol/tls/" + r.Target
	var related []RelatedAsset
	var deps []string

	// Certificates: served chain plus trust-store roots of verified paths.
	var chain []probe.CertInfo
	if r.Chain != nil {
		chain = append(chain, r.Chain.Served...)
		chain = append(chain, r.Chain.Roots...)
	}
	bySHA := map[string]probe.CertInfo{}
	for _, c := range chain {
		bySHA[c.SHA256] = c
	}
	issuerOf := map[string]*probe.CertInfo{}
	if r.Chain != nil {
		for _, p := range r.Chain.VerifiedPaths {
			for i := 0; i+1 < len(p); i++ {
				if iss, ok := bySHA[p[i+1]]; ok {
					issuerOf[p[i]] = &iss
				}
			}
		}
	}
	seen := map[string]bool{}
	for _, c := range chain {
		if seen[c.SHA256] {
			continue
		}
		seen[c.SHA256] = true
		cr := b.certificate(c, issuerOf[c.SHA256])
		related = append(related, RelatedAsset{Type: "certificate", Ref: cr})
		deps = append(deps, cr)
	}

	// Key-exchange groups actually negotiated or accepted.
	groupSet := map[string]bool{}
	for _, g := range []string{r.TLS.NegotiatedGroup, r.TLS.ClassicalGroup} {
		if g != "" {
			groupSet[GroupName(g)] = true
		}
	}
	if r.PQC != nil {
		for _, g := range r.PQC.Groups {
			if g.Supported {
				groupSet[GroupName(g.Group)] = true
			}
		}
	}
	tlsGroups := sortedKeys(groupSet)
	for _, g := range tlsGroups {
		gr := b.algorithm(groupAlgorithm(g))
		related = append(related, RelatedAsset{Type: "algorithm", Ref: gr})
		deps = append(deps, gr)
	}

	// Negotiated cipher suite.
	cs := CipherSuite{Name: r.TLS.CipherSuite, TLSGroups: tlsGroups}
	if id := r.TLS.CipherSuiteID; id != 0 {
		cs.Identifiers = []string{fmt.Sprintf("0x%02X", id>>8), fmt.Sprintf("0x%02X", id&0xff)}
	}
	for _, a := range cipherSuiteAlgorithms(r.TLS.CipherSuite) {
		ar := b.algorithm(a)
		cs.Algorithms = append(cs.Algorithms, ar)
		deps = append(deps, ar)
	}
	if ver == "1.3" && r.Chain != nil && len(r.Chain.Served) > 0 {
		if s := tls13SignatureScheme(r.Chain.Served[0].KeyAlgorithm); s != "" {
			cs.TLSSignatureSchemes = []string{s}
		}
	}
	sort.Strings(cs.Algorithms)

	props := []Property{{"qshift:endpoint", r.Target}}
	if r.TLS.ClientHelloBytes > 0 {
		props = append(props, Property{"qshift:tls:pq-clienthello-bytes", strconv.Itoa(r.TLS.ClientHelloBytes)})
	}
	if r.PQC != nil {
		props = append(props,
			Property{"qshift:pqc:hybrid-supported", strconv.FormatBool(r.PQC.HybridSupported)},
			Property{"qshift:pqc:pq-clienthello-breaks-handshake", strconv.FormatBool(r.PQC.PQHelloBreaks)})
	}
	if m := r.Mar2027; m != nil {
		props = append(props, Property{"qshift:chrome-p256-ca-2027:status", string(m.Status)})
		if m.RenewalCutoff != nil {
			props = append(props, Property{"qshift:chrome-p256-ca-2027:renewal-cutoff", m.RenewalCutoff.UTC().Format(time.RFC3339)})
		}
		if m.Recommendation != "" {
			props = append(props, Property{"qshift:chrome-p256-ca-2027:recommendation", m.Recommendation})
		}
	}
	if r.Chain != nil {
		props = append(props, Property{"qshift:chain:verified", strconv.FormatBool(r.Chain.Verified)})
	}

	sort.Slice(related, func(i, j int) bool {
		if related[i].Type != related[j].Type {
			return related[i].Type < related[j].Type
		}
		return related[i].Ref < related[j].Ref
	})
	b.add(Component{
		Type:   "cryptographic-asset",
		BOMRef: ref,
		Name:   fmt.Sprintf("TLS %s (%s)", ver, r.Target),
		CryptoProperties: CryptoProperties{
			AssetType: "protocol",
			ProtocolProperties: &ProtocolProperties{
				Type:                       "tls",
				Version:                    ver,
				CipherSuites:               []CipherSuite{cs},
				RelatedCryptographicAssets: related,
			},
		},
		Properties: props,
	})
	b.edge(ref, deps...)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// FromProbe builds a CBOM from a probe report. Unreachable endpoints are
// counted in metadata but produce no components.
func FromProbe(rep probe.Report) BOM {
	b := &builder{comps: map[string]Component{}, deps: map[string]map[string]bool{}}
	for _, r := range rep.Results {
		b.endpoint(r)
	}

	bom := BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: SpecVersion,
		Version:     1,
		Metadata: Metadata{
			Timestamp: rep.GeneratedAt.UTC().Format(time.RFC3339),
			Tools:     Tools{Components: []ToolComponent{{Type: "application", Name: "qshift", Version: rep.Version}}},
			Properties: []Property{
				{"qshift:source", "probe"},
				{"qshift:trust-store", rep.TrustStore},
				{"qshift:deadline:id", rep.Deadline.ID},
				{"qshift:deadline:at", rep.Deadline.At.UTC().Format(time.RFC3339)},
				{"qshift:deadline:source", rep.Deadline.Source},
				{"qshift:summary:targets", strconv.Itoa(rep.Summary.Total)},
				{"qshift:summary:unreachable", strconv.Itoa(rep.Summary.Errors)},
				{"qshift:summary:chrome-p256-ca-2027:fail", strconv.Itoa(rep.Summary.Mar2027Fail)},
				{"qshift:summary:chrome-p256-ca-2027:warn", strconv.Itoa(rep.Summary.Mar2027Warn)},
				{"qshift:summary:hybrid-supported", strconv.Itoa(rep.Summary.HybridSupported)},
			},
		},
	}
	for _, ref := range sortedKeysC(b.comps) {
		bom.Components = append(bom.Components, b.comps[ref])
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

func sortedKeysC(m map[string]Component) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// WriteJSON writes the BOM as indented JSON.
func (b BOM) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(b)
}
