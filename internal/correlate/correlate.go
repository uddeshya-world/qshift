// Package correlate ties live TLS endpoints (a probe.Report) to the on-disk
// and infrastructure-as-code assets that explain them (a files.Report).
//
// Matching is exact and deterministic. There are four match types:
//
//   - cert-sha256 (high): a served certificate's SHA-256 equals a scanned
//     certificate's, whether on disk or embedded in a Kubernetes Secret.
//   - spki (high): a served certificate's SPKI SHA-256 equals the public key
//     of a scanned key file or of a different scanned certificate (a renewal
//     that kept its key).
//   - config-cert (high): a configuration block loads the served certificate
//     (nginx ssl_certificate, Apache SSLCertificateFile, or an Ingress whose
//     tls secretName Secret holds it), so every setting in that block applies
//     to the endpoint. No hostname match is needed.
//   - hostname (medium): the probed host equals, or a one-label wildcard
//     covers it, a hostname declared in the scan (certificate DNS SAN, nginx
//     server_name, Apache ServerName/ServerAlias, Kubernetes Ingress hosts,
//     ACM domain names). Medium matches never set reachability.
//
// A hostname match also associates the endpoint with the tls-config findings
// in the same server block, VirtualHost, Ingress object or Terraform resource.
package correlate

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/uddeshya-world/qshift/internal/cbom"
	"github.com/uddeshya-world/qshift/internal/cbomin"
	"github.com/uddeshya-world/qshift/internal/discovery/files"
	"github.com/uddeshya-world/qshift/internal/discovery/probe"
	"github.com/uddeshya-world/qshift/internal/discovery/tlsconf"
	"github.com/uddeshya-world/qshift/internal/reachability"
)

// Match types and confidences.
const (
	MatchCertSHA256 = "cert-sha256"
	MatchSPKI       = "spki"
	MatchConfigCert = "config-cert"
	MatchHostname   = "hostname"

	ConfHigh   = "high"
	ConfMedium = "medium"

	// KindHostnames is the Correlation kind for a hostname declaration (not a
	// scan finding): "this host is declared at path:line".
	KindHostnames = "hostnames"

	// OuterNote marks a setting made at an enclosing level of the same file.
	OuterNote = "outer-level setting; may be overridden in the block"
)

var matchRank = map[string]int{MatchCertSHA256: 0, MatchSPKI: 1, MatchConfigCert: 2, MatchHostname: 3}

// Detail carries what a consumer (qshift plan) needs to score and explain a
// scan finding without reading the scan report again. All fields are copied
// from the scan finding.
type Detail struct {
	Software          string `json:"software,omitempty"`  // tls-config findings: nginx, apache, envoy, terraform, kubernetes
	Context           string `json:"context,omitempty"`   // tls-config findings: server|proxy|unknown, or the IaC object
	Directive         string `json:"directive,omitempty"` // tls-config findings
	Value             string `json:"value,omitempty"`
	Usage             string `json:"usage,omitempty"` // classical KMS key usage
	QuantumVulnerable bool   `json:"quantumVulnerable,omitempty"`
	P256CA            bool   `json:"p256CA,omitempty"`
	P256Root          bool   `json:"p256Root,omitempty"`
}

func detailOf(f files.Finding) Detail {
	d := Detail{QuantumVulnerable: f.QuantumVulnerable, P256CA: f.P256CA, P256Root: f.P256Root}
	if f.Config != nil {
		d.Software, d.Context, d.Directive, d.Value, d.Usage = f.Config.Software, f.Config.Context, f.Config.Directive, f.Config.Value, f.Config.Usage
	}
	return d
}

// Correlation links one endpoint to one scan finding (or hostname declaration).
type Correlation struct {
	Path      string   `json:"path"`
	Line      int      `json:"line"`
	Kind      string   `json:"kind"`
	Algorithm string   `json:"algorithm,omitempty"`
	Rules     []string `json:"rules,omitempty"`
	Detail
	Match        string                    `json:"match"` // strongest match type
	AlsoMatched  []string                  `json:"alsoMatched,omitempty"`
	Confidence   string                    `json:"confidence"`
	Reachability reachability.Reachability `json:"reachability"`
	ServedAs     string                    `json:"servedAs,omitempty"` // leaf | chain[i]: which served certificate matched
	MatchedName  string                    `json:"matchedName,omitempty"`
	Via          string                    `json:"via,omitempty"`
	Notes        []string                  `json:"notes,omitempty"`

	matches map[string]bool
	notes   map[string]bool
	via     map[string]bool
}

// Endpoint is one probed target with everything correlated to it.
type Endpoint struct {
	Target          string `json:"target"`
	Host            string `json:"host"`
	Port            string `json:"port"`
	Error           string `json:"error,omitempty"`
	Mar2027         string `json:"mar2027,omitempty"`
	HybridSupported *bool  `json:"hybridSupported,omitempty"`
	// Probe facts the planner scores and matches interop rules on.
	TLSVersion             string        `json:"tlsVersion,omitempty"`
	HelloRetryRequest      *bool         `json:"helloRetryRequest,omitempty"`
	PQHelloBreaks          *bool         `json:"pqHelloBreaksHandshake,omitempty"`
	RootP256               bool          `json:"rootP256,omitempty"`
	ChainQuantumVulnerable bool          `json:"chainQuantumVulnerable,omitempty"`
	Correlations           []Correlation `json:"correlations"`
}

// Asset is a scan finding no endpoint matched. Its reachability is UNKNOWN.
type Asset struct {
	Path      string   `json:"path"`
	Line      int      `json:"line"`
	Kind      string   `json:"kind"`
	Algorithm string   `json:"algorithm,omitempty"`
	Rules     []string `json:"rules,omitempty"`
	Detail
	Reachability reachability.Reachability `json:"reachability"`
}

// Summary counts the outcome.
type Summary struct {
	Endpoints              int            `json:"endpoints"`
	ProbeErrors            int            `json:"probeErrors"`
	EndpointsHigh          int            `json:"endpointsWithHighMatch"`
	EndpointsMediumOnly    int            `json:"endpointsWithMediumMatchOnly"`
	EndpointsNoMatch       int            `json:"endpointsWithoutMatch"`
	ScanFindings           int            `json:"scanFindings"`
	FindingsHigh           int            `json:"findingsHighMatch"`
	FindingsMediumOnly     int            `json:"findingsMediumMatchOnly"`
	FindingsUnmatched      int            `json:"findingsUnmatched"`
	FindingsByReachability map[string]int `json:"findingsByReachability"`
	// Code assets ingested with --cbom-in (CBOMkit / sonar-cryptography).
	CodeAssets                  int `json:"codeAssets,omitempty"`
	CodeAssetsQuantumVulnerable int `json:"codeAssetsQuantumVulnerable,omitempty"`
}

// Report is the correlation result. It carries only timestamps and paths
// taken from its inputs.
type Report struct {
	Tool             string     `json:"tool"`
	Version          string     `json:"version"`
	ProbeGeneratedAt time.Time  `json:"probeGeneratedAt"`
	ScanPaths        []string   `json:"scanPaths"`
	Endpoints        []Endpoint `json:"endpoints"`
	Unmatched        []Asset    `json:"unmatchedScanAssets"`
	// CodeAssets are source-code findings from CBOMkit CBOMs (--cbom-in). They
	// are REACHABLE_STATIC: found in source, no runtime evidence. No rule ties
	// them to an endpoint.
	CodeAssets []cbomin.Asset `json:"codeAssets,omitempty"`
	Summary    Summary        `json:"summary"`

	ann map[string]cbom.Annotation
}

// WithCode returns rep with the assets of CBOMkit CBOMs added. Every asset is
// REACHABLE_STATIC: it was found in source code and nothing observed it at
// runtime, so REACHABLE_PRODUCTION is never claimed. Matching an asset to a
// served endpoint would need an exact rule (none exists), so none is guessed.
func WithCode(rep Report, assets []cbomin.Asset) Report {
	if len(assets) == 0 {
		return rep
	}
	rep.CodeAssets = append([]cbomin.Asset(nil), assets...)
	rep.Summary.CodeAssets, rep.Summary.CodeAssetsQuantumVulnerable = len(assets), 0
	for i := range rep.CodeAssets {
		rep.CodeAssets[i].Reachability = reachability.ReachableStatic
		if rep.CodeAssets[i].QuantumVulnerable {
			rep.Summary.CodeAssetsQuantumVulnerable++
		}
	}
	sort.SliceStable(rep.CodeAssets, func(i, j int) bool { return rep.CodeAssets[i].Ref < rep.CodeAssets[j].Ref })
	return rep
}

// LoadCode reads CBOMkit / sonar-cryptography CBOMs (CycloneDX 1.6 or 1.7) and
// returns their algorithm assets, deduplicated, plus the parser's warnings
// prefixed with the file name.
func LoadCode(paths []string) (assets []cbomin.Asset, warnings []string, err error) {
	var docs []*cbomin.Doc
	for _, p := range paths {
		d, err := cbomin.Load(p)
		if err != nil {
			return nil, nil, err
		}
		for _, w := range d.Warnings {
			warnings = append(warnings, p+": "+w)
		}
		docs = append(docs, d)
	}
	return cbomin.Merge(docs...), warnings, nil
}

// Annotations returns the per-bom-ref reachability and correlation strings
// for cbom.FromCorrelation.
func (r Report) Annotations() map[string]cbom.Annotation { return r.ann }

type index struct {
	scan     files.Report
	byCert   map[string][]int
	bySPKI   map[string][]int
	bySecret map[string][]int
	withDNS  []int
	configs  map[string][]int // path -> tls-config findings
	certRefs []int            // tls-config findings that link to scanned certificates
}

func secretKey(ns, name string) string {
	if ns == "" {
		return name
	}
	return ns + "/" + name
}

func buildIndex(sr files.Report) *index {
	ix := &index{scan: sr, byCert: map[string][]int{}, bySPKI: map[string][]int{}, bySecret: map[string][]int{}, configs: map[string][]int{}}
	for i, f := range sr.Findings {
		if f.Cert != nil && f.Kind == files.KindCertificate {
			if f.Cert.SHA256 != "" {
				ix.byCert[f.Cert.SHA256] = append(ix.byCert[f.Cert.SHA256], i)
			}
			if f.Cert.PublicKeySHA256 != "" {
				ix.bySPKI[f.Cert.PublicKeySHA256] = append(ix.bySPKI[f.Cert.PublicKeySHA256], i)
			}
			if len(f.Cert.DNSNames) > 0 {
				ix.withDNS = append(ix.withDNS, i)
			}
			if f.Secret != "" {
				ix.bySecret[f.Secret] = append(ix.bySecret[f.Secret], i)
			}
		}
		if (f.Kind == files.KindPrivateKey || f.Kind == files.KindPublicKey) && f.PublicKeySHA256 != "" {
			ix.bySPKI[f.PublicKeySHA256] = append(ix.bySPKI[f.PublicKeySHA256], i)
		}
		if f.Kind == files.KindTLSConfig && f.Config != nil {
			ix.configs[f.Path] = append(ix.configs[f.Path], i)
			if len(f.Config.LinkedCerts) > 0 {
				ix.certRefs = append(ix.certRefs, i)
			}
		}
	}
	return ix
}

func newCorrelation(f files.Finding) *Correlation {
	c := &Correlation{Path: f.Path, Line: f.Line, Kind: f.Kind, Algorithm: f.Algorithm, Detail: detailOf(f),
		matches: map[string]bool{}, notes: map[string]bool{}, via: map[string]bool{}}
	if f.Config != nil {
		c.Rules = []string{f.Config.RuleID}
	}
	return c
}

// endpointState accumulates correlations for one endpoint, keyed by finding
// index (or "host:<n>" for hostname declarations).
type endpointState struct {
	byKey map[string]*Correlation
}

func (s *endpointState) get(key string, mk func() *Correlation) *Correlation {
	c := s.byKey[key]
	if c == nil {
		c = mk()
		s.byKey[key] = c
	}
	return c
}

func (c *Correlation) add(match, via, note string) {
	c.matches[match] = true
	if via != "" {
		c.via[via] = true
	}
	if note != "" {
		c.notes[note] = true
	}
}

func (c *Correlation) finalize() {
	var ms []string
	for m := range c.matches {
		ms = append(ms, m)
	}
	sort.Slice(ms, func(i, j int) bool { return matchRank[ms[i]] < matchRank[ms[j]] })
	c.Match = ms[0]
	if len(ms) > 1 {
		c.AlsoMatched = ms[1:]
	}
	c.Confidence, c.Reachability = ConfMedium, reachability.Unknown
	if c.Match != MatchHostname {
		c.Confidence, c.Reachability = ConfHigh, reachability.ReachableProduction
	}
	c.Notes, c.Via = setToSorted(c.notes), strings.Join(setToSorted(c.via), "; ")
}

func setToSorted(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Correlate matches every endpoint in pr against sr.
func Correlate(pr probe.Report, sr files.Report) Report {
	ix := buildIndex(sr)
	rep := Report{
		Tool: "qshift correlate", Version: pr.Version, ProbeGeneratedAt: pr.GeneratedAt,
		ScanPaths: append([]string{}, sr.Paths...), Endpoints: []Endpoint{}, Unmatched: []Asset{},
		ann: map[string]cbom.Annotation{},
	}
	if rep.ScanPaths == nil {
		rep.ScanPaths = []string{}
	}
	results := append([]probe.Result(nil), pr.Results...)
	sort.SliceStable(results, func(i, j int) bool { return results[i].Target < results[j].Target })

	matchedHigh := map[int]bool{}
	matchedAny := map[int]bool{}
	corrAnn := map[string]map[string]bool{} // ref -> correlation strings
	reach := map[string]reachability.Reachability{}

	for _, r := range results {
		st := &endpointState{byKey: map[string]*Correlation{}}
		ep := Endpoint{Target: r.Target, Host: r.Host, Port: r.Port, Error: r.Error, Correlations: []Correlation{}}
		if r.Mar2027 != nil {
			ep.Mar2027 = string(r.Mar2027.Status)
		}
		if r.PQC != nil {
			h, b := r.PQC.HybridSupported, r.PQC.PQHelloBreaks
			ep.HybridSupported, ep.PQHelloBreaks = &h, &b
		}
		if r.TLS != nil {
			ep.TLSVersion = strings.TrimPrefix(r.TLS.Version, "TLS ")
			hrr := r.TLS.HelloRetryRequest
			ep.HelloRetryRequest = &hrr
		}
		if r.Mar2027 != nil {
			ep.RootP256 = r.Mar2027.RootP256
		}
		if r.Chain != nil {
			for _, c := range r.Chain.Served {
				if c.QuantumVulnerable {
					ep.ChainQuantumVulnerable = true
				}
			}
		}
		ix.matchWire(r, st)
		ix.matchConfigCert(r, st)
		ix.matchHostname(r, st)

		keys := make([]string, 0, len(st.byKey))
		for k := range st.byKey {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			c := st.byKey[k]
			c.finalize()
			if strings.HasPrefix(k, "f:") {
				idx, _ := strconv.Atoi(k[2:])
				matchedAny[idx] = true
				if c.Confidence == ConfHigh {
					matchedHigh[idx] = true
				}
				if ref := cbom.ScanRef(sr.Findings[idx]); ref != "" {
					if corrAnn[ref] == nil {
						corrAnn[ref] = map[string]bool{}
					}
					corrAnn[ref][c.Match+" "+r.Target] = true
					if c.Confidence == ConfHigh {
						reach[ref] = reachability.ReachableProduction
					}
				}
			}
			ep.Correlations = append(ep.Correlations, *c)
		}
		sort.SliceStable(ep.Correlations, func(i, j int) bool { return lessCorr(ep.Correlations[i], ep.Correlations[j]) })
		rep.Endpoints = append(rep.Endpoints, ep)
	}

	for ref, set := range corrAnn {
		a := cbom.Annotation{Reachability: reachability.Unknown, Correlations: setToSorted(set)}
		if r, ok := reach[ref]; ok {
			a.Reachability = r
		}
		rep.ann[ref] = a
	}

	s := Summary{FindingsByReachability: map[string]int{}}
	for i, f := range sr.Findings {
		s.ScanFindings++
		switch {
		case matchedHigh[i]:
			s.FindingsHigh++
			s.FindingsByReachability[string(reachability.ReachableProduction)]++
		case matchedAny[i]:
			s.FindingsMediumOnly++
			s.FindingsByReachability[string(reachability.Unknown)]++
		default:
			s.FindingsUnmatched++
			s.FindingsByReachability[string(reachability.Unknown)]++
			a := Asset{Path: f.Path, Line: f.Line, Kind: f.Kind, Algorithm: f.Algorithm, Detail: detailOf(f), Reachability: reachability.Unknown}
			if f.Config != nil {
				a.Rules = []string{f.Config.RuleID}
			}
			rep.Unmatched = append(rep.Unmatched, a)
		}
	}
	sort.SliceStable(rep.Unmatched, func(i, j int) bool {
		a, b := rep.Unmatched[i], rep.Unmatched[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return strings.Join(a.Rules, ",") < strings.Join(b.Rules, ",")
	})
	s.Endpoints = len(rep.Endpoints)
	for _, e := range rep.Endpoints {
		if e.Error != "" {
			s.ProbeErrors++
		}
		high, any := false, false
		for _, c := range e.Correlations {
			any = true
			if c.Confidence == ConfHigh {
				high = true
			}
		}
		switch {
		case high:
			s.EndpointsHigh++
		case any:
			s.EndpointsMediumOnly++
		default:
			s.EndpointsNoMatch++
		}
	}
	rep.Summary = s
	return rep
}

func lessCorr(a, b Correlation) bool {
	if a.Confidence != b.Confidence {
		return a.Confidence == ConfHigh
	}
	if matchRank[a.Match] != matchRank[b.Match] {
		return matchRank[a.Match] < matchRank[b.Match]
	}
	if a.Path != b.Path {
		return a.Path < b.Path
	}
	if a.Line != b.Line {
		return a.Line < b.Line
	}
	if a.Kind != b.Kind {
		return a.Kind < b.Kind
	}
	return strings.Join(a.Rules, ",") < strings.Join(b.Rules, ",")
}

func fkey(i int) string { return "f:" + strconv.Itoa(i) }

// matchWire applies the high-confidence rules: certificate hash and SPKI.
func (ix *index) matchWire(r probe.Result, st *endpointState) {
	if r.Chain == nil {
		return
	}
	for i, c := range r.Chain.Served {
		servedAs := "leaf"
		if i > 0 {
			servedAs = "chain[" + strconv.Itoa(i) + "]"
		}
		if c.SHA256 != "" {
			for _, idx := range ix.byCert[c.SHA256] {
				cc := st.get(fkey(idx), func() *Correlation { return newCorrelation(ix.scan.Findings[idx]) })
				cc.add(MatchCertSHA256, "", "")
				cc.ServedAs = better(cc.ServedAs, servedAs)
			}
		}
		if c.PublicKeySHA256 != "" {
			for _, idx := range ix.bySPKI[c.PublicKeySHA256] {
				f := ix.scan.Findings[idx]
				if f.Kind == files.KindCertificate && f.Cert != nil && f.Cert.SHA256 == c.SHA256 {
					continue // identical certificate: already a cert-sha256 match
				}
				cc := st.get(fkey(idx), func() *Correlation { return newCorrelation(f) })
				note := "same public key as the served certificate, different certificate (renewed or reissued)"
				if f.Kind != files.KindCertificate {
					note = "key matches the served certificate's public key"
				}
				cc.add(MatchSPKI, "", note)
				cc.ServedAs = better(cc.ServedAs, servedAs)
			}
		}
	}
}

// matchConfigCert upgrades the tls-config findings of a block to high when
// that block loads the served certificate: an nginx server block's
// ssl_certificate or an Apache VirtualHost's SSLCertificateFile resolves (via
// the scan's own linkage) to a scanned certificate the endpoint serves, or an
// Ingress's tls secretName Secret holds it. Only exact linkage counts: a
// dynamic or unresolved path never carries LinkedCerts. No hostname match is
// needed. Findings from an enclosing level stay medium (they are listed by the
// hostname rule, with the outer-level note).
func (ix *index) matchConfigCert(r probe.Result, st *endpointState) {
	if r.Chain == nil {
		return
	}
	served := map[string]string{} // sha256 -> servedAs
	for i, c := range r.Chain.Served {
		if c.SHA256 == "" {
			continue
		}
		as := "leaf"
		if i > 0 {
			as = "chain[" + strconv.Itoa(i) + "]"
		}
		if _, dup := served[c.SHA256]; !dup {
			served[c.SHA256] = as
		}
	}
	upgrade := func(idx int, via, as string, notes ...string) {
		f := ix.scan.Findings[idx]
		cc := st.get(fkey(idx), func() *Correlation { return newCorrelation(f) })
		cc.add(MatchConfigCert, via, "")
		for _, n := range notes {
			cc.notes[n] = true
		}
		cc.ServedAs = better(cc.ServedAs, as)
	}
	for _, ri := range ix.certRefs {
		ref := ix.scan.Findings[ri]
		// Only server-side certificates of nginx/Apache: proxy_ssl_certificate
		// is a client certificate toward an upstream, and Envoy has no blocks here.
		if ref.Config.Context != tlsconf.CtxServer || (ref.Config.Software != tlsconf.Nginx && ref.Config.Software != tlsconf.Apache) {
			continue
		}
		for _, lc := range ref.Config.LinkedCerts {
			as, ok := served[lc.SHA256]
			if !ok || lc.Kind != files.KindCertificate {
				continue
			}
			via := "block's " + ref.Config.Directive + " is the served certificate (" + lc.Path + ":" + strconv.Itoa(lc.Line) + ")"
			var notes []string
			for _, n := range ref.Notes {
				if strings.HasPrefix(n, "relative path resolved") {
					notes = append(notes, n)
				}
			}
			upgrade(ri, via, as, notes...)
			block := files.HostEntry{Path: ref.Path, BlockPath: ref.Config.BlockPath, Binding: tlsconf.HostBinding{Software: ref.Config.Software}}
			for _, idx := range ix.configs[ref.Path] {
				if idx == ri {
					continue
				}
				if same, _ := sameBlock(block, ix.scan.Findings[idx]); same {
					upgrade(idx, via, as)
				}
			}
		}
	}
	for _, h := range ix.scan.Hostnames {
		if h.Binding.Source != tlsconf.HostsIngress {
			continue
		}
		for _, sec := range h.Binding.TLSSecrets {
			key := secretKey(h.Binding.Namespace, sec.Secret)
			for _, ci := range ix.bySecret[key] {
				cf := ix.scan.Findings[ci]
				as, ok := served[cf.Cert.SHA256]
				if !ok {
					continue
				}
				via := h.Binding.Context + " tls secret " + key + " holds the served certificate (" + cf.Path + ":" + strconv.Itoa(cf.Line) + ")"
				for _, idx := range ix.configs[h.Path] {
					if f := ix.scan.Findings[idx]; f.Config.Software == h.Binding.Software && f.Config.Context == h.Binding.Context {
						upgrade(idx, via, as)
					}
				}
			}
		}
	}
}

// better keeps the most specific served position: leaf beats chain[i].
func better(cur, next string) string {
	if cur == "" || next == "leaf" {
		return next
	}
	return cur
}

// matchHostname applies the medium-confidence rule and block association.
func (ix *index) matchHostname(r probe.Result, st *endpointState) {
	host := r.Host
	if host == "" || tlsconf.IsIPLiteral(host) {
		return
	}
	// Certificate DNS SANs, on disk and in Secrets.
	for _, idx := range ix.withDNS {
		f := ix.scan.Findings[idx]
		for _, n := range f.Cert.DNSNames {
			if tlsconf.MatchHost(n, host) {
				cc := st.get(fkey(idx), func() *Correlation { return newCorrelation(f) })
				cc.add(MatchHostname, "certificate DNS SAN", "")
				cc.MatchedName = n
				break
			}
		}
	}
	// Declared hostnames.
	for hi, h := range ix.scan.Hostnames {
		matched := ""
		for _, n := range h.Binding.Names {
			if tlsconf.MatchHost(n, host) {
				matched = n
				break
			}
		}
		if matched == "" {
			continue
		}
		hc := st.get("h:"+strconv.Itoa(hi), func() *Correlation {
			return &Correlation{Path: h.Path, Line: h.Line, Kind: KindHostnames,
				matches: map[string]bool{}, notes: map[string]bool{}, via: map[string]bool{}}
		})
		hc.add(MatchHostname, h.Binding.Source, "")
		hc.MatchedName = matched

		// tls-config findings in the same block / object.
		for _, idx := range ix.configs[h.Path] {
			f := ix.scan.Findings[idx]
			same, outer := sameBlock(h, f)
			if !same && !outer {
				continue
			}
			cc := st.get(fkey(idx), func() *Correlation { return newCorrelation(f) })
			note := ""
			if outer {
				note = OuterNote
			}
			cc.add(MatchHostname, "block of "+h.Path+":"+strconv.Itoa(h.Line), note)
			cc.MatchedName = matched
		}
		// Ingress -> Secret -> certificate.
		for _, sec := range h.Binding.TLSSecrets {
			if len(sec.Hosts) > 0 && !anyMatch(sec.Hosts, host) {
				continue
			}
			for _, idx := range ix.bySecret[secretKey(h.Binding.Namespace, sec.Secret)] {
				f := ix.scan.Findings[idx]
				cc := st.get(fkey(idx), func() *Correlation { return newCorrelation(f) })
				cc.add(MatchHostname, h.Binding.Context+" ("+h.Path+":"+strconv.Itoa(h.Line)+") -> Secret "+secretKey(h.Binding.Namespace, sec.Secret), "")
				cc.MatchedName = matched
			}
		}
	}
}

func anyMatch(names []string, host string) bool {
	for _, n := range names {
		if tlsconf.MatchHost(n, host) {
			return true
		}
	}
	return false
}

// sameBlock decides whether finding f belongs to the block h declares.
// same: f sits in that block (or deeper, such as an nginx location). outer: f
// sits in an enclosing level of the same file.
func sameBlock(h files.HostEntry, f files.Finding) (same, outer bool) {
	if f.Config == nil || f.Config.Software != h.Binding.Software {
		return false, false
	}
	if h.Binding.Context != "" { // IaC object
		return f.Config.Context == h.Binding.Context, false
	}
	bp, fp := h.BlockPath, f.Config.BlockPath
	if len(bp) == 0 { // server-level declaration (Apache ServerName outside a VirtualHost)
		return len(fp) == 0, false
	}
	switch {
	case hasPrefix(fp, bp):
		return true, false
	case len(fp) < len(bp) && hasPrefix(bp, fp):
		return false, true
	}
	return false, false
}

func hasPrefix(path, prefix []int) bool {
	if len(prefix) > len(path) {
		return false
	}
	for i, v := range prefix {
		if path[i] != v {
			return false
		}
	}
	return true
}
