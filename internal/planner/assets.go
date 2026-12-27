package planner

import (
	"sort"
	"strconv"

	"github.com/uddeshya-world/qshift/internal/cbomin"
	"github.com/uddeshya-world/qshift/internal/correlate"
	"github.com/uddeshya-world/qshift/internal/discovery/files"
	"github.com/uddeshya-world/qshift/internal/discovery/probe"
	"github.com/uddeshya-world/qshift/internal/reachability"
)

// Evidence ties an asset to an endpoint that was probed.
type Evidence struct {
	Endpoint   string `json:"endpoint"`
	Match      string `json:"match"`
	Confidence string `json:"confidence"`
	Via        string `json:"via,omitempty"`
	ServedAs   string `json:"servedAs,omitempty"`
}

// Asset is something the plan can score: a probed endpoint or a scan finding.
// Its identity is the one `qshift correlate` uses: path, line, kind and rule
// for a finding, the target for an endpoint.
type Asset struct {
	ID        string
	Kind      string // KindEndpoint or a scan finding kind
	Target    string // endpoints
	Host      string
	Path      string // findings
	Line      int
	Algorithm string
	RuleID    string // tls-config findings
	Software  string
	Context   string
	Directive string
	Value     string
	Usage     string

	QuantumVulnerable bool
	// Code findings (KindCode): Role is key-exchange or signature ("" when the
	// source CBOM did not say); Jose marks a JWS/JWT/JOSE use.
	Role             string
	Jose             bool
	P256CA, P256Root bool
	Ep               *EndpointFacts

	Reachability reachability.Reachability
	Evidence     []Evidence
	// OnP256Chain is set for a certificate that a high-confidence match ties
	// to an endpoint whose chain contains a P-256 CA (Mar-2027 FAIL or WARN) or
	// ends at a P-256 root.
	OnP256Chain bool
	// Hosts are the hosts of the endpoints with a high-confidence match, used
	// to look up the business context.
	Hosts []string
}

// Name is the human label: the target, or path:line.
func (a *Asset) Name() string {
	if a.Kind == KindEndpoint {
		return a.Target
	}
	if a.Kind == KindCode && a.Path == "" {
		return "code:" + a.Algorithm
	}
	if a.Line > 0 {
		return a.Path + ":" + strconv.Itoa(a.Line)
	}
	return a.Path
}

func findingKey(path string, line int, kind string, rules []string, directive string) string {
	r := ""
	if len(rules) > 0 {
		r = rules[0]
	}
	return kind + "|" + path + "|" + strconv.Itoa(line) + "|" + r + "|" + directive
}

// OtherFinding is a finding that is listed but not scored: no quantum-
// vulnerable key exchange or signature, or a classical weakness that is not a
// post-quantum one.
type OtherFinding struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	RuleID string `json:"ruleId,omitempty"`
	Why    string `json:"why"`
}

// BuildAssets deduplicates the endpoints and findings of a correlation
// report into assets, sorted by id.
func BuildAssets(rep correlate.Report) []*Asset {
	byID := map[string]*Asset{}
	var order []string
	add := func(a *Asset) *Asset {
		if ex, ok := byID[a.ID]; ok {
			return ex
		}
		byID[a.ID] = a
		order = append(order, a.ID)
		return a
	}
	for _, e := range rep.Endpoints {
		if e.Error != "" || e.TLSVersion == "" {
			continue // nothing was observed: listed under other findings
		}
		ep := &EndpointFacts{TLSVersion: e.TLSVersion, HybridSupported: e.HybridSupported, PQHelloBreaks: e.PQHelloBreaks,
			HelloRetryRequest: e.HelloRetryRequest, Mar2027: e.Mar2027, RootP256: e.RootP256, ChainQV: e.ChainQuantumVulnerable}
		add(&Asset{ID: "endpoint|" + e.Target, Kind: KindEndpoint, Target: e.Target, Host: e.Host, Ep: ep,
			Reachability: reachability.ReachableProduction, Hosts: []string{e.Host}, QuantumVulnerable: e.ChainQuantumVulnerable})
	}
	fromDetail := func(a *Asset, d correlate.Detail) {
		a.Software, a.Context, a.Directive, a.Value, a.Usage = d.Software, d.Context, d.Directive, d.Value, d.Usage
		a.QuantumVulnerable, a.P256CA, a.P256Root = d.QuantumVulnerable, d.P256CA, d.P256Root
	}
	for _, e := range rep.Endpoints {
		onP256 := e.Mar2027 == string(probe.StatusFail) || e.Mar2027 == string(probe.StatusWarn) || e.RootP256
		for _, c := range e.Correlations {
			if c.Kind == correlate.KindHostnames {
				continue
			}
			id := findingKey(c.Path, c.Line, c.Kind, c.Rules, c.Directive)
			a := add(&Asset{ID: id, Kind: c.Kind, Path: c.Path, Line: c.Line, Algorithm: c.Algorithm, Reachability: reachability.Unknown})
			if len(c.Rules) > 0 {
				a.RuleID = c.Rules[0]
			}
			fromDetail(a, c.Detail)
			a.Evidence = append(a.Evidence, Evidence{Endpoint: e.Target, Match: c.Match, Confidence: c.Confidence, Via: c.Via, ServedAs: c.ServedAs})
			if c.Reachability == reachability.ReachableProduction {
				a.Reachability = reachability.ReachableProduction
				a.Hosts = append(a.Hosts, e.Host)
				if onP256 && c.Kind == files.KindCertificate {
					a.OnP256Chain = true
				}
			}
		}
	}
	for _, u := range rep.Unmatched {
		id := findingKey(u.Path, u.Line, u.Kind, u.Rules, u.Directive)
		a := add(&Asset{ID: id, Kind: u.Kind, Path: u.Path, Line: u.Line, Algorithm: u.Algorithm, Reachability: u.Reachability})
		if len(u.Rules) > 0 {
			a.RuleID = u.Rules[0]
		}
		fromDetail(a, u.Detail)
	}
	// Code findings: one asset per source location (or one with no location).
	// They are REACHABLE_STATIC and carry no endpoint evidence.
	for _, c := range rep.CodeAssets {
		name := c.Name
		if name == "" {
			name = c.Family
		}
		locs := c.Occurrences
		if len(locs) == 0 {
			locs = []cbomin.Occurrence{{}}
		}
		for _, o := range locs {
			id := "code|" + c.Ref + "|" + o.Path + "|" + strconv.Itoa(o.Line) + "|" + strconv.Itoa(o.Offset)
			add(&Asset{ID: id, Kind: KindCode, Path: o.Path, Line: o.Line, Algorithm: name, Role: c.Role, Jose: c.Jose,
				QuantumVulnerable: c.QuantumVulnerable, Reachability: reachability.ReachableStatic})
		}
	}
	sort.Strings(order)
	out := make([]*Asset, 0, len(order))
	for _, id := range order {
		a := byID[id]
		sort.SliceStable(a.Evidence, func(i, j int) bool {
			x, y := a.Evidence[i], a.Evidence[j]
			if x.Endpoint != y.Endpoint {
				return x.Endpoint < y.Endpoint
			}
			return x.Match < y.Match
		})
		sort.Strings(a.Hosts)
		out = append(out, a)
	}
	return out
}

// unprobedEndpoints lists endpoints that could not be observed.
func unprobedEndpoints(rep correlate.Report) []OtherFinding {
	var out []OtherFinding
	for _, e := range rep.Endpoints {
		if e.Error != "" || e.TLSVersion == "" {
			why := "probe error: nothing was observed"
			if e.Error == "" {
				why = "no TLS handshake data in the report"
			}
			out = append(out, OtherFinding{Name: e.Target, Kind: KindEndpoint, Why: why})
		}
	}
	return out
}
