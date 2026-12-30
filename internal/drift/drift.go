// Package drift compares two probe reports and classifies what changed per
// endpoint, so a scheduled run can alert on regressions. It is pure: it reads
// two probe.Report values and does no I/O.
package drift

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/uddeshya-world/qshift/internal/discovery/probe"
)

// Endpoint status values.
const (
	Added     = "added"
	Removed   = "removed"
	Changed   = "changed"
	Unchanged = "unchanged"
)

// Kind classifies one change or one endpoint.
const (
	KindRegression  = "regression"
	KindImprovement = "improvement"
	KindInfo        = "info"
)

// VerdictError is the verdict of an endpoint whose probe failed.
const VerdictError = "ERROR"

// VerdictNone is the verdict of an endpoint with no March 2027 result.
const VerdictNone = "NONE"

// Change is one field-level difference.
type Change struct {
	Field  string `json:"field"`
	Kind   string `json:"kind"`
	Old    string `json:"old,omitempty"`
	New    string `json:"new,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Endpoint is the diff for one target.
type Endpoint struct {
	Target     string   `json:"target"`
	Status     string   `json:"status"`
	Kind       string   `json:"kind,omitempty"` // regression, improvement or info; empty when unchanged
	OldVerdict string   `json:"oldVerdict,omitempty"`
	NewVerdict string   `json:"newVerdict,omitempty"`
	Changes    []Change `json:"changes,omitempty"`
}

// Counts totals the endpoints by status and kind.
type Counts struct {
	Added        int `json:"added"`
	Removed      int `json:"removed"`
	Changed      int `json:"changed"`
	Unchanged    int `json:"unchanged"`
	Regressions  int `json:"regressions"`
	Improvements int `json:"improvements"`
}

// Side identifies one input report.
type Side struct {
	GeneratedAt time.Time `json:"generatedAt"`
	Version     string    `json:"version"`
}

// Diff is the full comparison. Endpoints lists every endpoint that is not
// unchanged, sorted by target.
type Diff struct {
	Tool      string     `json:"tool"`
	Old       Side       `json:"old"`
	New       Side       `json:"new"`
	Summary   Counts     `json:"summary"`
	Endpoints []Endpoint `json:"endpoints"`
}

// AnyChange reports whether anything was added, removed or changed.
func (d Diff) AnyChange() bool {
	return d.Summary.Added+d.Summary.Removed+d.Summary.Changed > 0
}

// Compare diffs two reports. Endpoints are matched by Target.
func Compare(oldR, newR probe.Report) Diff {
	d := Diff{
		Tool:      "qshift diff",
		Old:       Side{GeneratedAt: oldR.GeneratedAt, Version: oldR.Version},
		New:       Side{GeneratedAt: newR.GeneratedAt, Version: newR.Version},
		Endpoints: []Endpoint{},
	}
	olds := index(oldR.Results)
	news := index(newR.Results)
	targets := map[string]bool{}
	for t := range olds {
		targets[t] = true
	}
	for t := range news {
		targets[t] = true
	}
	for t := range targets {
		o, hasOld := olds[t]
		n, hasNew := news[t]
		var e Endpoint
		switch {
		case !hasOld:
			e = added(n)
		case !hasNew:
			e = removed(o)
		default:
			e = compareEndpoint(o, n)
		}
		switch e.Status {
		case Added:
			d.Summary.Added++
		case Removed:
			d.Summary.Removed++
		case Changed:
			d.Summary.Changed++
		default:
			d.Summary.Unchanged++
			continue
		}
		switch e.Kind {
		case KindRegression:
			d.Summary.Regressions++
		case KindImprovement:
			d.Summary.Improvements++
		}
		d.Endpoints = append(d.Endpoints, e)
	}
	sort.Slice(d.Endpoints, func(i, j int) bool { return d.Endpoints[i].Target < d.Endpoints[j].Target })
	return d
}

func index(rs []probe.Result) map[string]probe.Result {
	m := make(map[string]probe.Result, len(rs))
	for _, r := range rs {
		m[r.Target] = r
	}
	return m
}

// Verdict is ERROR for a failed probe, else the March 2027 status, else NONE.
func Verdict(r probe.Result) string {
	switch {
	case r.Error != "":
		return VerdictError
	case r.Mar2027 != nil && r.Mar2027.Status != "":
		return string(r.Mar2027.Status)
	default:
		return VerdictNone
	}
}

// rank orders verdicts from best to worst. ERROR is handled separately.
func rank(v string) int {
	switch v {
	case "PASS":
		return 0
	case "WARN":
		return 1
	case "FAIL":
		return 3
	default: // UNKNOWN, NONE
		return 2
	}
}

func added(r probe.Result) Endpoint {
	v := Verdict(r)
	e := Endpoint{Target: r.Target, Status: Added, NewVerdict: v, Kind: KindInfo}
	if v == "FAIL" || v == "WARN" {
		e.Kind = KindRegression
		e.Changes = []Change{{Field: "endpoint", Kind: KindRegression, New: v, Detail: "new endpoint is " + v}}
	} else {
		e.Changes = []Change{{Field: "endpoint", Kind: KindInfo, New: v, Detail: "new endpoint"}}
	}
	return e
}

func removed(r probe.Result) Endpoint {
	v := Verdict(r)
	return Endpoint{Target: r.Target, Status: Removed, OldVerdict: v, Kind: KindInfo,
		Changes: []Change{{Field: "endpoint", Kind: KindInfo, Old: v, Detail: "endpoint no longer in report"}}}
}

func compareEndpoint(o, n probe.Result) Endpoint {
	ov, nv := Verdict(o), Verdict(n)
	e := Endpoint{Target: n.Target, Status: Unchanged, OldVerdict: ov, NewVerdict: nv}

	if ov != nv {
		e.Changes = append(e.Changes, Change{Field: "verdict", Kind: verdictKind(ov, nv), Old: ov, New: nv})
	}
	if o.Error != "" && n.Error != "" && o.Error != n.Error {
		e.Changes = append(e.Changes, Change{Field: "error", Kind: KindInfo, Old: o.Error, New: n.Error})
	}
	// Field-level comparison needs data on both sides.
	if o.Error == "" && n.Error == "" {
		e.Changes = append(e.Changes, compareFields(o, n)...)
	}
	if len(e.Changes) == 0 {
		return e
	}
	e.Status = Changed
	e.Kind = KindInfo
	for _, c := range e.Changes {
		if c.Kind == KindRegression {
			e.Kind = KindRegression
			break
		}
		if c.Kind == KindImprovement {
			e.Kind = KindImprovement
		}
	}
	return e
}

// verdictKind classifies a verdict change. From ERROR, the endpoint is judged
// like a new one: FAIL and WARN regress, PASS improves, anything else is info.
func verdictKind(ov, nv string) string {
	switch {
	case ov == VerdictError:
		switch nv {
		case "FAIL", "WARN":
			return KindRegression
		case "PASS":
			return KindImprovement
		}
		return KindInfo
	case nv == VerdictError:
		return KindRegression
	case rank(nv) > rank(ov):
		return KindRegression
	case rank(nv) < rank(ov):
		return KindImprovement
	}
	return KindInfo
}

func compareFields(o, n probe.Result) []Change {
	cs := compareGroups(o.PQC, n.PQC)

	ob, nb := o.PQC != nil && o.PQC.PQHelloBreaks, n.PQC != nil && n.PQC.PQHelloBreaks
	switch {
	case !ob && nb:
		cs = append(cs, Change{Field: "pqClientHelloBreaks", Kind: KindRegression, Old: "false", New: "true",
			Detail: "handshake with the PQ ClientHello now fails"})
	case ob && !nb:
		cs = append(cs, Change{Field: "pqClientHelloBreaks", Kind: KindImprovement, Old: "true", New: "false",
			Detail: "handshake with the PQ ClientHello now succeeds"})
	}

	if ov, nv := tlsVersion(o), tlsVersion(n); ov != nv {
		k := KindInfo
		switch {
		case ov == "TLS 1.3":
			k = KindRegression
		case nv == "TLS 1.3":
			k = KindImprovement
		}
		cs = append(cs, Change{Field: "tlsVersion", Kind: k, Old: ov, New: nv})
	}

	cs = append(cs, compareLeaf(o, n)...)

	if oc, nc := caKeyTypes(o), caKeyTypes(n); oc != nc {
		cs = append(cs, Change{Field: "caKeyTypes", Kind: KindInfo, Old: oc, New: nc})
	}
	if oc, nc := cutoff(o), cutoff(n); oc != nc {
		cs = append(cs, Change{Field: "renewalCutoff", Kind: KindInfo, Old: oc, New: nc})
	}
	return cs
}

func compareGroups(o, n *probe.PQC) []Change {
	og, ng := groupSet(o), groupSet(n)
	names := map[string]bool{}
	for g := range og {
		names[g] = true
	}
	for g := range ng {
		names[g] = true
	}
	sorted := make([]string, 0, len(names))
	for g := range names {
		sorted = append(sorted, g)
	}
	sort.Strings(sorted)
	var cs []Change
	for _, g := range sorted {
		switch {
		case og[g] && !ng[g]:
			cs = append(cs, Change{Field: "hybridGroup:" + g, Kind: KindRegression, Old: "accepted", New: "not accepted",
				Detail: "lost hybrid group " + g})
		case !og[g] && ng[g]:
			cs = append(cs, Change{Field: "hybridGroup:" + g, Kind: KindImprovement, Old: "not accepted", New: "accepted",
				Detail: "gained hybrid group " + g})
		}
	}
	return cs
}

func groupSet(p *probe.PQC) map[string]bool {
	m := map[string]bool{}
	if p == nil {
		return m
	}
	for _, g := range p.Groups {
		if g.Supported {
			m[g.Group] = true
		}
	}
	return m
}

func tlsVersion(r probe.Result) string {
	if r.TLS == nil {
		return ""
	}
	return r.TLS.Version
}

func leaf(r probe.Result) *probe.CertInfo {
	if r.Chain == nil || len(r.Chain.Served) == 0 {
		return nil
	}
	return &r.Chain.Served[0]
}

func compareLeaf(o, n probe.Result) []Change {
	ol, nl := leaf(o), leaf(n)
	if ol == nil || nl == nil {
		return nil
	}
	var cs []Change
	if ol.SHA256 != nl.SHA256 {
		cs = append(cs, Change{Field: "leaf.fingerprint", Kind: KindInfo, Old: ol.SHA256, New: nl.SHA256,
			Detail: "leaf certificate replaced (renewed)"})
	}
	if !ol.NotAfter.Equal(nl.NotAfter) {
		cs = append(cs, Change{Field: "leaf.notAfter", Kind: KindInfo, Old: day(ol.NotAfter), New: day(nl.NotAfter)})
	}
	if ol.Issuer != nl.Issuer {
		cs = append(cs, Change{Field: "leaf.issuer", Kind: KindInfo, Old: ol.Issuer, New: nl.Issuer})
	}
	return cs
}

// caKeyTypes lists the distinct CA key algorithms in the served chain.
func caKeyTypes(r probe.Result) string {
	if r.Chain == nil {
		return ""
	}
	seen := map[string]bool{}
	for _, c := range r.Chain.Served {
		if c.IsCA && c.KeyAlgorithm != "" {
			seen[c.KeyAlgorithm] = true
		}
	}
	ks := make([]string, 0, len(seen))
	for k := range seen {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return strings.Join(ks, ", ")
}

func cutoff(r probe.Result) string {
	if r.Mar2027 == nil || r.Mar2027.RenewalCutoff == nil {
		return ""
	}
	return day(*r.Mar2027.RenewalCutoff)
}

func day(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02")
}

// ExitCode maps a diff to the CLI contract: 2 when the chosen policy trips,
// else 0. failOn is "regression", "any" or "none"; anything else is an error.
func (d Diff) ExitCode(failOn string) (int, error) {
	switch failOn {
	case "regression":
		if d.Summary.Regressions > 0 {
			return 2, nil
		}
	case "any":
		if d.AnyChange() {
			return 2, nil
		}
	case "none":
	default:
		return 1, fmt.Errorf("--fail-on must be regression, any or none, got %q", failOn)
	}
	return 0, nil
}
