package planner

import (
	"sort"
	"strconv"
	"strings"

	"github.com/uddeshya-world/qshift/internal/discovery/files"
)

// Asset kinds beyond the scan finding kinds.
const KindEndpoint = "endpoint"

// KindCode is a source-code crypto finding ingested from a CBOMkit CBOM
// (qshift correlate --cbom-in), one asset per source location.
const KindCode = "code-asset"

// EndpointFacts are the probe-side signals interop rules and the scorer use.
type EndpointFacts struct {
	TLSVersion        string
	HybridSupported   *bool
	PQHelloBreaks     *bool
	HelloRetryRequest *bool
	Mar2027           string
	RootP256          bool
	ChainQV           bool
}

// matchAsset reports whether any matcher of the rule matches the asset.
func (r Rule) matchAsset(a *Asset) bool {
	for _, m := range r.AppliesTo {
		switch {
		case m.Finding != nil && a.Kind == files.KindTLSConfig:
			if m.Finding.match(a) {
				return true
			}
		case m.Endpoint != nil && a.Kind == KindEndpoint && a.Ep != nil:
			if m.Endpoint.match(a.Ep) {
				return true
			}
		case m.Cert != nil && a.Kind == files.KindCertificate:
			if m.Cert.match(a) {
				return true
			}
		}
	}
	return false
}

func anyEq(set []string, v string) bool {
	if len(set) == 0 {
		return true
	}
	for _, s := range set {
		if s == v {
			return true
		}
	}
	return false
}

func (f *FindingMatcher) match(a *Asset) bool {
	if !anyEq(f.RuleIDs, a.RuleID) || !anyEq(f.Software, a.Software) || !anyEq(f.Directive, a.Directive) || !anyEq(f.Value, a.Value) {
		return false
	}
	if f.ValueContains != "" && !strings.Contains(a.Value, f.ValueContains) {
		return false
	}
	if f.GroupsToken != "" && !GroupsHasToken(a.Value, f.GroupsToken) {
		return false
	}
	return true
}

// GroupsHasToken reports whether a groups-list value (as written in nginx,
// Apache or OpenSSL syntax, possibly prefixed by a command name such as
// "Groups") contains token as an entry that is not removed with '-'. Names
// compare case-insensitively.
func GroupsHasToken(value, token string) bool {
	for _, field := range strings.FieldsFunc(value, func(r rune) bool {
		return r == ':' || r == '/' || r == ' ' || r == '\t' || r == ',' || r == ';' || r == '='
	}) {
		if strings.HasPrefix(field, "-") {
			continue
		}
		field = strings.TrimLeft(field, "*?")
		if strings.EqualFold(field, token) {
			return true
		}
	}
	return false
}

// versionBelow reports whether a TLS version string ("1.2") is below limit
// ("1.3"). An empty or unparsable version never matches.
func versionBelow(v, limit string) bool {
	a, err1 := strconv.ParseFloat(v, 64)
	b, err2 := strconv.ParseFloat(limit, 64)
	return err1 == nil && err2 == nil && a < b
}

func (e *EndpointMatcher) match(f *EndpointFacts) bool {
	if e.HybridSupported != nil && (f.HybridSupported == nil || *f.HybridSupported != *e.HybridSupported) {
		return false
	}
	if e.PQHelloBreaks != nil && (f.PQHelloBreaks == nil || *f.PQHelloBreaks != *e.PQHelloBreaks) {
		return false
	}
	if e.HelloRetryRequest != nil && (f.HelloRetryRequest == nil || *f.HelloRetryRequest != *e.HelloRetryRequest) {
		return false
	}
	if e.TLSVersionBelow != "" && !versionBelow(f.TLSVersion, e.TLSVersionBelow) {
		return false
	}
	if len(e.Mar2027) > 0 && !anyEq(e.Mar2027, f.Mar2027) {
		return false
	}
	if e.RootP256 != nil && f.RootP256 != *e.RootP256 {
		return false
	}
	return true
}

func (c *CertMatcher) match(a *Asset) bool {
	if c.P256CA != nil && a.P256CA != *c.P256CA {
		return false
	}
	if c.P256Root != nil && a.P256Root != *c.P256Root {
		return false
	}
	return true
}

// Engine matches interop rules against assets.
type Engine struct{ rules []Rule }

// NewEngine returns an engine over rules (copied, sorted by id).
func NewEngine(rules []Rule) *Engine {
	rs := append([]Rule(nil), rules...)
	sort.Slice(rs, func(i, j int) bool { return rs[i].ID < rs[j].ID })
	return &Engine{rules: rs}
}

// EmbeddedEngine loads the rules compiled into the binary.
func EmbeddedEngine() (*Engine, error) {
	rs, err := EmbeddedRules()
	if err != nil {
		return nil, err
	}
	return NewEngine(rs), nil
}

// Rules returns the engine's rules sorted by id.
func (e *Engine) Rules() []Rule { return append([]Rule(nil), e.rules...) }

var sevRank = map[string]int{"high": 0, "medium": 1, "low": 2, "info": 3}

// Match returns the rules that apply to the asset, most severe first, then by id.
func (e *Engine) Match(a *Asset) []Rule {
	var out []Rule
	for _, r := range e.rules {
		if r.matchAsset(a) {
			out = append(out, r)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if sevRank[out[i].Severity] != sevRank[out[j].Severity] {
			return sevRank[out[i].Severity] < sevRank[out[j].Severity]
		}
		return out[i].ID < out[j].ID
	})
	return out
}
