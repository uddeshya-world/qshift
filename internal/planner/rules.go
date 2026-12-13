// Package planner turns a correlation report into a prioritised migration
// plan: interop rules matched to each asset (QSH-013), a harvest-now-decrypt-
// later score (QSH-014) and tracks with recommended actions (QSH-015).
package planner

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/uddeshya-world/qshift/internal/discovery/probe"
	"github.com/uddeshya-world/qshift/internal/discovery/tlsconf"
	"github.com/uddeshya-world/qshift/knowledge"
)

// Interop rule severities and verification kinds (AGENTS.md rule 3).
var (
	ruleSeverities = []string{"high", "medium", "low", "info"}
	verifiedByKind = []string{"harness", "vendor", "field"}
	knownSoftware  = []string{tlsconf.Nginx, tlsconf.Apache, tlsconf.Envoy, tlsconf.Terraform, tlsconf.Kubernetes}
	knownMar2027   = []string{string(probe.StatusPass), string(probe.StatusWarn), string(probe.StatusFail), string(probe.StatusUnknown)}
)

// RuleSource is a primary source with the date it was read.
type RuleSource struct {
	URL     string `yaml:"url" json:"url"`
	Checked string `yaml:"checked" json:"checked"`
}

// AffectedVersion is a vulnerable version range, with its own source.
type AffectedVersion struct {
	Component string `yaml:"component" json:"component"`
	Range     string `yaml:"range" json:"range"`
	Source    string `yaml:"source" json:"source"`
}

// FindingMatcher matches a tls-config finding. Every set condition must hold.
type FindingMatcher struct {
	RuleIDs       []string `yaml:"rule_ids"`       // any of; required
	Software      []string `yaml:"software"`       // any of
	Directive     []string `yaml:"directive"`      // any of, exact
	Value         []string `yaml:"value"`          // any of, exact
	ValueContains string   `yaml:"value_contains"` // substring of the value
	GroupsToken   string   `yaml:"groups_token"`   // the value, read as a groups list, contains this token (e.g. DEFAULT)
}

// EndpointMatcher matches the probe-side facts of an endpoint.
type EndpointMatcher struct {
	HybridSupported   *bool    `yaml:"hybrid_supported"`
	PQHelloBreaks     *bool    `yaml:"pq_hello_breaks_handshake"`
	TLSVersionBelow   string   `yaml:"tls_version_below"`
	HelloRetryRequest *bool    `yaml:"hello_retry_request"`
	Mar2027           []string `yaml:"mar2027"` // any of
	RootP256          *bool    `yaml:"root_p256"`
}

// CertMatcher matches certificate findings by their P-256 flags.
type CertMatcher struct {
	P256CA   *bool `yaml:"p256_ca"`
	P256Root *bool `yaml:"p256_root"`
}

// Matcher is one entry of applies_to; exactly one field is set. A rule applies
// when any matcher matches.
type Matcher struct {
	Finding  *FindingMatcher  `yaml:"finding"`
	Endpoint *EndpointMatcher `yaml:"endpoint"`
	Cert     *CertMatcher     `yaml:"cert"`
}

// Rule is one interop rule, as written in knowledge/interop_rules/*.yaml.
type Rule struct {
	ID               string            `yaml:"id" json:"id"`
	Title            string            `yaml:"title" json:"title"`
	Severity         string            `yaml:"severity" json:"severity"`
	AppliesTo        []Matcher         `yaml:"applies_to" json:"-"`
	FailureMode      string            `yaml:"failure_mode" json:"failureMode"`
	Mitigation       []string          `yaml:"mitigation" json:"mitigation"`
	Sources          []RuleSource      `yaml:"sources" json:"sources"`
	VerifiedBy       string            `yaml:"verified_by" json:"verifiedBy"`
	AffectedVersions []AffectedVersion `yaml:"affected_versions" json:"affectedVersions,omitempty"`
}

func oneOf(v string, set []string) bool {
	for _, s := range set {
		if v == s {
			return true
		}
	}
	return false
}

func httpsURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != ""
}

// Validate enforces the schema: sources with an https URL and a real date,
// verified_by, a severity, at least one matcher that can fire, and a source
// for every affected-version range.
func (r Rule) Validate() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if !strings.HasPrefix(r.ID, "INTEROP-") || strings.ContainsAny(r.ID, " \t") {
		bad("id %q must start with INTEROP- and hold no spaces", r.ID)
	}
	if strings.TrimSpace(r.Title) == "" {
		bad("title is required")
	}
	if !oneOf(r.Severity, ruleSeverities) {
		bad("severity %q must be one of %v", r.Severity, ruleSeverities)
	}
	if strings.TrimSpace(r.FailureMode) == "" {
		bad("failure_mode is required")
	}
	if len(r.Mitigation) == 0 {
		bad("mitigation needs at least one entry")
	}
	for _, m := range r.Mitigation {
		if strings.TrimSpace(m) == "" {
			bad("mitigation has an empty entry")
		}
	}
	if len(r.Sources) == 0 {
		bad("sources needs at least one {url, checked} (AGENTS.md rule 3)")
	}
	for _, s := range r.Sources {
		if !httpsURL(s.URL) {
			bad("source url %q must be https", s.URL)
		}
		if _, err := time.Parse("2006-01-02", s.Checked); err != nil {
			bad("source %q: checked %q is not a YYYY-MM-DD date", s.URL, s.Checked)
		}
	}
	if !oneOf(r.VerifiedBy, verifiedByKind) {
		bad("verified_by %q must be one of %v (AGENTS.md rule 3)", r.VerifiedBy, verifiedByKind)
	}
	for _, v := range r.AffectedVersions {
		if v.Component == "" || v.Range == "" {
			bad("affected_versions entries need component and range")
		}
		if !httpsURL(v.Source) {
			bad("affected version %s %s: source %q must be an https url", v.Component, v.Range, v.Source)
		}
	}
	if len(r.AppliesTo) == 0 {
		bad("applies_to needs at least one matcher: a rule that cannot fire is knowledge-only")
	}
	for i, m := range r.AppliesTo {
		if err := m.validate(); err != nil {
			bad("applies_to[%d]: %v", i, err)
		}
	}
	return errors.Join(errs...)
}

func knownRuleIDs() []string {
	var ids []string
	for _, r := range tlsconf.Rules() {
		ids = append(ids, r.ID)
	}
	return ids
}

func (m Matcher) validate() error {
	n := 0
	if m.Finding != nil {
		n++
	}
	if m.Endpoint != nil {
		n++
	}
	if m.Cert != nil {
		n++
	}
	if n != 1 {
		return errors.New("exactly one of finding, endpoint, cert must be set")
	}
	switch {
	case m.Finding != nil:
		f := m.Finding
		if len(f.RuleIDs) == 0 {
			return errors.New("finding matcher needs rule_ids")
		}
		for _, id := range f.RuleIDs {
			if !oneOf(id, knownRuleIDs()) {
				return fmt.Errorf("unknown scan rule id %q", id)
			}
		}
		for _, s := range f.Software {
			if !oneOf(s, knownSoftware) {
				return fmt.Errorf("unknown software %q", s)
			}
		}
		if f.GroupsToken != "" && strings.ContainsAny(f.GroupsToken, ": /") {
			return fmt.Errorf("groups_token %q must be one token", f.GroupsToken)
		}
	case m.Endpoint != nil:
		e := m.Endpoint
		if e.HybridSupported == nil && e.PQHelloBreaks == nil && e.TLSVersionBelow == "" && e.HelloRetryRequest == nil && len(e.Mar2027) == 0 && e.RootP256 == nil {
			return errors.New("endpoint matcher needs at least one condition")
		}
		if e.TLSVersionBelow != "" {
			if _, err := strconv.ParseFloat(e.TLSVersionBelow, 64); err != nil {
				return fmt.Errorf("tls_version_below %q is not a version like 1.3", e.TLSVersionBelow)
			}
		}
		for _, s := range e.Mar2027 {
			if !oneOf(s, knownMar2027) {
				return fmt.Errorf("unknown mar2027 status %q", s)
			}
		}
	case m.Cert != nil:
		if m.Cert.P256CA == nil && m.Cert.P256Root == nil {
			return errors.New("cert matcher needs p256_ca or p256_root")
		}
	}
	return nil
}

// ParseRule strictly decodes one rule document: an unknown field, a second
// document, or trailing content is an error.
func ParseRule(name string, data []byte) (Rule, error) {
	var r Rule
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&r); err != nil {
		return Rule{}, fmt.Errorf("%s: %w", name, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return Rule{}, fmt.Errorf("%s: exactly one rule per file", name)
	}
	if err := r.Validate(); err != nil {
		return Rule{}, fmt.Errorf("%s: %w", name, err)
	}
	return r, nil
}

// LoadRules reads every *.yaml file in dir of fsys, validates each, and
// rejects duplicate ids. Rules are returned sorted by id.
func LoadRules(fsys fs.FS, dir string) ([]Rule, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	var rules []Rule
	seen := map[string]string{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		data, err := fs.ReadFile(fsys, dir+"/"+e.Name())
		if err != nil {
			return nil, err
		}
		r, err := ParseRule(e.Name(), data)
		if err != nil {
			return nil, err
		}
		if prev, dup := seen[r.ID]; dup {
			return nil, fmt.Errorf("%s: duplicate rule id %s (also in %s)", e.Name(), r.ID, prev)
		}
		seen[r.ID] = e.Name()
		rules = append(rules, r)
	}
	if len(rules) == 0 {
		return nil, fmt.Errorf("no rules in %s", dir)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	return rules, nil
}

// EmbeddedRules loads the rules compiled into the binary.
func EmbeddedRules() ([]Rule, error) {
	return LoadRules(knowledge.InteropRules, knowledge.InteropRulesDir)
}
