// Package sarif renders a `qshift scan` report as SARIF 2.1.0 for GitHub code
// scanning and other SARIF consumers.
//
// Only findings that are problems become results:
//
//   - every tls-config / IaC finding that carries a rule ID (TLSCONF-* and
//     IAC-*), at the level its severity maps to (high: error, medium:
//     warning, low and info: note);
//   - every certificate finding with P256CA set, on disk or in a Kubernetes
//     TLS Secret (rule QSHIFT-P256-CA-CERT, level error).
//
// Plain inventory items (certificates that are not P-256 CAs, private and
// public keys, keystores) are not results: they are not problems and stay in
// `qshift scan --json` and the CBOM. Messages never contain key bytes or
// passphrases; the scan report does not carry them.
package sarif

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"sort"
	"strings"

	"github.com/uddeshya-world/qshift/internal/deadlines"
	"github.com/uddeshya-world/qshift/internal/discovery/files"
	"github.com/uddeshya-world/qshift/internal/discovery/tlsconf"
)

const (
	// Schema is the SARIF 2.1.0 schema location named in the log.
	Schema = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
	// ToolURI is the tool's information URI.
	ToolURI = "https://github.com/uddeshya-world/qshift"
	// RuleP256CA is the rule ID for ECDSA P-256 CA certificates.
	RuleP256CA = "QSHIFT-P256-CA-CERT"
)

// Log is a SARIF log with a single run.
type Log struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

// Run is one tool execution.
type Run struct {
	Tool    Tool     `json:"tool"`
	Results []Result `json:"results"`
}

// Tool describes the producer.
type Tool struct {
	Driver Driver `json:"driver"`
}

// Driver is the tool component.
type Driver struct {
	Name           string          `json:"name"`
	Version        string          `json:"version,omitempty"`
	InformationURI string          `json:"informationUri"`
	Rules          []ReportingRule `json:"rules"`
}

// Text is a SARIF message string.
type Text struct {
	Text string `json:"text"`
}

// ReportingRule is a reportingDescriptor.
type ReportingRule struct {
	ID                   string     `json:"id"`
	ShortDescription     Text       `json:"shortDescription"`
	HelpURI              string     `json:"helpUri,omitempty"`
	DefaultConfiguration RuleConfig `json:"defaultConfiguration"`
}

// RuleConfig holds a rule's default level.
type RuleConfig struct {
	Level string `json:"level"`
}

// Result is one finding.
type Result struct {
	RuleID    string     `json:"ruleId"`
	Level     string     `json:"level"`
	Message   Text       `json:"message"`
	Locations []Location `json:"locations"`
}

// Location wraps a physical location.
type Location struct {
	PhysicalLocation PhysicalLocation `json:"physicalLocation"`
}

// PhysicalLocation is a file and optional line.
type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           *Region          `json:"region,omitempty"`
}

// ArtifactLocation names the file.
type ArtifactLocation struct {
	URI string `json:"uri"`
}

// Region is a 1-based start line.
type Region struct {
	StartLine int `json:"startLine"`
}

// Level maps a tlsconf severity to a SARIF level. An unknown severity is
// reported as "note" rather than inflated.
func Level(severity string) string {
	switch severity {
	case tlsconf.SevHigh:
		return "error"
	case tlsconf.SevMedium:
		return "warning"
	}
	return "note"
}

// URI converts a scan path to a SARIF artifact URI: slashes forward, a leading
// "./" removed, relative paths left relative (GitHub resolves them against the
// repository root) and absolute paths as file:// URIs.
func URI(path string) string {
	p := filepath.ToSlash(path)
	if filepath.IsAbs(path) || strings.HasPrefix(p, "/") {
		if !strings.HasPrefix(p, "/") {
			p = "/" + p // Windows drive paths
		}
		return (&url.URL{Scheme: "file", Path: p}).String()
	}
	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}
	return (&url.URL{Path: p}).String()
}

// FromScan builds the SARIF log for a scan report. Output is sorted and
// deterministic.
func FromScan(rep files.Report) Log {
	results := []Result{}
	rules := map[string]ReportingRule{}
	table := map[string]tlsconf.Rule{}
	for _, r := range tlsconf.Rules() {
		table[r.ID] = r
	}
	for _, f := range rep.Findings {
		switch {
		case f.Kind == files.KindTLSConfig && f.Config != nil && f.Config.RuleID != "":
			c := f.Config
			level := Level(c.Severity)
			if _, ok := rules[c.RuleID]; !ok {
				rules[c.RuleID] = configRule(c, table[c.RuleID], level)
			}
			results = append(results, newResult(c.RuleID, level, configMessage(c), f))
		case f.Kind == files.KindCertificate && f.P256CA:
			if _, ok := rules[RuleP256CA]; !ok {
				rules[RuleP256CA] = p256Rule()
			}
			results = append(results, newResult(RuleP256CA, "error", p256Message(f), f))
		}
	}
	sort.SliceStable(results, func(i, j int) bool {
		a, b := results[i], results[j]
		au, bu := a.Locations[0].PhysicalLocation.ArtifactLocation.URI, b.Locations[0].PhysicalLocation.ArtifactLocation.URI
		if au != bu {
			return au < bu
		}
		if al, bl := line(a), line(b); al != bl {
			return al < bl
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Message.Text < b.Message.Text
	})
	ruleList := make([]ReportingRule, 0, len(rules))
	for _, r := range rules {
		ruleList = append(ruleList, r)
	}
	sort.Slice(ruleList, func(i, j int) bool { return ruleList[i].ID < ruleList[j].ID })
	return Log{
		Schema:  Schema,
		Version: "2.1.0",
		Runs: []Run{{
			Tool:    Tool{Driver: Driver{Name: "qshift", Version: rep.Version, InformationURI: ToolURI, Rules: ruleList}},
			Results: results,
		}},
	}
}

func line(r Result) int {
	if reg := r.Locations[0].PhysicalLocation.Region; reg != nil {
		return reg.StartLine
	}
	return 0
}

func newResult(ruleID, level, msg string, f files.Finding) Result {
	pl := PhysicalLocation{ArtifactLocation: ArtifactLocation{URI: URI(f.Path)}}
	if f.Line > 0 {
		pl.Region = &Region{StartLine: f.Line}
	}
	return Result{RuleID: ruleID, Level: level, Message: Text{msg}, Locations: []Location{{PhysicalLocation: pl}}}
}

func configRule(c *tlsconf.Info, r tlsconf.Rule, level string) ReportingRule {
	desc := r.Title
	if desc == "" {
		desc = c.Title
	}
	if desc == "" {
		desc = c.RuleID
	}
	rr := ReportingRule{ID: c.RuleID, ShortDescription: Text{desc}, DefaultConfiguration: RuleConfig{Level: level}}
	if len(r.Sources) > 0 && strings.HasPrefix(r.Sources[0].URL, "https://") {
		rr.HelpURI = r.Sources[0].URL
	}
	return rr
}

func p256Rule() ReportingRule {
	d := deadlines.ChromeP256CADistrust
	rr := ReportingRule{
		ID: RuleP256CA,
		ShortDescription: Text{fmt.Sprintf("CA certificate with an ECDSA P-256 key: Chrome and Edge stop trusting such CAs in chains to their root stores on %s",
			d.At.Format("2006-01-02"))},
		DefaultConfiguration: RuleConfig{Level: "error"},
	}
	if strings.HasPrefix(d.Source, "https://") {
		rr.HelpURI = d.Source
	}
	return rr
}

func configMessage(c *tlsconf.Info) string {
	var b strings.Builder
	if c.Software != "" {
		b.WriteString(c.Software + " ")
	}
	b.WriteString(c.Directive)
	if c.Value != "" {
		b.WriteString(" " + c.Value)
	}
	if c.Context != "" {
		fmt.Fprintf(&b, " (%s)", c.Context)
	}
	b.WriteString(": " + c.Title)
	return b.String()
}

func p256Message(f files.Finding) string {
	where := "certificate"
	if f.Secret != "" {
		where = fmt.Sprintf("certificate in Kubernetes Secret %s", f.Secret)
	}
	subject := ""
	if f.Cert != nil && f.Cert.Subject != "" {
		subject = fmt.Sprintf(" (subject %s)", f.Cert.Subject)
	}
	d := deadlines.ChromeP256CADistrust
	msg := fmt.Sprintf("CA %s%s has an ECDSA P-256 key; Chrome and Edge distrust such CAs on %s.", where, subject, d.At.Format("2006-01-02"))
	if f.P256Root {
		w := deadlines.WindowsP256RootDistrust
		msg += fmt.Sprintf(" It is a self-signed root; Windows removes trust in P-256 roots on %s.", w.At.Format("2006-01-02"))
	}
	return msg
}

// WriteJSON writes the log as 2-space indented JSON with a trailing newline.
func (l Log) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(l)
}
