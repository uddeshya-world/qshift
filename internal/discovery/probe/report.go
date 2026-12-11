package probe

import (
	"encoding/json"
	"io"
	"time"

	"github.com/uddeshya-world/qshift/internal/deadlines"
)

// Summary aggregates results for reports and exit codes.
type Summary struct {
	Total           int `json:"total"`
	Errors          int `json:"errors"`
	Mar2027Fail     int `json:"mar2027Fail"`
	Mar2027Warn     int `json:"mar2027Warn"`
	Mar2027Pass     int `json:"mar2027Pass"`
	Mar2027Unknown  int `json:"mar2027Unknown"`
	HybridSupported int `json:"hybridSupported"`
	PQHelloBreaks   int `json:"pqHelloBreaks"`
	TLS13           int `json:"tls13"`
}

// Summarize counts outcomes across results.
func Summarize(results []Result) Summary {
	s := Summary{Total: len(results)}
	for _, r := range results {
		if r.Error != "" {
			s.Errors++
			continue
		}
		if r.TLS != nil && r.TLS.Version == "TLS 1.3" {
			s.TLS13++
		}
		if r.PQC != nil {
			if r.PQC.HybridSupported {
				s.HybridSupported++
			}
			if r.PQC.PQHelloBreaks {
				s.PQHelloBreaks++
			}
		}
		if r.Mar2027 != nil {
			switch r.Mar2027.Status {
			case StatusFail:
				s.Mar2027Fail++
			case StatusWarn:
				s.Mar2027Warn++
			case StatusPass:
				s.Mar2027Pass++
			default:
				s.Mar2027Unknown++
			}
		}
	}
	return s
}

// Gate selects which checks make a result non-compliant.
type Gate struct {
	Mar2027    bool // FAIL (or WARN when StrictWarn) on the P-256 CA check
	StrictWarn bool
	PQCHybrid  bool // no hybrid group supported, or PQC ClientHello breaks the handshake
}

// NonCompliant reports whether r fails any enabled check.
func (g Gate) NonCompliant(r Result) bool {
	if r.Error != "" {
		return false
	}
	if g.Mar2027 && r.Mar2027 != nil {
		if r.Mar2027.Status == StatusFail || (g.StrictWarn && r.Mar2027.Status == StatusWarn) {
			return true
		}
	}
	if g.PQCHybrid && r.PQC != nil && (!r.PQC.HybridSupported || r.PQC.PQHelloBreaks) {
		return true
	}
	return false
}

// Exit codes shared by probe and audit-2027.
const (
	ExitOK           = 0
	ExitError        = 1 // at least one target could not be probed
	ExitNonCompliant = 2
)

// ExitCode maps results to the CLI contract: 2 beats 1 beats 0.
func (g Gate) ExitCode(results []Result) int {
	code := ExitOK
	for _, r := range results {
		if g.NonCompliant(r) {
			return ExitNonCompliant
		}
		if r.Error != "" {
			code = ExitError
		}
	}
	return code
}

// Report is the probe.json document.
type Report struct {
	Tool        string             `json:"tool"`
	Version     string             `json:"version"`
	GeneratedAt time.Time          `json:"generatedAt"`
	Deadline    deadlines.Deadline `json:"deadline"`
	TrustStore  string             `json:"trustStore"`
	Summary     Summary            `json:"summary"`
	Results     []Result           `json:"results"`
}

// NewReport builds a report; results are expected in sorted target order.
func NewReport(version, trustStore string, now time.Time, deadline deadlines.Deadline, results []Result) Report {
	return Report{
		Tool:        "qshift",
		Version:     version,
		GeneratedAt: now.UTC().Truncate(time.Second),
		Deadline:    deadline,
		TrustStore:  trustStore,
		Summary:     Summarize(results),
		Results:     results,
	}
}

// WriteJSON writes the report as indented JSON.
func (r Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}
