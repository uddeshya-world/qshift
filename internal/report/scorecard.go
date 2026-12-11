// Package report renders human-facing outputs from probe results.
package report

import (
	"embed"
	"fmt"
	"html/template"
	"io"
	"strings"
	"time"

	"github.com/uddeshya-world/qshift/internal/discovery/probe"
)

//go:embed templates/scorecard.html.tmpl
var tmplFS embed.FS

var scorecardTmpl = template.Must(template.New("scorecard.html.tmpl").Funcs(template.FuncMap{
	"date":      func(t time.Time) string { return t.UTC().Format("2 Jan 2006") },
	"isoDate":   func(t time.Time) string { return t.UTC().Format("2006-01-02") },
	"lower":     strings.ToLower,
	"pct":       pct,
	"shortHash": func(s string) string { return s[:min(16, len(s))] },
	"groupsOK":  groupsOK,
	"plural":    plural,
}).ParseFS(tmplFS, "templates/scorecard.html.tmpl"))

// Scorecard is the view model for the audit-2027 HTML report.
type Scorecard struct {
	Report         probe.Report
	DaysToDeadline int
	Headline       string
	Sorted         []probe.Result // worst first
}

// NewScorecard builds the view model.
func NewScorecard(r probe.Report) Scorecard {
	s := r.Summary
	days := int(r.Deadline.At.Sub(r.GeneratedAt).Hours() / 24)
	probed := s.Total - s.Errors
	var headline string
	switch {
	case probed == 0:
		headline = "No endpoints could be probed"
	case s.Mar2027Fail == 0 && s.Mar2027Warn == 0:
		headline = fmt.Sprintf("None of %d %s will be rejected by Chrome on %s", probed, plural(probed, "endpoint", "endpoints"), r.Deadline.At.Format("2 Jan 2006"))
	case s.Mar2027Fail > 0:
		headline = fmt.Sprintf("%d of %d %s will be rejected by Chrome on %s", s.Mar2027Fail, probed, plural(probed, "endpoint", "endpoints"), r.Deadline.At.Format("2 Jan 2006"))
	default:
		headline = fmt.Sprintf("%d of %d %s depend on a P-256 CA: renewals must move before %s", s.Mar2027Warn, probed, plural(probed, "endpoint", "endpoints"), r.Deadline.At.Format("2 Jan 2006"))
	}
	return Scorecard{Report: r, DaysToDeadline: days, Headline: headline, Sorted: worstFirst(r.Results)}
}

// WriteScorecard renders a self-contained HTML page (no external assets, no
// JavaScript) so it can be opened offline or attached to an email.
func WriteScorecard(w io.Writer, r probe.Report) error {
	return scorecardTmpl.Execute(w, NewScorecard(r))
}

func rank(r probe.Result) int {
	switch {
	case r.Mar2027 != nil && r.Mar2027.Status == probe.StatusFail:
		return 0
	case r.PQC != nil && r.PQC.PQHelloBreaks:
		return 1
	case r.Mar2027 != nil && r.Mar2027.Status == probe.StatusWarn:
		return 2
	case r.Error != "":
		return 3
	case r.Mar2027 != nil && r.Mar2027.Status == probe.StatusUnknown:
		return 4
	case r.PQC != nil && !r.PQC.HybridSupported:
		return 5
	default:
		return 6
	}
}

func worstFirst(in []probe.Result) []probe.Result {
	out := append([]probe.Result(nil), in...)
	// stable insertion sort keeps target order within a rank
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && rank(out[j]) < rank(out[j-1]); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func pct(n, d int) string {
	if d == 0 {
		return "–"
	}
	return fmt.Sprintf("%d%%", (n*100+d/2)/d)
}

func groupsOK(p *probe.PQC) []string {
	var g []string
	if p == nil {
		return g
	}
	for _, r := range p.Groups {
		if r.Supported {
			g = append(g, r.Group)
		}
	}
	return g
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
