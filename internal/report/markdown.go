package report

import (
	"fmt"
	"html"
	"io"
	"strings"
	"time"
	"unicode"

	"github.com/uddeshya-world/qshift/internal/discovery/probe"
)

// markdownRows is how many endpoints WriteMarkdown lists; the rest are counted.
const markdownRows = 20

const dash = "–"

// WriteMarkdown renders a GitHub-flavoured Markdown summary suitable for a CI
// job summary: headline, counts and the worst 20 endpoints in the same order as
// the HTML scorecard. Every table cell is escaped (see mdEscape) because
// reasons and errors come from remote servers.
func WriteMarkdown(w io.Writer, r probe.Report) error {
	sc := NewScorecard(r)
	s := r.Summary
	probed := s.Total - s.Errors
	var b strings.Builder

	fmt.Fprintf(&b, "## Q-Shift March 2027 readiness\n\n%s\n\n", mdEscape(sc.Headline))
	fmt.Fprintf(&b, "Generated %s · qshift %s · trust store: %s · deadline: %s\n\n",
		isoDate(r.GeneratedAt), mdEscape(r.Version), mdEscape(r.TrustStore), isoDate(r.Deadline.At))

	b.WriteString("| Measure | Count |\n| --- | ---: |\n")
	for _, row := range []struct{ name, n string }{
		{"FAIL", fmt.Sprint(s.Mar2027Fail)},
		{"WARN", fmt.Sprint(s.Mar2027Warn)},
		{"PASS", fmt.Sprint(s.Mar2027Pass)},
		{"UNKNOWN", fmt.Sprint(s.Mar2027Unknown)},
		{"Could not probe", fmt.Sprint(s.Errors)},
		{"Hybrid PQ support", fmt.Sprintf("%d of %d", s.HybridSupported, probed)},
		{"PQ ClientHello breaks", fmt.Sprint(s.PQHelloBreaks)},
	} {
		fmt.Fprintf(&b, "| %s | %s |\n", row.name, row.n)
	}
	b.WriteString("\n")

	rows := sc.Sorted
	if len(rows) > markdownRows {
		rows = rows[:markdownRows]
	}
	if len(rows) > 0 {
		b.WriteString("| Target | Verdict | Reason | Fix | Renewal cutoff |\n| --- | --- | --- | --- | --- |\n")
		for _, res := range rows {
			fix, cutoff := "", ""
			if res.Mar2027 != nil {
				fix = res.Mar2027.Recommendation
				if res.Mar2027.RenewalCutoff != nil {
					cutoff = isoDate(*res.Mar2027.RenewalCutoff)
				}
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
				mdCell(res.Target), mdCell(verdict(res)), mdCell(verdictReason(res)), mdCell(fix), mdCell(cutoff))
		}
		if more := len(sc.Sorted) - len(rows); more > 0 {
			fmt.Fprintf(&b, "\n%d more %s not shown; see the HTML scorecard.\n", more, plural(more, "endpoint", "endpoints"))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func isoDate(t time.Time) string { return t.UTC().Format("2006-01-02") }

// verdict is Mar2027.Status, "ERROR" for a probe error, or "–" when unknown.
func verdict(r probe.Result) string {
	switch {
	case r.Error != "":
		return "ERROR"
	case r.Mar2027 != nil:
		return string(r.Mar2027.Status)
	default:
		return dash
	}
}

// verdictReason is the error text for failed probes, else the joined reasons.
func verdictReason(r probe.Result) string {
	if r.Error != "" {
		return r.Error
	}
	if r.Mar2027 != nil {
		return strings.Join(r.Mar2027.Reasons, "; ")
	}
	return ""
}

// mdCell escapes s for a table cell, showing an absent value as an en dash.
func mdCell(s string) string {
	if strings.TrimSpace(s) == "" || s == dash {
		return dash
	}
	return mdEscape(s)
}

// MDEscape is mdEscape for other packages that render server-supplied text.
func MDEscape(s string) string { return mdEscape(s) }

// mdEscape makes untrusted text inert in GFM, including inside a job summary
// that renders raw HTML: control characters are dropped (CR, LF and tab become
// a space), < > & " ' are HTML-escaped, backslash becomes an entity so it can
// never cancel our own escapes, and | ` [ ] * _ ~ are backslash-escaped.
func mdEscape(s string) string {
	var clean strings.Builder
	for _, r := range s {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			clean.WriteByte(' ')
		case unicode.IsControl(r):
		default:
			clean.WriteRune(r)
		}
	}
	h := strings.ReplaceAll(html.EscapeString(clean.String()), `\`, "&#92;")
	var out strings.Builder
	for _, r := range h {
		if strings.ContainsRune("|`[]*_~", r) {
			out.WriteByte('\\')
		}
		out.WriteRune(r)
	}
	return out.String()
}
