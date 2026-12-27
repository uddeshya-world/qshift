package drift

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/uddeshya-world/qshift/internal/report"
)

// WriteJSON writes the diff as indented JSON. Endpoints and changes are
// already in a fixed order, so equal inputs give equal bytes.
func WriteJSON(w io.Writer, d Diff) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(d)
}

var sections = []struct{ title, kind string }{
	{"Regressions", KindRegression},
	{"Improvements", KindImprovement},
	{"Other changes", KindInfo},
}

func (d Diff) ofKind(kind string) []Endpoint {
	var out []Endpoint
	for _, e := range d.Endpoints {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

func (c Counts) line() string {
	return fmt.Sprintf("%d added, %d removed, %d changed, %d unchanged; %d regressions, %d improvements",
		c.Added, c.Removed, c.Changed, c.Unchanged, c.Regressions, c.Improvements)
}

// WriteText writes the human summary: counts, regressions, improvements, then
// other changes. Text from servers loses control characters.
func WriteText(w io.Writer, d Diff) error {
	var b strings.Builder
	fmt.Fprintf(&b, "qshift diff: %s\n", d.Summary.line())
	for _, sec := range sections {
		es := d.ofKind(sec.kind)
		if len(es) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n%s (%d)\n", sec.title, len(es))
		for _, e := range es {
			fmt.Fprintf(&b, "  %s [%s]\n", clean(e.Target), e.Status)
			for _, c := range e.Changes {
				fmt.Fprintf(&b, "    %s\n", textChange(c))
			}
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func textChange(c Change) string {
	s := c.Field
	switch {
	case c.Old != "" && c.New != "":
		s += ": " + clean(c.Old) + " -> " + clean(c.New)
	case c.New != "":
		s += ": " + clean(c.New)
	case c.Old != "":
		s += ": was " + clean(c.Old)
	}
	if c.Detail != "" {
		s += " (" + clean(c.Detail) + ")"
	}
	if c.Kind != KindInfo {
		s += " [" + c.Kind + "]"
	}
	return s
}

func clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case r < 0x20 || r == 0x7f:
			return -1
		}
		return r
	}, s)
}

// WriteMarkdown renders the diff for a GitHub job summary. Every value is
// escaped with report.MDEscape because targets, errors and certificate
// fields come from remote servers.
func WriteMarkdown(w io.Writer, d Diff) error {
	var b strings.Builder
	b.WriteString("## Q-Shift drift\n\n")
	fmt.Fprintf(&b, "%s\n\n", report.MDEscape(d.Summary.line()))
	fmt.Fprintf(&b, "Old: %s · New: %s\n\n", report.MDEscape(side(d.Old)), report.MDEscape(side(d.New)))
	for _, sec := range sections {
		es := d.ofKind(sec.kind)
		if len(es) == 0 {
			continue
		}
		fmt.Fprintf(&b, "### %s (%d)\n\n| Target | Status | Field | Old | New | Detail |\n| --- | --- | --- | --- | --- | --- |\n", sec.title, len(es))
		for _, e := range es {
			for _, c := range e.Changes {
				fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
					cell(e.Target), cell(e.Status), cell(c.Field), cell(c.Old), cell(c.New), cell(c.Detail))
			}
		}
		b.WriteString("\n")
	}
	if !d.AnyChange() {
		b.WriteString("No changes.\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func side(s Side) string {
	return fmt.Sprintf("%s (qshift %s)", s.GeneratedAt.UTC().Format("2006-01-02"), s.Version)
}

func cell(s string) string {
	if strings.TrimSpace(s) == "" {
		return "–"
	}
	return report.MDEscape(s)
}
