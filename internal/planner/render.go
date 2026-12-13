package planner

import (
	"embed"
	"fmt"
	"html/template"
	"io"
	"strconv"
	"strings"
	"unicode"
)

//go:embed templates/plan.html.tmpl
var tmplFS embed.FS

var planTmpl = template.Must(template.New("plan.html.tmpl").Funcs(template.FuncMap{
	"shelf": shelfText,
	"comp":  compText,
}).ParseFS(tmplFS, "templates/plan.html.tmpl"))

// safe quotes s when it holds control or non-printable characters, so crafted
// input cannot inject terminal escape sequences into the table.
func safe(s string) string {
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return strconv.Quote(s)
		}
	}
	return s
}

func shelfText(s Shelf) string {
	if !s.Provided || s.Years == nil {
		return "not provided"
	}
	t := trimFloat(*s.Years) + "y"
	if s.Label != "" {
		t += " [" + s.Label + "]"
	}
	return t
}

func compText(c Components) string {
	sh := "-"
	if c.Shelf != nil {
		sh = strconv.Itoa(*c.Shelf)
	}
	return fmt.Sprintf("QV %d  Reach %d  Shelf %s  Deadline %d", c.QV, c.Reach, sh, c.Deadline)
}

// WriteHTML renders a self-contained page (no external assets, no
// JavaScript). Every value is escaped by html/template.
func (p Plan) WriteHTML(w io.Writer) error { return planTmpl.Execute(w, p) }

// WriteText writes the human table.
func (p Plan) WriteText(w io.Writer) error {
	var err error
	out := func(format string, a ...any) {
		if err == nil {
			_, err = fmt.Fprintf(w, format, a...)
		}
	}
	s := p.Summary
	out("qshift plan: %d assets (%d immediate, %d near-term, %d long-term), %d other findings, %d interop rules matched\n",
		s.Assets, s.Immediate, s.NearTerm, s.LongTerm, s.Other, s.InteropMatches)
	out("score = %s\n", p.Formula.Expression)
	if s.ShelfNotGiven > 0 {
		out("shelf life not provided for %d of %d assets: that term is dropped and the other weights renormalized (no shelf life is assumed); pass --context\n", s.ShelfNotGiven, s.Assets)
	}
	for _, t := range p.Tracks {
		out("\n%s (%d)\n", t.Title, len(t.Assets))
		if len(t.Assets) == 0 {
			out("  none\n")
			continue
		}
		for _, a := range t.Assets {
			what := a.Kind
			if a.RuleID != "" {
				what += " " + a.RuleID
			}
			if a.Algorithm != "" {
				what += " " + safe(a.Algorithm)
			}
			out("%3d. [%3d] %s  (%s)\n", a.Rank, a.Score, safe(a.Name), what)
			out("       %s  reach=%s  shelf=%s\n", compText(a.Components), a.Reachability, safe(shelfText(a.Shelf)))
			if a.Setting != "" {
				out("       setting: %s\n", safe(a.Setting))
			}
			for _, e := range a.Evidence {
				out("       evidence: %s  %s/%s", safe(e.Endpoint), e.Match, e.Confidence)
				if e.Via != "" {
					out("  via %s", safe(e.Via))
				}
				out("\n")
			}
			for _, r := range a.Rules {
				out("       rule %s (%s): %s\n", r.ID, r.Severity, r.Title)
			}
			out("       action: %s\n", a.Action)
		}
	}
	if len(p.Other) > 0 {
		out("\nOther findings (not scored)\n")
		for _, o := range p.Other {
			rule := ""
			if o.RuleID != "" {
				rule = " " + o.RuleID
			}
			out("  %s  (%s%s): %s\n", safe(o.Name), o.Kind, rule, o.Why)
		}
	}
	out("\nDeadlines referenced\n")
	for _, d := range p.Deadlines {
		scope := ""
		if d.Scope != "" {
			scope = " [" + d.Scope + "]"
		}
		out("  %s  %s%s  (%s, checked %s)\n", d.At.UTC().Format("2006-01-02"), d.ID, scope, strings.SplitN(d.Source, " ", 2)[0], d.Checked)
	}
	return err
}
