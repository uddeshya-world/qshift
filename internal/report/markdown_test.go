package report

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uddeshya-world/qshift/internal/deadlines"
	"github.com/uddeshya-world/qshift/internal/discovery/probe"
)

var update = flag.Bool("update", false, "regenerate golden files")

// goldenReport covers FAIL, WARN, PASS, UNKNOWN, ERROR, a PQ ClientHello
// break and an endpoint with no Mar2027 verdict, with fixed times.
func goldenReport() probe.Report {
	d := deadlines.ChromeP256CADistrust
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	cutoff := time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)
	na := time.Date(2027, 9, 1, 0, 0, 0, 0, time.UTC)
	hy := &probe.PQC{HybridSupported: true, Groups: []probe.GroupResult{
		{Group: "X25519MLKEM768", Supported: true}, {Group: "SecP256r1MLKEM768", Supported: false}}}
	inter := probe.CertInfo{Subject: "Inter", KeyAlgorithm: "ECDSA-P256", IsCA: true}
	results := []probe.Result{
		{Target: "a-pass.example:443", PQC: hy, Chain: &probe.Chain{Served: []probe.CertInfo{{Subject: "a", KeyAlgorithm: "RSA-2048", NotAfter: na}, {Subject: "I", KeyAlgorithm: "ECDSA-P384", IsCA: true}}},
			Mar2027: &probe.Mar2027{Status: probe.StatusPass, LeafNotAfter: na, Reasons: []string{"no P-256 CA on any trusted path"}}},
		{Target: "b-fail.example:443", PQC: &probe.PQC{}, Chain: &probe.Chain{Served: []probe.CertInfo{{Subject: "b", KeyAlgorithm: "ECDSA-P256", NotAfter: na}, inter}}},
		{Target: "c-warn.example:443", PQC: hy, Chain: &probe.Chain{Served: []probe.CertInfo{{Subject: "c", KeyAlgorithm: "ECDSA-P256", NotAfter: na}, inter, {Subject: "R", KeyAlgorithm: "RSA-4096", IsCA: true}}},
			Mar2027: &probe.Mar2027{Status: probe.StatusWarn, LeafNotAfter: na, Reasons: []string{"leaf expires before the deadline", "P-256 CA present"}, Recommendation: "renew from a P-384 CA"}},
		{Target: "d-unknown.example:443", PQC: &probe.PQC{}, Mar2027: &probe.Mar2027{Status: probe.StatusUnknown, Reasons: []string{"chain did not verify"}}},
		{Target: "e-error.example:443", Error: `dial tcp 127.0.0.1:1: connect: refused, "quoted", more`},
		{Target: "f-pqbreak.example:443", PQC: &probe.PQC{PQHelloBreaks: true}, Mar2027: &probe.Mar2027{Status: probe.StatusPass, Reasons: []string{"clean"}}},
		{Target: "g-nomar.example:443", PQC: hy},
		{Target: "h-nopqc.example:443", Mar2027: &probe.Mar2027{Status: probe.StatusPass}},
	}
	results[1].Mar2027 = &probe.Mar2027{Status: probe.StatusFail, LeafNotAfter: na, RenewalCutoff: &cutoff,
		Reasons: []string{"every trusted path contains a P-256 CA key"}, Recommendation: "reissue from a P-384 CA"}
	return probe.NewReport("v1.2.3", "chrome root store", now, d, results)
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name)
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs from golden (run with -update):\n%s", name, got)
	}
}

func TestMarkdownGolden(t *testing.T) {
	var b bytes.Buffer
	if err := WriteMarkdown(&b, goldenReport()); err != nil {
		t.Fatal(err)
	}
	golden(t, "scorecard.md", b.Bytes())
}

func mdRowTargets(out string) []string {
	var got []string
	in := false
	for _, l := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(l, "| Target"):
			in = true
		case in && strings.HasPrefix(l, "| ") && !strings.HasPrefix(l, "| ---"):
			got = append(got, strings.SplitN(strings.TrimPrefix(l, "| "), " |", 2)[0])
		}
	}
	return got
}

func TestMarkdownOrderMatchesScorecard(t *testing.T) {
	r := goldenReport()
	var b bytes.Buffer
	if err := WriteMarkdown(&b, r); err != nil {
		t.Fatal(err)
	}
	got := mdRowTargets(b.String())
	for i, res := range NewScorecard(r).Sorted {
		if i >= len(got) || got[i] != mdEscape(res.Target) {
			t.Fatalf("row %d = %v, want %q", i, got, res.Target)
		}
	}
	if len(got) != len(r.Results) {
		t.Errorf("got %d rows, want %d", len(got), len(r.Results))
	}
}

func bigReport(n int) probe.Report {
	results := make([]probe.Result, n)
	for i := range results {
		results[i] = probe.Result{
			Target: fmt.Sprintf("host%04d.example:443", i), PQC: &probe.PQC{},
			Mar2027: &probe.Mar2027{Status: probe.StatusFail, Reasons: []string{strings.Repeat("reason ", 20)}, Recommendation: strings.Repeat("fix ", 20)},
		}
	}
	return probe.NewReport("v", "ts", time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), deadlines.ChromeP256CADistrust, results)
}

func TestMarkdownLimits(t *testing.T) {
	var b bytes.Buffer
	if err := WriteMarkdown(&b, bigReport(1000)); err != nil {
		t.Fatal(err)
	}
	if b.Len() >= 1<<20 {
		t.Errorf("%d bytes, must stay under 1 MiB", b.Len())
	}
	if !strings.Contains(b.String(), "\n980 more endpoints not shown; see the HTML scorecard.\n") {
		t.Errorf("missing overflow line:\n%s", b.String()[b.Len()-200:])
	}
	b.Reset()
	if err := WriteMarkdown(&b, bigReport(21)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "\n1 more endpoint not shown;") {
		t.Error("singular overflow line missing")
	}
	b.Reset()
	if err := WriteMarkdown(&b, bigReport(20)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "more endpoint") {
		t.Error("no overflow line expected for 20 endpoints")
	}
}

func TestMarkdownEscapesHostileText(t *testing.T) {
	hostile := "x | y\r\n| injected | row |\n<img src=x onerror=alert(1)> <script>&\x1b[31m `code` [l](http://evil) \\| *b*"
	r := goldenReport()
	r.Results = []probe.Result{
		{Target: "t|<b>", Mar2027: &probe.Mar2027{Status: probe.StatusFail, Reasons: []string{hostile}, Recommendation: hostile}},
		{Target: "e.example:443", Error: hostile},
	}
	r.Summary = probe.Summarize(r.Results)
	var b bytes.Buffer
	if err := WriteMarkdown(&b, r); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, bad := range []string{"<img", "<script", "<b>", "\x1b", "\r", "[l]("} {
		if strings.Contains(out, bad) {
			t.Errorf("output contains %q:\n%s", bad, out)
		}
	}
	// header + separator + 2 rows, each with exactly 6 unescaped pipes (5 cells)
	var rows int
	in := false
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "| Target") {
			in = true
		}
		if !in || l == "" {
			continue
		}
		rows++
		if n := strings.Count(strings.ReplaceAll(l, `\|`, ""), "|"); n != 6 {
			t.Errorf("row has %d unescaped pipes, want 6: %q", n, l)
		}
	}
	if rows != 4 {
		t.Errorf("table has %d lines, want 4 (injected row leaked?):\n%s", rows, out)
	}
}
