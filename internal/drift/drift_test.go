package drift

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uddeshya-world/qshift/internal/deadlines"
	"github.com/uddeshya-world/qshift/internal/discovery/probe"
)

var update = flag.Bool("update", false, "regenerate golden files")

var (
	t0       = time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	t1       = time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	na1      = time.Date(2027, 9, 1, 0, 0, 0, 0, time.UTC)
	na2      = time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)
	renewCut = time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)
)

func hy(groups ...string) *probe.PQC {
	p := &probe.PQC{}
	for _, g := range groups {
		p.Groups = append(p.Groups, probe.GroupResult{Group: g, Supported: true})
	}
	p.HybridSupported = len(groups) > 0
	return p
}

func chain(sha, issuer string, na time.Time, caKey string) *probe.Chain {
	return &probe.Chain{Served: []probe.CertInfo{
		{Subject: "leaf", Issuer: issuer, SHA256: sha, NotAfter: na, KeyAlgorithm: "RSA-2048"},
		{Subject: "ca", KeyAlgorithm: caKey, IsCA: true},
	}}
}

func res(target string, st probe.Mar2027Status, pqc *probe.PQC, ver string) probe.Result {
	return probe.Result{Target: target, PQC: pqc, TLS: &probe.TLSInfo{Version: ver},
		Mar2027: &probe.Mar2027{Status: st}}
}

func mkReport(now time.Time, rs ...probe.Result) probe.Report {
	return probe.NewReport("v1.0.0", "chrome root store", now, deadlines.ChromeP256CADistrust, rs)
}

func one(t *testing.T, o, n probe.Result) Endpoint {
	t.Helper()
	d := Compare(mkReport(t0, o), mkReport(t1, n))
	if len(d.Endpoints) == 0 {
		return Endpoint{Status: Unchanged}
	}
	return d.Endpoints[0]
}

func hasChange(e Endpoint, field, kind string) bool {
	for _, c := range e.Changes {
		if c.Field == field && c.Kind == kind {
			return true
		}
	}
	return false
}

func TestVerdictOrdering(t *testing.T) {
	order := []string{"PASS", "WARN", "UNKNOWN", "FAIL"}
	for i, a := range order {
		for j, b := range order {
			e := one(t, res("x:443", probe.Mar2027Status(a), nil, "TLS 1.3"), res("x:443", probe.Mar2027Status(b), nil, "TLS 1.3"))
			want := KindInfo
			switch {
			case j > i:
				want = KindRegression
			case j < i:
				want = KindImprovement
			}
			if i == j {
				if e.Status != Unchanged {
					t.Errorf("%s->%s: status %s", a, b, e.Status)
				}
				continue
			}
			if e.Kind != want || !hasChange(e, "verdict", want) {
				t.Errorf("%s->%s: kind %q want %q", a, b, e.Kind, want)
			}
		}
	}
}

func TestErrorTransitions(t *testing.T) {
	bad := probe.Result{Target: "x:443", Error: "connect refused"}
	e := one(t, res("x:443", probe.StatusPass, nil, "TLS 1.3"), bad)
	if e.Kind != KindRegression || e.NewVerdict != VerdictError {
		t.Errorf("reachable->ERROR: %+v", e)
	}
	for st, want := range map[probe.Mar2027Status]string{
		probe.StatusPass: KindImprovement, probe.StatusFail: KindRegression,
		probe.StatusWarn: KindRegression, probe.StatusUnknown: KindInfo,
	} {
		if e := one(t, bad, res("x:443", st, nil, "TLS 1.3")); e.Kind != want {
			t.Errorf("ERROR->%s: %q want %q", st, e.Kind, want)
		}
	}
	// A different error message is a change, not a regression.
	e = one(t, bad, probe.Result{Target: "x:443", Error: "timeout"})
	if e.Status != Changed || e.Kind != KindInfo {
		t.Errorf("error text change: %+v", e)
	}
	if one(t, bad, bad).Status != Unchanged {
		t.Error("identical errors should be unchanged")
	}
}

func TestAddedRemoved(t *testing.T) {
	cases := []struct {
		st   probe.Mar2027Status
		want string
	}{{probe.StatusFail, KindRegression}, {probe.StatusWarn, KindRegression}, {probe.StatusPass, KindInfo}, {probe.StatusUnknown, KindInfo}}
	for _, c := range cases {
		d := Compare(mkReport(t0), mkReport(t1, res("n:443", c.st, nil, "TLS 1.3")))
		if d.Summary.Added != 1 || d.Endpoints[0].Kind != c.want {
			t.Errorf("added %s: %+v", c.st, d.Endpoints[0])
		}
		wantReg := 0
		if c.want == KindRegression {
			wantReg = 1
		}
		if d.Summary.Regressions != wantReg {
			t.Errorf("added %s regressions=%d", c.st, d.Summary.Regressions)
		}
	}
	d := Compare(mkReport(t0, res("g:443", probe.StatusFail, nil, "TLS 1.3")), mkReport(t1))
	if d.Summary.Removed != 1 || d.Summary.Regressions != 0 || d.Endpoints[0].Kind != KindInfo {
		t.Errorf("removed: %+v", d)
	}
}

func TestHybridGroups(t *testing.T) {
	o := res("x:443", probe.StatusPass, hy("X25519MLKEM768", "SecP256r1MLKEM768"), "TLS 1.3")
	n := res("x:443", probe.StatusPass, hy("X25519MLKEM768", "SecP384r1MLKEM1024"), "TLS 1.3")
	e := one(t, o, n)
	if !hasChange(e, "hybridGroup:SecP256r1MLKEM768", KindRegression) ||
		!hasChange(e, "hybridGroup:SecP384r1MLKEM1024", KindImprovement) {
		t.Errorf("groups: %+v", e.Changes)
	}
	if e.Kind != KindRegression {
		t.Errorf("mixed endpoint kind %q", e.Kind)
	}
	// Losing everything (PQC section absent) is a regression per group.
	e = one(t, o, res("x:443", probe.StatusPass, nil, "TLS 1.3"))
	if !hasChange(e, "hybridGroup:X25519MLKEM768", KindRegression) {
		t.Errorf("lost all: %+v", e.Changes)
	}
}

func TestPQHelloBreak(t *testing.T) {
	ok := res("x:443", probe.StatusPass, hy("X25519MLKEM768"), "TLS 1.3")
	br := res("x:443", probe.StatusPass, &probe.PQC{PQHelloBreaks: true, Groups: ok.PQC.Groups, HybridSupported: true}, "TLS 1.3")
	if e := one(t, ok, br); !hasChange(e, "pqClientHelloBreaks", KindRegression) {
		t.Errorf("new break: %+v", e)
	}
	if e := one(t, br, ok); !hasChange(e, "pqClientHelloBreaks", KindImprovement) {
		t.Errorf("fixed break: %+v", e)
	}
}

func TestTLSVersion(t *testing.T) {
	a := res("x:443", probe.StatusPass, nil, "TLS 1.3")
	b := res("x:443", probe.StatusPass, nil, "TLS 1.2")
	if e := one(t, a, b); !hasChange(e, "tlsVersion", KindRegression) {
		t.Errorf("1.3 lost: %+v", e)
	}
	if e := one(t, b, a); !hasChange(e, "tlsVersion", KindImprovement) {
		t.Errorf("1.3 gained: %+v", e)
	}
	c := res("x:443", probe.StatusPass, nil, "TLS 1.1")
	if e := one(t, b, c); !hasChange(e, "tlsVersion", KindInfo) {
		t.Errorf("1.2->1.1: %+v", e)
	}
}

func TestLeafCAAndCutoff(t *testing.T) {
	o := res("x:443", probe.StatusWarn, nil, "TLS 1.3")
	o.Chain = chain("aa", "Old CA", na1, "ECDSA-P256")
	o.Mar2027.RenewalCutoff = &renewCut
	n := res("x:443", probe.StatusWarn, nil, "TLS 1.3")
	n.Chain = chain("bb", "New CA", na2, "ECDSA-P384")
	e := one(t, o, n)
	for _, f := range []string{"leaf.fingerprint", "leaf.notAfter", "leaf.issuer", "caKeyTypes", "renewalCutoff"} {
		if !hasChange(e, f, KindInfo) {
			t.Errorf("missing %s in %+v", f, e.Changes)
		}
	}
	if e.Status != Changed || e.Kind != KindInfo {
		t.Errorf("status/kind: %s %s", e.Status, e.Kind)
	}
}

func TestExitCode(t *testing.T) {
	reg := Compare(mkReport(t0, res("x:443", probe.StatusPass, nil, "TLS 1.3")), mkReport(t1, res("x:443", probe.StatusFail, nil, "TLS 1.3")))
	imp := Compare(mkReport(t0, res("x:443", probe.StatusFail, nil, "TLS 1.3")), mkReport(t1, res("x:443", probe.StatusPass, nil, "TLS 1.3")))
	same := Compare(mkReport(t0, res("x:443", probe.StatusPass, nil, "TLS 1.3")), mkReport(t1, res("x:443", probe.StatusPass, nil, "TLS 1.3")))
	for _, c := range []struct {
		d       Diff
		failOn  string
		want    int
		wantErr bool
	}{
		{reg, "regression", 2, false}, {reg, "any", 2, false}, {reg, "none", 0, false},
		{imp, "regression", 0, false}, {imp, "any", 2, false},
		{same, "any", 0, false}, {same, "regression", 0, false},
		{same, "bogus", 1, true},
	} {
		got, err := c.d.ExitCode(c.failOn)
		if got != c.want || (err != nil) != c.wantErr {
			t.Errorf("%s: got %d,%v want %d", c.failOn, got, err, c.want)
		}
	}
}

func TestDeterministicAndSorted(t *testing.T) {
	var olds, news []probe.Result
	for _, n := range []string{"z:443", "a:443", "m:443"} {
		olds = append(olds, res(n, probe.StatusPass, nil, "TLS 1.3"))
		news = append(news, res(n, probe.StatusFail, nil, "TLS 1.3"))
	}
	var first []byte
	for i := 0; i < 5; i++ {
		var b bytes.Buffer
		if err := WriteJSON(&b, Compare(mkReport(t0, olds...), mkReport(t1, news...))); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = b.Bytes()
		} else if !bytes.Equal(first, b.Bytes()) {
			t.Fatal("JSON differs between runs")
		}
	}
	d := Compare(mkReport(t0, olds...), mkReport(t1, news...))
	if d.Endpoints[0].Target != "a:443" || d.Endpoints[2].Target != "z:443" {
		t.Errorf("not sorted: %+v", d.Endpoints)
	}
}

func TestMarkdownEscapesServerText(t *testing.T) {
	evil := "<img src=x onerror=1>|[x](http://e)`*_"
	o := probe.Result{Target: "x:443", Error: evil}
	n := probe.Result{Target: "x:443", Error: evil + "2"}
	var b bytes.Buffer
	if err := WriteMarkdown(&b, Compare(mkReport(t0, o), mkReport(t1, n))); err != nil {
		t.Fatal(err)
	}
	s := b.String()
	for _, bad := range []string{"<img", "|[x]", "`*"} {
		if strings.Contains(s, bad) {
			t.Errorf("unescaped %q in:\n%s", bad, s)
		}
	}
}

func goldenDiff() Diff {
	pass := func(t string) probe.Result {
		r := res(t, probe.StatusPass, hy("X25519MLKEM768", "SecP256r1MLKEM768"), "TLS 1.3")
		r.Chain = chain("aa", "CA One", na1, "ECDSA-P384")
		return r
	}
	oldR := mkReport(t0,
		pass("a-regress.example:443"),
		pass("b-improve.example:443"),
		pass("c-same.example:443"),
		pass("d-renew.example:443"),
		pass("e-removed.example:443"),
		probe.Result{Target: "f-wasdown.example:443", Error: "dial tcp: refused"},
	)
	oldR.Results[1].Mar2027.Status = probe.StatusFail
	oldR.Results[1].PQC = hy()
	oldR.Results[1].TLS.Version = "TLS 1.2"

	a := pass("a-regress.example:443")
	a.Mar2027.Status = probe.StatusFail
	a.PQC = hy("X25519MLKEM768")
	a.TLS.Version = "TLS 1.2"
	b := pass("b-improve.example:443")
	d := pass("d-renew.example:443")
	d.Chain = chain("bb", "CA Two", na2, "ECDSA-P384")
	g := res("g-new-fail.example:443", probe.StatusFail, hy(), "TLS 1.3")
	h := probe.Result{Target: "h-evil.example:443", Error: "<b>boom</b> | `x`"}
	f := pass("f-wasdown.example:443")
	newR := mkReport(t1, a, b, pass("c-same.example:443"), d, f, g, h)
	return Compare(oldR, newR)
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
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

func TestGolden(t *testing.T) {
	d := goldenDiff()
	if d.Summary.Regressions != 2 || d.Summary.Improvements != 2 {
		t.Fatalf("summary: %+v", d.Summary)
	}
	var j, m, x bytes.Buffer
	if err := WriteJSON(&j, d); err != nil {
		t.Fatal(err)
	}
	if err := WriteMarkdown(&m, d); err != nil {
		t.Fatal(err)
	}
	if err := WriteText(&x, d); err != nil {
		t.Fatal(err)
	}
	golden(t, "diff.json", j.Bytes())
	golden(t, "diff.md", m.Bytes())
	golden(t, "diff.txt", x.Bytes())
}
