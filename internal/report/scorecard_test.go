package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/uddeshya-world/qshift/internal/deadlines"
	"github.com/uddeshya-world/qshift/internal/discovery/probe"
)

func sample() probe.Report {
	d := deadlines.ChromeP256CADistrust
	now := d.At.Add(-95 * 24 * time.Hour)
	results := []probe.Result{
		{Target: "ok.example:443", TLS: &probe.TLSInfo{Version: "TLS 1.3", NegotiatedGroup: "X25519MLKEM768", ClientHelloBytes: 1533},
			PQC:     &probe.PQC{HybridSupported: true, Groups: []probe.GroupResult{{Group: "X25519MLKEM768", Supported: true}}},
			Mar2027: &probe.Mar2027{Status: probe.StatusPass, Reasons: []string{"clean"}}},
		{Target: "bad.example:443", TLS: &probe.TLSInfo{Version: "TLS 1.3"},
			PQC:     &probe.PQC{},
			Chain:   &probe.Chain{Served: []probe.CertInfo{{Subject: "bad.example", KeyAlgorithm: "ECDSA-P256"}, {Subject: "P256 Inter", KeyAlgorithm: "ECDSA-P256"}}},
			Mar2027: &probe.Mar2027{Status: probe.StatusFail, Reasons: []string{"every trusted path contains a P-256 CA key"}}},
		{Target: "down.example:443", Error: `dial tcp: <script>alert(1)</script>`},
	}
	return probe.NewReport("test", "system (test)", now, d, results)
}

func TestScorecardRenders(t *testing.T) {
	var b bytes.Buffer
	if err := WriteScorecard(&b, sample()); err != nil {
		t.Fatal(err)
	}
	html := b.String()
	for _, want := range []string{
		"1 of 2 endpoints will be rejected by Chrome on 15 Mar 2027",
		"95 days until Chrome stops trusting",
		`<span class="badge b-fail">FAIL</span>`,
		`<span class="badge b-pass">PASS</span>`,
		`<span class="badge b-error">ERROR</span>`,
		`class="p256"`,
		deadlines.ChromeP256CADistrust.Source,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(html, "<script>") {
		t.Error("error text was not HTML-escaped")
	}
	for _, banned := range []string{"http://", `src="https://`, `href="https://fonts`} {
		if strings.Contains(html, banned) {
			t.Errorf("scorecard must be self-contained; found %q", banned)
		}
	}
	// worst first: FAIL row before PASS row
	if strings.Index(html, "bad.example:443") > strings.Index(html, "ok.example:443") {
		t.Error("FAIL endpoint should be listed before PASS endpoint")
	}
}

func TestHeadlines(t *testing.T) {
	r := sample()
	r.Results = r.Results[:1]
	r.Summary = probe.Summarize(r.Results)
	if h := NewScorecard(r).Headline; h != "None of 1 endpoint will be rejected by Chrome on 15 Mar 2027" {
		t.Errorf("headline %q", h)
	}
	r.Results = []probe.Result{{Target: "x", Error: "boom"}}
	r.Summary = probe.Summarize(r.Results)
	if h := NewScorecard(r).Headline; h != "No endpoints could be probed" {
		t.Errorf("headline %q", h)
	}
}
