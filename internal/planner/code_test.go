package planner

import (
	"bytes"
	"strings"
	"testing"

	"github.com/uddeshya-world/qshift/internal/cbomin"
	"github.com/uddeshya-world/qshift/internal/correlate"
	"github.com/uddeshya-world/qshift/internal/discovery/files"
	"github.com/uddeshya-world/qshift/internal/discovery/probe"
	"github.com/uddeshya-world/qshift/internal/reachability"
)

// codeReport correlates empty probe and scan reports with the CBOMkit
// fixtures, then round-trips the result through the JSON that
// `qshift correlate --json` writes and `qshift plan --correlate` reads.
func codeReport(t *testing.T) correlate.Report {
	t.Helper()
	code, warns, err := correlate.LoadCode([]string{
		"../cbomin/testdata/synthetic-1.6.cdx.json",
		"../cbomin/testdata/synthetic-1.7-sparse.cdx.json",
		"../cbomin/testdata/cbomkit-assessment-example.cdx.json",
		"../cbomin/testdata/sonar-cryptography-readme-example.cdx.json",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(warns) != 2 {
		t.Fatalf("warnings %q", warns)
	}
	rep := correlate.WithCode(correlate.Correlate(probe.Report{Tool: "qshift", Results: []probe.Result{}}, files.Report{Tool: "qshift scan", Findings: []files.Finding{}}), code)
	var buf bytes.Buffer
	if err := rep.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	back, err := correlate.ParseReport(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return back
}

func TestCorrelateAndPlanCodeAssets(t *testing.T) {
	rep := codeReport(t)
	if rep.Summary.CodeAssets != len(rep.CodeAssets) || rep.Summary.CodeAssetsQuantumVulnerable == 0 {
		t.Fatalf("summary %+v", rep.Summary)
	}
	for _, a := range rep.CodeAssets {
		if a.Reachability != reachability.ReachableStatic {
			t.Fatalf("%s: %s (source findings have no runtime evidence)", a.Name, a.Reachability)
		}
	}
	eng, err := EmbeddedEngine()
	if err != nil {
		t.Fatal(err)
	}
	p := Build(rep, Options{Version: "test", Engine: eng})

	var kex, sig []PlannedAsset
	for _, tr := range p.Tracks {
		for _, a := range tr.Assets {
			if a.Kind != KindCode {
				t.Fatalf("unexpected %s %s", a.Kind, a.Name)
			}
			if a.Reachability != reachability.ReachableStatic || a.Components.Reach != 75 {
				t.Fatalf("%s: reachability %s reach %d", a.Name, a.Reachability, a.Components.Reach)
			}
			switch tr.ID {
			case TrackNearTerm:
				kex = append(kex, a)
			case TrackLongTerm:
				sig = append(sig, a)
			default:
				t.Fatalf("%s landed in %s", a.Name, tr.ID)
			}
		}
	}
	names := func(l []PlannedAsset) string {
		var s []string
		for _, a := range l {
			s = append(s, a.Name)
		}
		return strings.Join(s, " | ")
	}
	// Key exchange: ECDH at app/kex.py:3 and :12 (one asset per location), DH k.go.
	// Signature tier: RSA JWT, Ed25519, ECDSA, bare RSA, and RSA-2048 (pke, no stated
	// use) at keys/public.der, which has no role and is scored as a signature.
	for _, want := range []string{"app/kex.py:3", "app/kex.py:12", "k.go"} {
		if !strings.Contains(names(kex), want) {
			t.Errorf("near-term lacks %s: %s", want, names(kex))
		}
	}
	for _, want := range []string{"src/Auth.java:40", "code:Ed25519", "code:ECDSA-P256", "code:RSA", "keys/public.der"} {
		if !strings.Contains(names(sig), want) {
			t.Errorf("long-term lacks %s: %s", want, names(sig))
		}
	}
	for _, a := range kex {
		if a.Components.QV != QVKeyExchange {
			t.Errorf("%s QV %d", a.Name, a.Components.QV)
		}
	}
	for _, a := range sig {
		if a.Components.QV != QVSignature {
			t.Errorf("%s QV %d", a.Name, a.Components.QV)
		}
		if a.Name == "src/Auth.java:40" && (!strings.Contains(a.Action, "RFC 9964") || strings.Contains(a.Action, "gility wrapper only")) {
			t.Errorf("JWT signature action: %s", a.Action)
		}
		if a.Name != "src/Auth.java:40" && strings.Contains(a.Action, "JOSE") {
			t.Errorf("%s: JOSE action on a non-JOSE finding", a.Name)
		}
	}
	// ML-KEM, ML-DSA, AES-128, SHA-1, MD5 and unknown assets are not scored.
	all := names(kex) + names(sig)
	for _, bad := range []string{"main.go", "src/main/java/com/example", "src/Hash.java", "src/Tls.java", "src/Custom.java"} {
		if strings.Contains(all, bad) {
			t.Errorf("%s scored: %s", bad, all)
		}
	}

	var a, b bytes.Buffer
	if err := p.WriteJSON(&a); err != nil {
		t.Fatal(err)
	}
	if err := Build(codeReport(t), Options{Version: "test", Engine: eng}).WriteJSON(&b); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("plan is not deterministic")
	}
}

func TestCodeAssetWithoutLocationIsPlanned(t *testing.T) {
	rep := correlate.WithCode(correlate.Report{Endpoints: []correlate.Endpoint{}},
		[]cbomin.Asset{{Ref: "r", Name: "RSA", QuantumVulnerable: true}})
	eng, err := EmbeddedEngine()
	if err != nil {
		t.Fatal(err)
	}
	p := Build(rep, Options{Version: "test", Engine: eng})
	if p.Summary.Assets != 1 || p.Summary.LongTerm != 1 || track(p, TrackLongTerm)[0].Name != "code:RSA" {
		t.Fatalf("%+v", p.Summary)
	}
}
