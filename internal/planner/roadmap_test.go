package planner

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/uddeshya-world/qshift/internal/correlate"
	"github.com/uddeshya-world/qshift/internal/discovery/files"
	"github.com/uddeshya-world/qshift/internal/discovery/tlsconf"
	"github.com/uddeshya-world/qshift/internal/reachability"
)

const hostile = `deploy/<script>alert(1)</script>"&.conf`

func corrReport() correlate.Report {
	hi := func(path string, line int, kind, alg string, d correlate.Detail) correlate.Correlation {
		return correlate.Correlation{Path: path, Line: line, Kind: kind, Algorithm: alg, Detail: d, Match: "cert-sha256", Confidence: "high",
			Reachability: reachability.ReachableProduction, ServedAs: "leaf"}
	}
	med := func(path string, line int, rule string, d correlate.Detail) correlate.Correlation {
		return correlate.Correlation{Path: path, Line: line, Kind: files.KindTLSConfig, Rules: []string{rule}, Detail: d, Match: "hostname",
			Confidence: "medium", Reachability: reachability.Unknown, Via: "block of " + path}
	}
	f, tr := false, true
	return correlate.Report{
		Tool: "qshift correlate", Version: "test", ProbeGeneratedAt: time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC), ScanPaths: []string{"."},
		Endpoints: []correlate.Endpoint{
			{Target: "legacy.example.com:443", Host: "legacy.example.com", Port: "443", TLSVersion: "1.2", Mar2027: "PASS", HybridSupported: &f, PQHelloBreaks: &f, ChainQuantumVulnerable: true,
				Correlations: []correlate.Correlation{
					med("nginx/legacy.conf", 6, tlsconf.RuleTLS13Disabled, correlate.Detail{Software: "nginx", Directive: "ssl_protocols", Value: "TLSv1.2"}),
				}},
			{Target: "ok.example.com:443", Host: "ok.example.com", Port: "443", TLSVersion: "1.3", Mar2027: "PASS", HybridSupported: &tr, PQHelloBreaks: &f, ChainQuantumVulnerable: true,
				Correlations: []correlate.Correlation{}},
			{Target: "p256.example.com:443", Host: "p256.example.com", Port: "443", TLSVersion: "1.3", Mar2027: "FAIL", HybridSupported: &tr, PQHelloBreaks: &f, ChainQuantumVulnerable: true,
				Correlations: []correlate.Correlation{
					hi("certs/api.crt", 1, files.KindCertificate, "ECDSA-P256", correlate.Detail{QuantumVulnerable: true}),
					hi(hostile, 3, files.KindPrivateKey, "ECDSA-P256", correlate.Detail{QuantumVulnerable: true}),
					{Path: "k8s/ingress.yaml", Line: 7, Kind: files.KindTLSConfig, Rules: []string{tlsconf.RuleTLS13Disabled}, Match: "config-cert", Confidence: "high",
						Reachability: reachability.ReachableProduction, Via: "Ingress/prod/web tls secret prod/web-tls holds the served certificate",
						Detail: correlate.Detail{Software: "kubernetes", Directive: "alb.ingress.kubernetes.io/ssl-policy", Value: "ELBSecurityPolicy-2016-08"}},
					{Path: "k8s/ingress.yaml", Line: 7, Kind: files.KindTLSConfig, Rules: []string{tlsconf.RuleLegacy}, Match: "config-cert", Confidence: "high",
						Reachability: reachability.ReachableProduction, Detail: correlate.Detail{Software: "kubernetes", Directive: "alb.ingress.kubernetes.io/ssl-policy", Value: "ELBSecurityPolicy-2016-08"}},
				}},
			{Target: "down.example.com:443", Host: "down.example.com", Port: "443", Error: "dial tcp: connection refused", Correlations: []correlate.Correlation{}},
		},
		Unmatched: []correlate.Asset{
			{Path: "old/root-ca.crt", Line: 1, Kind: files.KindCertificate, Algorithm: "ECDSA-P256", Detail: correlate.Detail{QuantumVulnerable: true, P256CA: true}, Reachability: reachability.Unknown},
			{Path: "keys/rsa.key", Line: 1, Kind: files.KindPrivateKey, Algorithm: "RSA-2048", Detail: correlate.Detail{QuantumVulnerable: true}, Reachability: reachability.Unknown},
			{Path: "infra/kms.tf", Line: 4, Kind: files.KindTLSConfig, Rules: []string{tlsconf.RuleClassicalKey}, Detail: correlate.Detail{Software: "terraform", Directive: "customer_master_key_spec", Value: "RSA_2048", Usage: "ENCRYPT_DECRYPT"}, Reachability: reachability.Unknown},
			{Path: "nginx/other.conf", Line: 9, Kind: files.KindTLSConfig, Rules: []string{tlsconf.RuleCertRef}, Detail: correlate.Detail{Software: "nginx", Directive: "ssl_certificate"}, Reachability: reachability.Unknown},
			{Path: "nginx/other.conf", Line: 10, Kind: files.KindTLSConfig, Rules: []string{tlsconf.RuleLegacy}, Detail: correlate.Detail{Software: "nginx", Directive: "ssl_protocols"}, Reachability: reachability.Unknown},
			{Path: "store.jks", Line: 0, Kind: files.KindKeystore, Reachability: reachability.Unknown},
		},
	}
}

func buildPlan(t *testing.T, ctx *Context) Plan {
	t.Helper()
	eng, err := EmbeddedEngine()
	if err != nil {
		t.Fatal(err)
	}
	return Build(corrReport(), Options{Version: "test", Context: ctx, Engine: eng})
}

func track(p Plan, id string) []PlannedAsset {
	for _, t := range p.Tracks {
		if t.ID == id {
			return t.Assets
		}
	}
	return nil
}

func names(as []PlannedAsset) []string {
	var out []string
	for _, a := range as {
		out = append(out, a.Name)
	}
	return out
}

func TestTrackAssignment(t *testing.T) {
	p := buildPlan(t, nil)
	imm, near, long := track(p, TrackImmediate), track(p, TrackNearTerm), track(p, TrackLongTerm)

	// Deadline 100: the failing endpoint, the cert on it, and the unmatched P-256 CA.
	if got := strings.Join(names(imm), "|"); !strings.Contains(got, "p256.example.com:443") || !strings.Contains(got, "certs/api.crt:1") || !strings.Contains(got, "old/root-ca.crt:1") {
		t.Errorf("immediate = %v", names(imm))
	}
	for _, a := range imm {
		if a.Components.Deadline != 100 {
			t.Errorf("%s in Immediate with deadline %d", a.Name, a.Components.Deadline)
		}
	}
	// QV 100 and not immediate: the endpoint without hybrid, the KMS key, the
	// nginx finding and the Ingress finding (a config finding is deadline 70 even
	// when its Ingress serves a P-256 chain).
	if got := names(near); len(got) != 4 {
		t.Errorf("near-term = %v", got)
	}
	for _, a := range near {
		if a.Components.QV != 100 || a.Components.Deadline == 100 {
			t.Errorf("%s in Near-term: %+v", a.Name, a.Components)
		}
	}
	// QV 60 and not immediate: ok.example.com's chain and the RSA key.
	if got := strings.Join(names(long), "|"); !strings.Contains(got, "ok.example.com:443") || !strings.Contains(got, "keys/rsa.key:1") {
		t.Errorf("long-term = %v", names(long))
	}
	for _, a := range long {
		if a.Components.QV != 60 {
			t.Errorf("%s in Long-term with QV %d", a.Name, a.Components.QV)
		}
	}
	// Sorted by score descending, ranks 1..n.
	for _, tr := range p.Tracks {
		for i, a := range tr.Assets {
			if a.Rank != i+1 || i > 0 && tr.Assets[i-1].Score < a.Score {
				t.Errorf("%s: rank/order broken at %d: %+v", tr.ID, i, a)
			}
		}
	}
	if p.Summary.Assets != len(imm)+len(near)+len(long) || p.Summary.Immediate != len(imm) {
		t.Errorf("summary = %+v", p.Summary)
	}

	// Findings that are not scored are listed, not dropped; keystores carry no signal and are not.
	var other []string
	for _, o := range p.Other {
		other = append(other, o.Name+"/"+o.RuleID)
	}
	joined := strings.Join(other, " ")
	for _, want := range []string{"down.example.com:443", "nginx/other.conf:9/" + tlsconf.RuleCertRef, "nginx/other.conf:10/" + tlsconf.RuleLegacy} {
		if !strings.Contains(joined, want) {
			t.Errorf("other findings lack %q: %v", want, other)
		}
	}
	if strings.Contains(joined, "store.jks") {
		t.Errorf("keystore listed: %v", other)
	}
	// A dormant library goes to the long-term track whatever its QV.
	rep := corrReport()
	rep.Unmatched = append(rep.Unmatched, correlate.Asset{Path: "lib/kex.tf", Line: 1, Kind: files.KindTLSConfig, Rules: []string{tlsconf.RuleGroupsNoHyb},
		Detail: correlate.Detail{Software: "nginx", Directive: "ssl_ecdh_curve", Value: "x"}, Reachability: reachability.DormantLibrary})
	eng, _ := EmbeddedEngine()
	for _, a := range track(Build(rep, Options{Engine: eng}), TrackLongTerm) {
		if a.Name == "lib/kex.tf:1" {
			return
		}
	}
	t.Error("a DORMANT_LIBRARY asset must be in the long-term track")
}

func TestInteropRulesAndActions(t *testing.T) {
	p := buildPlan(t, nil)
	find := func(name string) PlannedAsset {
		for _, tr := range p.Tracks {
			for _, a := range tr.Assets {
				if a.Name == name {
					return a
				}
			}
		}
		t.Fatalf("no asset %s", name)
		return PlannedAsset{}
	}
	ids := func(a PlannedAsset) string {
		var s []string
		for _, r := range a.Rules {
			s = append(s, r.ID)
		}
		return strings.Join(s, ",")
	}
	legacy := find("legacy.example.com:443")
	if !strings.Contains(ids(legacy), "INTEROP-TLS12-ONLY") || !strings.Contains(legacy.Action, "enable hybrid key exchange") && !strings.Contains(legacy.Action, "Enable hybrid key exchange") {
		t.Errorf("legacy endpoint: rules %s, action %q", ids(legacy), legacy.Action)
	}
	pe := find("p256.example.com:443")
	if !strings.Contains(ids(pe), "INTEROP-CHROME-P256-CA-2027") || !strings.Contains(pe.Action, "2027-03-15") {
		t.Errorf("p256 endpoint: rules %s, action %q", ids(pe), pe.Action)
	}
	ing := find("k8s/ingress.yaml:7")
	if !strings.Contains(ids(ing), "INTEROP-AWS-ELB-DEFAULT-2016-08") || !strings.Contains(ids(ing), "INTEROP-AWS-ELB-NO-TLS13") || ing.Components.Deadline != 70 {
		t.Errorf("ingress: rules %s, %+v", ids(ing), ing.Components)
	}
	if len(ing.Rules[0].Sources) == 0 || ing.Rules[0].VerifiedBy == "" {
		t.Errorf("matched rules must carry sources: %+v", ing.Rules[0])
	}
	if !strings.Contains(ing.Action, "-PQ-") {
		t.Errorf("ELB action = %q", ing.Action)
	}
	kms := find("infra/kms.tf:4")
	if !strings.Contains(kms.Action, "ML-KEM") || !strings.Contains(ids(kms), "INTEROP-KMS-PQ-KEY-SPECS") {
		t.Errorf("kms: %q %s", kms.Action, ids(kms))
	}
	if key := find("keys/rsa.key:1"); !strings.Contains(key.Action, "agility wrapper only") {
		t.Errorf("signature action must say agility wrapper only (AGENTS.md rule 9): %q", key.Action)
	}
	// ELB -PQ- variant is named where the AWS table has one.
	a := &Asset{Kind: files.KindTLSConfig, RuleID: tlsconf.RuleGroupsNoHyb, Directive: "ssl_policy", Value: "ELBSecurityPolicy-TLS13-1-2-2021-06"}
	if got := Action(a); !strings.Contains(got, "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09") {
		t.Errorf("action = %q", got)
	}
	// Evidence ties the finding back to the endpoint.
	cert := find("certs/api.crt:1")
	if len(cert.Evidence) != 1 || cert.Evidence[0].Endpoint != "p256.example.com:443" || cert.Reachability != reachability.ReachableProduction {
		t.Errorf("evidence = %+v", cert.Evidence)
	}
}

func TestShelfInPlan(t *testing.T) {
	none := buildPlan(t, nil)
	if none.Summary.ShelfProvided != 0 || none.Summary.ShelfNotGiven != none.Summary.Assets {
		t.Errorf("no context: %+v", none.Summary)
	}
	for _, tr := range none.Tracks {
		for _, a := range tr.Assets {
			if a.Shelf.Provided || a.Components.Shelf != nil || !a.Renormalized {
				t.Errorf("%s: shelf must be absent and renormalized: %+v", a.Name, a)
			}
		}
	}
	ctx, err := LoadContext("testdata/context.yaml")
	if err != nil {
		t.Fatal(err)
	}
	with := buildPlan(t, ctx)
	if with.Summary.ShelfProvided != with.Summary.Assets {
		t.Errorf("with a default every asset has a shelf life: %+v", with.Summary)
	}
	for _, tr := range with.Tracks {
		for _, a := range tr.Assets {
			if a.Name == "keys/rsa.key:1" && (a.Components.Shelf == nil || *a.Components.Shelf != 25) { // default 2y -> 25
				t.Errorf("rsa.key shelf = %+v", a.Components)
			}
		}
	}
}

func TestPlanIsDeterministicAndEscaped(t *testing.T) {
	ctx, _ := LoadContext("testdata/context.yaml")
	var j1, j2, h1, h2, t1, t2 bytes.Buffer
	for i, set := range [][3]*bytes.Buffer{{&j1, &h1, &t1}, {&j2, &h2, &t2}} {
		p := buildPlan(t, ctx)
		if err := p.WriteJSON(set[0]); err != nil {
			t.Fatal(err)
		}
		if err := p.WriteHTML(set[1]); err != nil {
			t.Fatal(err)
		}
		if err := p.WriteText(set[2]); err != nil {
			t.Fatal(err)
		}
		_ = i
	}
	if !bytes.Equal(j1.Bytes(), j2.Bytes()) || !bytes.Equal(h1.Bytes(), h2.Bytes()) || !bytes.Equal(t1.Bytes(), t2.Bytes()) {
		t.Fatal("output differs between runs")
	}
	html := h1.String()
	if strings.Contains(html, "<script>alert(1)") {
		t.Error("a hostile path reached the HTML unescaped")
	}
	if !strings.Contains(html, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Errorf("escaped path missing from the HTML")
	}
	if strings.Contains(html, "http://") || strings.Contains(html, "<script") || strings.Contains(html, "<link") {
		t.Error("the page must be self-contained, with no scripts or external assets")
	}
	for _, s := range []string{j1.String(), html, t1.String()} {
		if strings.Contains(s, "UNCORRELATED") {
			t.Error("UNCORRELATED is not a reachability value")
		}
	}
	if strings.Contains(j1.String(), "generatedAt") {
		t.Error("the plan must carry no timestamp of its own")
	}
	if !strings.Contains(j1.String(), `"probeGeneratedAt": "2026-12-13T09:00:00Z"`) {
		t.Errorf("the input's own timestamp is carried through")
	}
}

func TestTextOutputIsTerminalSafe(t *testing.T) {
	rep := corrReport()
	rep.Unmatched = append(rep.Unmatched, correlate.Asset{Path: "evil\x1b[31m.key", Line: 1, Kind: files.KindPrivateKey, Algorithm: "RSA-2048",
		Detail: correlate.Detail{QuantumVulnerable: true}, Reachability: reachability.Unknown})
	eng, _ := EmbeddedEngine()
	var buf bytes.Buffer
	if err := Build(rep, Options{Engine: eng}).WriteText(&buf); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(buf.String(), 0x1b) {
		t.Errorf("escape sequence reached the table: %q", buf.String())
	}
}
