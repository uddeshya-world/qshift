package planner

import (
	"os"
	"strings"
	"testing"

	"github.com/uddeshya-world/qshift/internal/discovery/files"
	"github.com/uddeshya-world/qshift/internal/discovery/tlsconf"
	"github.com/uddeshya-world/qshift/internal/reachability"
)

func fptr(f float64) *float64 { return &f }

func TestQVTiers(t *testing.T) {
	tests := []struct {
		name string
		a    *Asset
		want int
	}{
		{"endpoint without hybrid", &Asset{Kind: KindEndpoint, Ep: &EndpointFacts{HybridSupported: tptr(false), ChainQV: true}}, 100},
		{"endpoint with hybrid, classical chain", &Asset{Kind: KindEndpoint, Ep: &EndpointFacts{HybridSupported: tptr(true), ChainQV: true}}, 60},
		{"endpoint with hybrid, no QV chain", &Asset{Kind: KindEndpoint, Ep: &EndpointFacts{HybridSupported: tptr(true)}}, 0},
		{"tls13 disabled", &Asset{Kind: files.KindTLSConfig, RuleID: tlsconf.RuleTLS13Disabled}, 100},
		{"no hybrid groups", &Asset{Kind: files.KindTLSConfig, RuleID: tlsconf.RuleGroupsNoHyb}, 100},
		{"KMS encrypt", &Asset{Kind: files.KindTLSConfig, RuleID: tlsconf.RuleClassicalKey, Usage: "ENCRYPT_DECRYPT"}, 100},
		{"KMS key agreement", &Asset{Kind: files.KindTLSConfig, RuleID: tlsconf.RuleClassicalKey, Usage: "KEY_AGREEMENT"}, 100},
		{"KMS sign", &Asset{Kind: files.KindTLSConfig, RuleID: tlsconf.RuleClassicalKey, Usage: "SIGN_VERIFY"}, 60},
		{"KMS usage not literal", &Asset{Kind: files.KindTLSConfig, RuleID: tlsconf.RuleClassicalKey, Usage: "dynamic"}, 60},
		{"ACM / tls_private_key / cert-manager", &Asset{Kind: files.KindTLSConfig, RuleID: tlsconf.RuleClassicalKey, Value: "RSA_2048"}, 60},
		{"QV certificate", &Asset{Kind: files.KindCertificate, QuantumVulnerable: true}, 60},
		{"QV private key", &Asset{Kind: files.KindPrivateKey, QuantumVulnerable: true}, 60},
		{"QV public key", &Asset{Kind: files.KindPublicKey, QuantumVulnerable: true}, 60},
		{"non-QV certificate", &Asset{Kind: files.KindCertificate}, 0},
		{"legacy protocol is not scored", &Asset{Kind: files.KindTLSConfig, RuleID: tlsconf.RuleLegacy}, 0},
		{"cert-ref is not scored", &Asset{Kind: files.KindTLSConfig, RuleID: tlsconf.RuleCertRef}, 0},
		{"keystore", &Asset{Kind: files.KindKeystore, QuantumVulnerable: true}, 0},
		{"AES-128 is informational only", &Asset{Kind: files.KindPrivateKey, QuantumVulnerable: true, Algorithm: "AES-128-GCM"}, 0},
	}
	for _, tt := range tests {
		if got, _ := qvTier(tt.a); got != tt.want {
			t.Errorf("%s: QV = %d, want %d", tt.name, got, tt.want)
		}
	}
	for _, n := range []string{"AES-128", "aes_128_gcm", "AES128", "AES-128-CBC"} {
		if !IsInformationalAlgorithm(n) {
			t.Errorf("%q should be informational", n)
		}
	}
	if IsInformationalAlgorithm("AES-256") {
		t.Error("AES-256 is not informational")
	}
}

func TestFormulaAndRounding(t *testing.T) {
	sh := func(n int) *int { return &n }
	tests := []struct {
		name  string
		c     Components
		want  int
		renor bool
	}{
		{"all 100", Components{100, 100, sh(100), 100}, 100, false},
		{"all 0", Components{0, 0, sh(0), 0}, 0, false},
		// 0.35*100 + 0.25*100 + 0.20*50 + 0.20*70 = 35 + 25 + 10 + 14 = 84
		{"with shelf", Components{100, 100, sh(50), 70}, 84, false},
		// no shelf: (35 + 25 + 14) / 0.80 = 92.5, rounded half away from zero
		{"renormalized, half rounds up", Components{100, 100, nil, 70}, 93, true},
		// (0.35*60 + 0.25*10 + 0.20*70) / 0.8 = (21 + 2.5 + 14) / 0.8 = 46.875
		{"renormalized signature", Components{60, 10, nil, 70}, 47, true},
	}
	for _, tt := range tests {
		got, renor := Compute(tt.c)
		if got != tt.want || renor != tt.renor {
			t.Errorf("%s: got %d (renormalized %v), want %d (%v)", tt.name, got, renor, tt.want, tt.renor)
		}
	}
	if got, _ := Compute(Components{QV: 60, Reach: 100, Deadline: 70}); got != 75 { // (21+25+14)/0.8 = 75 exactly
		t.Errorf("exact value = %d", got)
	}
}

func TestShelfBands(t *testing.T) {
	for _, tt := range []struct {
		years float64
		want  int
	}{{50, 100}, {10, 100}, {9.99, 50}, {3, 50}, {2.99, 25}, {1, 25}, {0.99, 10}, {0, 10}} {
		if got, _ := ShelfScore(tt.years); got != tt.want {
			t.Errorf("ShelfScore(%v) = %d, want %d", tt.years, got, tt.want)
		}
	}
	if _, label := ShelfScore(2); !strings.Contains(label, "interpolated") {
		t.Errorf("the 1-3 year band must say it is interpolated: %q", label)
	}
}

func TestReachTable(t *testing.T) {
	want := map[reachability.Reachability]int{
		reachability.ReachableProduction: 100, reachability.ReachableStatic: 75,
		reachability.Unknown: 10, reachability.DormantLibrary: 10,
	}
	for r, w := range want {
		if ReachScore[r] != w {
			t.Errorf("Reach(%s) = %d, want %d", r, ReachScore[r], w)
		}
	}
	if len(ReachScore) != len(reachability.All()) {
		t.Error("the table must cover exactly the four reachability values")
	}
}

// The blueprint's acceptance criterion: a production HNDL key exchange scores
// above a dormant RSA key.
func TestProductionKeyExchangeOutranksDormantRSA(t *testing.T) {
	prod := &Asset{Kind: KindEndpoint, Ep: &EndpointFacts{HybridSupported: tptr(false)}, Reachability: reachability.ReachableProduction}
	dormant := &Asset{Kind: files.KindPrivateKey, QuantumVulnerable: true, Algorithm: "RSA-2048", Reachability: reachability.DormantLibrary}
	for _, shelf := range []*float64{nil, fptr(10), fptr(0.5)} {
		p, ok1 := Score(prod, shelf, "")
		d, ok2 := Score(dormant, shelf, "")
		if !ok1 || !ok2 || p.Score <= d.Score {
			t.Errorf("shelf %v: production KEX %d vs dormant RSA %d", shelf, p.Score, d.Score)
		}
	}
}

func TestScoreExplainsItself(t *testing.T) {
	a := &Asset{Kind: files.KindCertificate, QuantumVulnerable: true, Algorithm: "ECDSA-P256", P256CA: true, Reachability: reachability.ReachableProduction}
	b, ok := Score(a, fptr(12), "payments")
	if !ok || b.Components.QV != 60 || b.Components.Reach != 100 || b.Components.Deadline != 100 || b.Components.Shelf == nil || *b.Components.Shelf != 100 || b.Renormalized {
		t.Fatalf("breakdown = %+v", b)
	}
	joined := strings.Join(b.Reasons, "\n")
	for _, want := range []string{"QV 60", "Reach 100", "Shelf 100", "[payments]", "Deadline 100", "2027-03-15"} {
		if !strings.Contains(joined, want) {
			t.Errorf("reasons lack %q:\n%s", want, joined)
		}
	}
	b, _ = Score(a, nil, "")
	if !b.Renormalized || b.Components.Shelf != nil || !strings.Contains(strings.Join(b.Reasons, "\n"), "Shelf not provided") {
		t.Errorf("no-shelf breakdown = %+v", b)
	}
	if _, ok := Score(&Asset{Kind: files.KindTLSConfig, RuleID: tlsconf.RuleLegacy}, nil, ""); ok {
		t.Error("a legacy-protocol finding must not be scored")
	}
}

func TestDeadlineTiers(t *testing.T) {
	mar := func(s string) *Asset { return &Asset{Kind: KindEndpoint, Ep: &EndpointFacts{Mar2027: s}} }
	for _, tt := range []struct {
		name string
		a    *Asset
		want int
	}{
		{"endpoint FAIL", mar("FAIL"), 100},
		{"endpoint WARN", mar("WARN"), 100},
		{"endpoint PASS", mar("PASS"), 70},
		{"endpoint P-256 root", &Asset{Kind: KindEndpoint, Ep: &EndpointFacts{Mar2027: "PASS", RootP256: true}}, 100},
		{"P-256 CA cert", &Asset{Kind: files.KindCertificate, P256CA: true}, 100},
		{"P-256 root cert", &Asset{Kind: files.KindCertificate, P256Root: true}, 100},
		{"cert on a failing chain", &Asset{Kind: files.KindCertificate, OnP256Chain: true}, 100},
		{"plain RSA cert", &Asset{Kind: files.KindCertificate}, 70},
		{"config finding", &Asset{Kind: files.KindTLSConfig, RuleID: tlsconf.RuleTLS13Disabled}, 70},
	} {
		if got, _ := deadlineTier(tt.a); got != tt.want {
			t.Errorf("%s: deadline = %d, want %d", tt.name, got, tt.want)
		}
	}
	// "Disallowed after 2035 only" is kept in the table but unused: under the
	// final NIST IR 8547 every quantum-vulnerable algorithm is deprecated after
	// 2030 too, so no asset maps to 40 and none is forced into it.
	if DeadlineDisallow2035 != 40 {
		t.Error("the 2035-only tier is 40")
	}
	for _, a := range []*Asset{mar("FAIL"), mar("PASS"), {Kind: files.KindCertificate}, {Kind: files.KindPrivateKey}, {Kind: files.KindTLSConfig, RuleID: tlsconf.RuleGroupsNoHyb}} {
		if d, _ := deadlineTier(a); d == DeadlineDisallow2035 {
			t.Errorf("%+v was forced into the 2035-only tier", a)
		}
	}
}

func FuzzParseContext(f *testing.F) {
	f.Add([]byte("version: 1\ndefault: {shelf_life_years: 5}\nassets:\n  - match: {host: \"*.example.com\"}\n    shelf_life_years: 10\n    label: x\n  - match: {path: \"k8s/**\"}\n    shelf_life_years: 1\n"))
	f.Add([]byte("version: 2\n"))
	f.Add([]byte("assets: [[[\n"))
	if b, err := os.ReadFile("testdata/context.yaml"); err == nil {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<16 {
			return
		}
		c, err := ParseContext(data)
		if err != nil {
			return
		}
		// Anything accepted must be usable without panicking.
		c.Lookup(&Asset{Hosts: []string{"a.example.com"}, Path: "/x/k8s/y.yaml"})
		c.Lookup(&Asset{})
	})
}
