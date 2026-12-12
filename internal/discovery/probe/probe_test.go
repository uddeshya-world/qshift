package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/uddeshya-world/qshift/internal/testutil/tlstest"
)

func mustTarget(t *testing.T, addr string) Target {
	t.Helper()
	tg, err := ParseTarget(addr)
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func TestProbeMar2027(t *testing.T) {
	now := time.Now()
	deadline := now.Add(90 * 24 * time.Hour)
	outlives := now.Add(200 * 24 * time.Hour)
	expiresFirst := now.Add(30 * 24 * time.Hour)

	tests := []struct {
		name         string
		rootKind     string
		interKind    string
		leafNotAfter time.Time
		want         Mar2027Status
		wantP256CAs  int
	}{
		{"p384 chain passes", "p384", "p384", outlives, StatusPass, 0},
		{"rsa root p384 inter passes", "rsa2048", "p384", outlives, StatusPass, 0},
		{"p256 intermediate, leaf outlives cutoff fails", "p384", "p256", outlives, StatusFail, 1},
		{"p256 intermediate, leaf expires first warns", "p384", "p256", expiresFirst, StatusWarn, 1},
		{"p256 root fails even with p384 intermediate", "p256", "p384", outlives, StatusFail, 1},
		{"p256 root and intermediate", "p256", "p256", outlives, StatusFail, 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := tlstest.NewCA(t, "Test Root", tc.rootKind, nil)
			inter := tlstest.NewCA(t, "Test Intermediate", tc.interKind, &root)
			leaf, key := tlstest.NewLeaf(t, inter, tc.leafNotAfter)
			addr := tlstest.StartTLS(t, []*x509.Certificate{leaf, inter.Cert}, key, nil)

			r := Probe(context.Background(), mustTarget(t, addr), Options{
				Timeout: 3 * time.Second, Roots: tlstest.Pool(root.Cert), Deadline: deadline,
				Now: func() time.Time { return now },
			})
			if r.Error != "" {
				t.Fatalf("probe error: %s", r.Error)
			}
			if wantRoot := tc.rootKind == "p256"; r.Mar2027.RootP256 != wantRoot {
				t.Errorf("RootP256 = %v, want %v", r.Mar2027.RootP256, wantRoot)
			}
			if !r.Chain.Verified {
				t.Fatalf("chain not verified: %s", r.Chain.VerifyError)
			}
			if r.Mar2027.Status != tc.want {
				t.Fatalf("status = %s, want %s (reasons: %v)", r.Mar2027.Status, tc.want, r.Mar2027.Reasons)
			}
			if got := len(r.Mar2027.P256CAs); got != tc.wantP256CAs {
				t.Errorf("P256CAs = %d, want %d", got, tc.wantP256CAs)
			}
			if r.Mar2027.LeafOutlives != !tc.leafNotAfter.Before(deadline) {
				t.Errorf("LeafOutlives = %v", r.Mar2027.LeafOutlives)
			}
			if len(r.Chain.Roots) != 1 || r.Chain.Roots[0].Subject != "Test Root" {
				t.Errorf("roots = %+v", r.Chain.Roots)
			}
			// Test leaves are P-256: always reported, never the cause of a verdict.
			if !r.Mar2027.LeafKeyP256 || !strings.Contains(strings.Join(r.Mar2027.Reasons, " "), "CA keys only") {
				t.Errorf("leaf P-256 note missing: %v", r.Mar2027.Reasons)
			}
			affected := tc.want != StatusPass
			if affected != (r.Mar2027.RenewalCutoff != nil) || affected != (r.Mar2027.Recommendation != "") {
				t.Errorf("renewalCutoff=%v recommendation=%q", r.Mar2027.RenewalCutoff, r.Mar2027.Recommendation)
			}
		})
	}
}

func TestProbeUntrustedRootIsUnknown(t *testing.T) {
	root := tlstest.NewCA(t, "Private Root", "p384", nil)
	inter := tlstest.NewCA(t, "Private Inter", "p256", &root)
	leaf, key := tlstest.NewLeaf(t, inter, time.Now().Add(365*24*time.Hour))
	addr := tlstest.StartTLS(t, []*x509.Certificate{leaf, inter.Cert}, key, nil)

	r := Probe(context.Background(), mustTarget(t, addr), Options{Timeout: 3 * time.Second, Roots: x509.NewCertPool()})
	if r.Error != "" {
		t.Fatal(r.Error)
	}
	if r.Chain.Verified || r.Mar2027.Status != StatusUnknown {
		t.Fatalf("verified=%v status=%s", r.Chain.Verified, r.Mar2027.Status)
	}
	if !strings.Contains(strings.Join(r.Mar2027.Reasons, " "), "P-256 CA") {
		t.Errorf("served P-256 CA not mentioned: %v", r.Mar2027.Reasons)
	}
}

func TestProbeHybridGroups(t *testing.T) {
	root := tlstest.NewCA(t, "Root", "p384", nil)
	leaf, key := tlstest.NewLeaf(t, root, time.Now().Add(365*24*time.Hour))
	chain := []*x509.Certificate{leaf}

	t.Run("default server accepts all hybrids", func(t *testing.T) {
		addr := tlstest.StartTLS(t, chain, key, nil)
		r := Probe(context.Background(), mustTarget(t, addr), Options{Timeout: 3 * time.Second, Roots: tlstest.Pool(root.Cert)})
		if !r.PQC.HybridSupported {
			t.Fatalf("hybrid not detected: %+v", r.PQC.Groups)
		}
		for _, g := range r.PQC.Groups {
			if !g.Supported {
				t.Errorf("%s not supported: %s", g.Group, g.Error)
			}
		}
		if r.TLS.Version != "TLS 1.3" || r.TLS.NegotiatedGroup != "X25519MLKEM768" {
			t.Errorf("tls = %+v", r.TLS)
		}
		// X25519MLKEM768 key share alone is 1216 bytes.
		if r.TLS.ClientHelloBytes < 1216 || r.TLS.ClassicalClientHelloBytes >= 1000 {
			t.Errorf("hello sizes pq=%d classical=%d", r.TLS.ClientHelloBytes, r.TLS.ClassicalClientHelloBytes)
		}
	})

	t.Run("classical-only server", func(t *testing.T) {
		addr := tlstest.StartTLS(t, chain, key, []tls.CurveID{tls.X25519, tls.CurveP256})
		r := Probe(context.Background(), mustTarget(t, addr), Options{Timeout: 3 * time.Second, Roots: tlstest.Pool(root.Cert)})
		if r.PQC.HybridSupported || r.PQC.PQHelloBreaks {
			t.Fatalf("pqc = %+v", r.PQC)
		}
		if r.TLS.NegotiatedGroup != "X25519" {
			t.Errorf("negotiated %q", r.TLS.NegotiatedGroup)
		}
	})

	t.Run("only SecP256r1MLKEM768", func(t *testing.T) {
		addr := tlstest.StartTLS(t, chain, key, []tls.CurveID{tls.SecP256r1MLKEM768, tls.X25519})
		r := Probe(context.Background(), mustTarget(t, addr), Options{Timeout: 3 * time.Second, Roots: tlstest.Pool(root.Cert)})
		got := map[string]bool{}
		for _, g := range r.PQC.Groups {
			got[g.Group] = g.Supported
		}
		if got["X25519MLKEM768"] || !got["SecP256r1MLKEM768"] || got["SecP384r1MLKEM1024"] {
			t.Errorf("groups = %v", got)
		}
	})
}

func TestProbeDetectsPQHelloBreakage(t *testing.T) {
	root := tlstest.NewCA(t, "Root", "p384", nil)
	leaf, key := tlstest.NewLeaf(t, root, time.Now().Add(365*24*time.Hour))
	backend := tlstest.StartTLS(t, []*x509.Certificate{leaf}, key, nil)
	front := tlstest.StartBrokenMiddlebox(t, backend, 1000)

	r := Probe(context.Background(), mustTarget(t, front), Options{Timeout: 3 * time.Second, Roots: tlstest.Pool(root.Cert)})
	if r.Error != "" {
		t.Fatalf("classical path should work: %s", r.Error)
	}
	if !r.PQC.PQHelloBreaks {
		t.Fatalf("PQ ClientHello breakage not detected: %+v", r.PQC)
	}
	if r.PQC.HybridSupported {
		t.Errorf("hybrid should not be reachable through the middlebox")
	}
	if !(Gate{PQCHybrid: true}).NonCompliant(r) {
		t.Errorf("gate should flag PQ hello breakage")
	}
}

func TestProbeUnreachable(t *testing.T) {
	refuse := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("connection refused") }
	r := Probe(context.Background(), Target{Host: "example.invalid", Port: "443"}, Options{Timeout: time.Second, Dial: refuse})
	if r.Error == "" || r.TLS != nil || r.Mar2027 != nil {
		t.Fatalf("result = %+v", r)
	}
	if code := (Gate{Mar2027: true, PQCHybrid: true}).ExitCode([]Result{r}); code != ExitError {
		t.Errorf("exit = %d", code)
	}
}

func TestEvaluateMar2027AlternatePathWarns(t *testing.T) {
	now := time.Now()
	root := tlstest.NewCA(t, "Root", "p384", nil)
	inter := tlstest.NewCA(t, "Inter", "p384", &root)
	stray := tlstest.NewCA(t, "Stray P-256 CA", "p256", nil)
	leaf, _ := tlstest.NewLeaf(t, inter, now.Add(365*24*time.Hour))

	served := []*x509.Certificate{leaf, inter.Cert, stray.Cert}
	verified := [][]*x509.Certificate{{leaf, inter.Cert, root.Cert}}
	m := evaluateMar2027(served, verified, nil, now.Add(90*24*time.Hour), now)
	if m.Status != StatusWarn || len(m.P256CAs) != 1 {
		t.Fatalf("status=%s p256=%d", m.Status, len(m.P256CAs))
	}
}

func TestGateExitCode(t *testing.T) {
	pass := Result{Target: "a", Mar2027: &Mar2027{Status: StatusPass}, PQC: &PQC{HybridSupported: true}}
	warn := Result{Target: "b", Mar2027: &Mar2027{Status: StatusWarn}, PQC: &PQC{HybridSupported: true}}
	fail := Result{Target: "c", Mar2027: &Mar2027{Status: StatusFail}, PQC: &PQC{HybridSupported: true}}
	noPQ := Result{Target: "d", Mar2027: &Mar2027{Status: StatusPass}, PQC: &PQC{}}
	errR := Result{Target: "e", Error: "timeout"}

	tests := []struct {
		name string
		g    Gate
		in   []Result
		want int
	}{
		{"all pass", Gate{Mar2027: true, PQCHybrid: true}, []Result{pass}, ExitOK},
		{"warn is ok by default", Gate{Mar2027: true}, []Result{warn}, ExitOK},
		{"warn fails when strict", Gate{Mar2027: true, StrictWarn: true}, []Result{warn}, ExitNonCompliant},
		{"fail", Gate{Mar2027: true}, []Result{pass, fail}, ExitNonCompliant},
		{"fail ignored when check off", Gate{PQCHybrid: true}, []Result{fail}, ExitOK},
		{"no hybrid", Gate{PQCHybrid: true}, []Result{noPQ}, ExitNonCompliant},
		{"error only", Gate{Mar2027: true}, []Result{pass, errR}, ExitError},
		{"non-compliant beats error", Gate{Mar2027: true}, []Result{errR, fail}, ExitNonCompliant},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.g.ExitCode(tc.in); got != tc.want {
				t.Errorf("got %d, want %d", got, tc.want)
			}
		})
	}
}

func TestRenewalCutoffFor90DayCert(t *testing.T) {
	deadline := time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	root := tlstest.NewCA(t, "Root", "p384", nil)
	inter := tlstest.NewCA(t, "P256 Inter", "p256", &root)
	leaf, _ := tlstest.NewLeaf(t, inter, deadline.Add(-30*24*time.Hour))
	// Rewrite validity to an exact 90-day lifetime for a deterministic cutoff.
	leaf.NotBefore = leaf.NotAfter.Add(-90 * 24 * time.Hour)

	m := evaluateMar2027([]*x509.Certificate{leaf, inter.Cert}, [][]*x509.Certificate{{leaf, inter.Cert, root.Cert}}, nil, deadline, now)
	if m.Status != StatusWarn || m.RenewalCutoff == nil {
		t.Fatalf("status=%s cutoff=%v", m.Status, m.RenewalCutoff)
	}
	if got := m.RenewalCutoff.Format("2006-01-02"); got != "2026-12-15" {
		t.Errorf("renewal cutoff = %s, want 2026-12-15", got)
	}
	if !strings.Contains(strings.Join(m.Reasons, " "), "90-day renewal issued by this CA on or after 2026-12-15") {
		t.Errorf("reasons = %v", m.Reasons)
	}
	if m.Recommendation != ReplacementAdvice {
		t.Errorf("recommendation = %q", m.Recommendation)
	}
}
