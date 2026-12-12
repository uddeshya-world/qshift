package probe

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/uddeshya-world/qshift/internal/testutil/tlstest"
	"github.com/uddeshya-world/qshift/internal/truststore"
)

func anchorKey(c *x509.Certificate) string {
	s := sha256.Sum256(c.Raw)
	return hex.EncodeToString(s[:])
}

func TestChromeTermLimit(t *testing.T) {
	now := time.Now().UTC()
	deadline := now.Add(90 * 24 * time.Hour)
	tests := []struct {
		name       string
		sctAt      time.Time // zero = no SCT (falls back to notBefore)
		limit      time.Time
		leafExpiry time.Time
		want       Mar2027Status
		distrusted bool
		reason     string
	}{
		{"logged after limit: distrusted now", now.Add(-24 * time.Hour), now.Add(-30 * 24 * time.Hour), now.Add(30 * 24 * time.Hour), StatusFail, true, "already distrusts"},
		{"no SCT, notBefore after limit", time.Time{}, now.Add(-30 * 24 * time.Hour), now.Add(30 * 24 * time.Hour), StatusFail, true, "used the certificate's notBefore"},
		{"logged before limit, renewal after it", now.Add(-24 * time.Hour), now.Add(10 * 24 * time.Hour), now.Add(60 * 24 * time.Hour), StatusWarn, false, "renewal must come from a different root"},
		{"limit after expiry: informational only", now.Add(-24 * time.Hour), now.Add(400 * 24 * time.Hour), now.Add(60 * 24 * time.Hour), StatusPass, false, "plan renewals"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := tlstest.NewCA(t, "Limited Root", "p384", nil)
			inter := tlstest.NewCA(t, "Clean Intermediate", "p384", &root)
			var leaf *x509.Certificate
			if tc.sctAt.IsZero() {
				leaf, _ = tlstest.NewLeaf(t, inter, tc.leafExpiry)
			} else {
				leaf, _ = tlstest.NewLeafWithSCT(t, inter, tc.leafExpiry, tc.sctAt)
			}
			o := Options{
				Roots: tlstest.Pool(root.Cert), Deadline: deadline, Now: func() time.Time { return now },
				AnchorLimits: map[string]truststore.Constraint{anchorKey(root.Cert): {SCTNotAfter: tc.limit, MinChromeVersion: "153.0.8010.0"}},
			}.withDefaults()
			target, _ := ParseTarget("localhost")
			_, m := o.analyzeChain(target, []*x509.Certificate{leaf, inter.Cert}, nil)
			if m.Status != tc.want {
				t.Fatalf("status = %s, want %s; reasons %v", m.Status, tc.want, m.Reasons)
			}
			if m.ChromeTermLimit == nil || m.ChromeTermLimit.DistrustedNow != tc.distrusted {
				t.Fatalf("term limit = %+v, want distrusted=%v", m.ChromeTermLimit, tc.distrusted)
			}
			if !strings.Contains(strings.Join(m.Reasons, " | "), tc.reason) {
				t.Errorf("reasons %v lack %q", m.Reasons, tc.reason)
			}
		})
	}
}

// A constrained anchor must not hide the P-256 verdict, and an unconstrained
// anchor must leave the verdict untouched.
func TestTermLimitDoesNotMaskP256(t *testing.T) {
	now := time.Now().UTC()
	root := tlstest.NewCA(t, "Root", "p384", nil)
	inter := tlstest.NewCA(t, "P256 Inter", "p256", &root)
	leaf, key := tlstest.NewLeafWithSCT(t, inter, now.Add(200*24*time.Hour), now.Add(-time.Hour))
	addr := tlstest.StartTLS(t, []*x509.Certificate{leaf, inter.Cert}, key, nil)
	for _, limits := range []map[string]truststore.Constraint{
		nil,
		{anchorKey(root.Cert): {SCTNotAfter: now.Add(500 * 24 * time.Hour)}},
	} {
		r := Probe(context.Background(), mustTarget(t, addr), Options{
			Timeout: 3 * time.Second, Roots: tlstest.Pool(root.Cert), Deadline: now.Add(90 * 24 * time.Hour),
			Now: func() time.Time { return now }, AnchorLimits: limits,
		})
		if r.Mar2027 == nil || r.Mar2027.Status != StatusFail {
			t.Fatalf("limits=%v: got %+v, want FAIL", limits != nil, r.Mar2027)
		}
		if (r.Mar2027.ChromeTermLimit != nil) != (limits != nil) {
			t.Errorf("limits=%v: chromeTermLimit = %+v", limits != nil, r.Mar2027.ChromeTermLimit)
		}
	}
}

func TestEarliestSCTPrefersEarliest(t *testing.T) {
	root := tlstest.NewCA(t, "R", "p384", nil)
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	leaf, _ := tlstest.NewLeafWithSCT(t, root, time.Now().Add(time.Hour), at)
	got, src := earliestSCT(leaf, nil)
	if !got.Equal(at) || src != "embedded-sct" {
		t.Fatalf("earliestSCT = %v %s, want %v embedded-sct", got, src, at)
	}
	if _, err := sctTimestamp([]byte{1, 2}); err == nil {
		t.Error("malformed SCT accepted")
	}
	if _, err := sctList([]byte{0, 9, 0}); err == nil {
		t.Error("bad list length accepted")
	}
}

// The github.com shape: the server sends a cross-certificate to a root that is
// past its term limit, but the cross-signed root is itself in the store, so
// Chrome builds the clean path and the verdict must not change.
func TestTermLimitCutCrossSignKeepsVerdict(t *testing.T) {
	now := time.Now().UTC()
	old := tlstest.NewCA(t, "Old Root", "p384", nil)
	newRoot := tlstest.NewCA(t, "New Root", "p384", nil)
	tmpl := *newRoot.Cert
	tmpl.SerialNumber = big.NewInt(9001)
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, old.Cert, newRoot.Key.Public(), old.Key)
	if err != nil {
		t.Fatal(err)
	}
	cross, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	inter := tlstest.NewCA(t, "Inter", "p384", &newRoot)
	leaf, _ := tlstest.NewLeafWithSCT(t, inter, now.Add(60*24*time.Hour), now.Add(-time.Hour))
	o := Options{
		Roots: tlstest.Pool(old.Cert, newRoot.Cert), Deadline: now.Add(90 * 24 * time.Hour), Now: func() time.Time { return now },
		AnchorLimits: map[string]truststore.Constraint{anchorKey(old.Cert): {SCTNotAfter: now.Add(-30 * 24 * time.Hour)}},
	}.withDefaults()
	target, _ := ParseTarget("localhost")
	c, m := o.analyzeChain(target, []*x509.Certificate{leaf, inter.Cert, cross}, nil)
	if len(c.VerifiedPaths) != 2 {
		t.Fatalf("want 2 verified paths (clean + via cross-cert), got %d", len(c.VerifiedPaths))
	}
	if m.Status != StatusPass || m.ChromeTermLimit == nil || m.ChromeTermLimit.DistrustedNow {
		t.Fatalf("got %s %+v; reasons %v", m.Status, m.ChromeTermLimit, m.Reasons)
	}
	if !strings.Contains(strings.Join(m.Reasons, " | "), "Chrome ignores it") {
		t.Errorf("reasons %v", m.Reasons)
	}
}
