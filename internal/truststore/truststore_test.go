package truststore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"testing"
)

func TestChromeStore(t *testing.T) {
	pool, info, err := Chrome()
	if err != nil {
		t.Fatal(err)
	}
	if info.Version == 0 || info.Fetched == "" {
		t.Fatalf("header not parsed: %+v", info)
	}
	var n, p256 int
	for rest := ChromePEM(); ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if !c.IsCA {
			t.Errorf("non-CA certificate in store: %s", c.Subject)
		}
		if k, ok := c.PublicKey.(*ecdsa.PublicKey); ok && k.Curve == elliptic.P256() {
			p256++
		}
		n++
	}
	if n != info.Anchors || n < 50 {
		t.Fatalf("parsed %d anchors, header says %d", n, info.Anchors)
	}
	if pool == nil {
		t.Fatal("nil pool")
	}
	// Chrome's 2026-12-03 announcement counts 3 P-256 roots in the store.
	t.Logf("%s: %d P-256 roots", info, p256)
}

func TestChromeConstraints(t *testing.T) {
	cs, err := ChromeConstraints()
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) == 0 {
		t.Fatal("no constraints")
	}
	// Every constrained anchor must be in the store.
	have := map[string]bool{}
	for rest := ChromePEM(); ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		sum := sha256.Sum256(b.Bytes)
		have[hex.EncodeToString(sum[:])] = true
	}
	for sha, c := range cs {
		if !have[sha] {
			t.Errorf("constraint for anchor %s not in store", sha)
		}
		if c.SCTNotAfter.Year() < 2020 || c.MinChromeVersion == "" {
			t.Errorf("implausible constraint %s: %+v", sha, c)
		}
	}
}
