package truststore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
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
