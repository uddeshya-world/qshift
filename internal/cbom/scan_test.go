package cbom

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uddeshya-world/qshift/internal/discovery/files"
	"github.com/uddeshya-world/qshift/internal/testutil/tlstest"
)

func scanFixture(t *testing.T) files.Report {
	t.Helper()
	dir := t.TempDir()
	put := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	enc := func(typ string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}) }

	root := tlstest.NewCA(t, "P256 Root", "p256", nil)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	edDER, _ := x509.MarshalPKCS8PrivateKey(edKey)
	rsaDER, _ := x509.MarshalPKCS8PrivateKey(rsaKey)
	ecPub, _ := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	rsaPub, _ := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)

	put("a-root.pem", enc("CERTIFICATE", root.Cert.Raw))
	put("b-root-copy.crt", root.Cert.Raw) // same cert again, DER: two occurrences
	put("c-rsa.pem", enc("PRIVATE KEY", rsaDER))
	put("d-rsa.pub", enc("PUBLIC KEY", rsaPub)) // same key as c-rsa, public half
	put("e-ed.pem", enc("PRIVATE KEY", edDER))
	put("f-ec.pub", enc("PUBLIC KEY", ecPub))
	put("g-enc.pem", enc("ENCRYPTED PRIVATE KEY", []byte("opaque")))
	put("h-store.jks", []byte{0xFE, 0xED, 0xFE, 0xED, 0, 0, 0, 2})
	put("i-csr.pem", enc("CERTIFICATE REQUEST", []byte("csr")))

	rep, err := files.Scan(context.Background(), "test", []string{dir})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestFromScanIsSchemaValid(t *testing.T) {
	rep := scanFixture(t)
	at := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	b := FromScan(rep, at)
	doc := render(t, b)
	validate(t, schema(t), doc)
	checkRefs(t, b)

	if !bytes.Equal(doc, render(t, FromScan(rep, at))) {
		t.Error("FromScan is not deterministic")
	}

	var certs, priv, pub int
	for _, c := range b.Components {
		cp := c.CryptoProperties
		switch {
		case cp.AssetType == "certificate":
			certs++
			if c.Evidence == nil || len(c.Evidence.Occurrences) != 2 {
				t.Errorf("certificate occurrences = %+v, want 2", c.Evidence)
			} else if o := c.Evidence.Occurrences[0]; o.Line != 1 || !strings.HasSuffix(o.Location, "a-root.pem") {
				t.Errorf("first occurrence = %+v", o)
			}
		case cp.RelatedCryptoMaterialProperties != nil && cp.RelatedCryptoMaterialProperties.Type == "private-key":
			priv++
			if c.Evidence == nil {
				t.Errorf("%s has no location", c.BOMRef)
			}
		case cp.RelatedCryptoMaterialProperties != nil && cp.RelatedCryptoMaterialProperties.Type == "public-key":
			pub++
		}
	}
	// 1 cert; private: rsa, ed25519, encrypted; public: cert key, rsa pub, ec pub (+ none merged wrongly).
	if certs != 1 || priv != 3 || pub != 3 {
		t.Errorf("certs=%d priv=%d pub=%d", certs, priv, pub)
	}
	props := map[string]string{}
	for _, p := range b.Metadata.Properties {
		props[p.Name] = p.Value
	}
	if props["qshift:summary:omitted-from-cbom"] != "2" || props["qshift:source"] != "scan" {
		t.Errorf("metadata = %v", props)
	}
	js := string(doc)
	for _, banned := range []string{"jks", "CERTIFICATE REQUEST", "opaque"} {
		if strings.Contains(js, banned) {
			t.Errorf("CBOM contains omitted material %q", banned)
		}
	}
}
