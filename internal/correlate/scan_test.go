package correlate

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/uddeshya-world/qshift/internal/discovery/files"
)

func selfSigned(t *testing.T, dns ...string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: dns[0]}, DNSNames: dns,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// TestScanToCorrelateRoundTrip scans real files (Ingress + TLS Secret, nginx,
// Terraform ACM), round-trips the scan through its JSON, and correlates it.
func TestScanToCorrelateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	put := func(name, body string) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	crt := base64.StdEncoding.EncodeToString(selfSigned(t, "shop.example.com"))
	put("k8s/ingress.yaml", `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  namespace: prod
  annotations:
    alb.ingress.kubernetes.io/ssl-policy: ELBSecurityPolicy-2016-08
spec:
  tls:
    - hosts: [shop.example.com]
      secretName: shop-tls
  rules:
    - host: shop.example.com
`)
	put("k8s/secret.yaml", fmt.Sprintf("apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\nmetadata:\n  name: shop-tls\n  namespace: prod\ndata:\n  tls.crt: %s\n", crt))
	put("nginx/site.conf", "http {\n    server {\n        server_name api.example.com;\n        ssl_protocols TLSv1.2;\n    }\n}\n")
	put("tf/main.tf", "resource \"aws_acm_certificate\" \"w\" {\n  domain_name = \"acm.example.com\"\n  key_algorithm = \"RSA_2048\"\n}\n")

	sr, err := files.Scan(context.Background(), "test", []string{dir})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := sr.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	sr, err = ParseScan(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}

	pr := probeRep(endpoint("shop.example.com", "443"), endpoint("api.example.com", "443"), endpoint("acm.example.com", "443"))
	rep := Correlate(pr, sr)
	by := map[string]Endpoint{}
	for _, e := range rep.Endpoints {
		by[e.Host] = e
	}
	hasRule := func(e Endpoint, suffix, rule string) bool {
		for _, c := range e.Correlations {
			if filepath.Base(c.Path) == suffix && len(c.Rules) == 1 && c.Rules[0] == rule && c.Confidence == ConfMedium {
				return true
			}
		}
		return false
	}
	shop := by["shop.example.com"]
	var secretCert, ingress bool
	for _, c := range shop.Correlations {
		if filepath.Base(c.Path) == "secret.yaml" && c.Kind == files.KindCertificate && c.Match == MatchHostname {
			secretCert = true // via the Ingress's secretName, and also its own DNS SAN
		}
		if filepath.Base(c.Path) == "ingress.yaml" && c.Kind == KindHostnames {
			ingress = true
		}
	}
	if !secretCert || !ingress {
		t.Errorf("shop: ingress=%v secretCert=%v\n%+v", ingress, secretCert, shop.Correlations)
	}
	var ingressRule bool
	for _, c := range shop.Correlations {
		if filepath.Base(c.Path) == "ingress.yaml" && c.Kind == files.KindTLSConfig && c.Confidence == ConfMedium {
			ingressRule = true
		}
	}
	if !ingressRule {
		t.Errorf("shop: the Ingress's own TLS findings were not associated: %+v", shop.Correlations)
	}
	if !hasRule(by["api.example.com"], "site.conf", "TLSCONF-TLS13-DISABLED") {
		t.Errorf("api: nginx finding not associated: %+v", by["api.example.com"].Correlations)
	}
	acm := by["acm.example.com"]
	if len(acm.Correlations) < 2 {
		t.Errorf("acm: want the ACM names and its finding: %+v", acm.Correlations)
	}
	if rep.Summary.EndpointsHigh != 0 || rep.Summary.EndpointsNoMatch != 0 {
		t.Errorf("summary = %+v", rep.Summary)
	}
}
