package probe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"reflect"
	"testing"
	"time"
)

func TestDescribeCertDNSNames(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(dns ...string) *x509.Certificate {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, DNSNames: dns,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if got, want := DescribeCert(mk("B.example.com", "*.A.example.com", "b.example.com")).DNSNames, []string{"*.a.example.com", "b.example.com"}; !reflect.DeepEqual(got, want) {
		t.Errorf("DNSNames = %v, want %v (lower-cased, sorted, unique)", got, want)
	}
	if got := DescribeCert(mk()).DNSNames; got != nil {
		t.Errorf("no SANs: DNSNames = %v, want nil (omitted from JSON)", got)
	}
}
