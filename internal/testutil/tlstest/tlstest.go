// Package tlstest provides a local PKI, TLS servers and a broken middlebox for
// tests. Everything listens on 127.0.0.1 only.
package tlstest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"
)

// GenKey returns a key of kind p256, p384 or rsa2048.
func GenKey(t testing.TB, kind string) crypto.Signer {
	t.Helper()
	var (
		k   crypto.Signer
		err error
	)
	switch kind {
	case "p256":
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "p384":
		k, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "rsa2048":
		k, err = rsa.GenerateKey(rand.Reader, 2048)
	default:
		t.Fatalf("unknown key kind %q", kind)
	}
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var (
	serialMu sync.Mutex
	serial   int64
)

func issue(t testing.TB, tmpl *x509.Certificate, key crypto.Signer, parent *x509.Certificate, parentKey crypto.Signer) *x509.Certificate {
	t.Helper()
	serialMu.Lock()
	serial++
	tmpl.SerialNumber = big.NewInt(serial)
	serialMu.Unlock()
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// CA is a certificate authority usable as an issuer.
type CA struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

// NewCA creates a CA of the given key kind, self-signed when parent is nil.
func NewCA(t testing.TB, cn, kind string, parent *CA) CA {
	t.Helper()
	key := GenKey(t, kind)
	tmpl := &x509.Certificate{
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(5 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	var pc *x509.Certificate
	var pk crypto.Signer
	if parent != nil {
		pc, pk = parent.Cert, parent.Key
	}
	return CA{Cert: issue(t, tmpl, key, pc, pk), Key: key}
}

// NewLeaf issues a P-256 server certificate for localhost and 127.0.0.1.
func NewLeaf(t testing.TB, issuer CA, notAfter time.Time) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key := GenKey(t, "p256") // leaf P-256 keys are NOT affected by the Chrome rule
	tmpl := &x509.Certificate{
		Subject:     pkix.Name{CommonName: "localhost"},
		DNSNames:    []string{"localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:   time.Now().Add(-time.Hour),
		NotAfter:    notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	return issue(t, tmpl, key, issuer.Cert, issuer.Key), key
}

// NewLeafWithSCT issues a leaf like NewLeaf carrying one embedded SCT with
// the given timestamp (RFC 6962; the signature bytes are not valid, which is
// fine because qshift reads only the timestamp).
func NewLeafWithSCT(t testing.TB, issuer CA, notAfter, sctAt time.Time) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	sct := []byte{0}                       // version v1
	sct = append(sct, make([]byte, 32)...) // log id
	sct = binary.BigEndian.AppendUint64(sct, uint64(sctAt.UnixMilli()))
	sct = append(sct, 0, 0)          // no extensions
	sct = append(sct, 4, 3, 0, 1, 0) // ecdsa-sha256, 1-byte signature
	item := binary.BigEndian.AppendUint16(nil, uint16(len(sct)))
	item = append(item, sct...)
	list := binary.BigEndian.AppendUint16(nil, uint16(len(item)))
	list = append(list, item...)
	val, err := asn1.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	key := GenKey(t, "p256")
	tmpl := &x509.Certificate{
		Subject:         pkix.Name{CommonName: "localhost"},
		DNSNames:        []string{"localhost"},
		IPAddresses:     []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        notAfter,
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}, Value: val}},
	}
	return issue(t, tmpl, key, issuer.Cert, issuer.Key), key
}

// Pool builds a CertPool.
func Pool(cs ...*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range cs {
		p.AddCert(c)
	}
	return p
}

// StartTLS serves chain (leaf first) on 127.0.0.1 and accepts only curves
// (nil = Go default, which includes hybrid PQC groups).
func StartTLS(t testing.TB, chain []*x509.Certificate, key crypto.Signer, curves []tls.CurveID) string {
	t.Helper()
	cert := tls.Certificate{PrivateKey: key, Leaf: chain[0]}
	for _, c := range chain {
		cert.Certificate = append(cert.Certificate, c.Raw)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: curves,
		MinVersion:       tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_ = c.(*tls.Conn).Handshake()
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	return ln.Addr().String()
}

// StartBrokenMiddlebox forwards to backend but drops any connection whose
// first TLS record is larger than maxRecord: the behaviour of middleboxes
// that assume a ClientHello fits in one TCP segment.
func StartBrokenMiddlebox(t testing.TB, backend string, maxRecord int) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				hdr := make([]byte, 5)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				if int(hdr[3])<<8|int(hdr[4]) > maxRecord {
					return // silent drop
				}
				b, err := net.Dial("tcp", backend)
				if err != nil {
					return
				}
				defer b.Close()
				if _, err := b.Write(hdr); err != nil {
					return
				}
				go func() { _, _ = io.Copy(b, c) }()
				_, _ = io.Copy(c, b)
			}()
		}
	}()
	return ln.Addr().String()
}
