// Command samplelab builds the sample scorecard for the landing page from real
// qshift output. It creates a throwaway PKI, serves it on 127.0.0.1 under
// *.lab.localhost names, runs `qshift audit-2027 --roots` against it and
// writes the HTML scorecard. No real company or public endpoint is involved.
//
//	go run ./tools/samplelab -qshift bin/qshift -out site/sample-scorecard.html
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/uddeshya-world/qshift/internal/deadlines"
)

type ca struct {
	cert *x509.Certificate
	key  crypto.Signer
}

var serial int64

func genKey(kind string) crypto.Signer {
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
	case "rsa3072":
		k, err = rsa.GenerateKey(rand.Reader, 3072)
	default:
		err = fmt.Errorf("unknown key kind %q", kind)
	}
	if err != nil {
		log.Fatal(err)
	}
	return k
}

func issue(tmpl *x509.Certificate, key crypto.Signer, parent *ca) *x509.Certificate {
	serial++
	tmpl.SerialNumber = big.NewInt(serial)
	pc, pk := tmpl, key
	if parent != nil {
		pc, pk = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, pc, key.Public(), pk)
	if err != nil {
		log.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		log.Fatal(err)
	}
	return c
}

func newCA(cn, kind string, parent *ca, now time.Time) *ca {
	key := genKey(kind)
	tmpl := &x509.Certificate{
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"qshift sample lab"}},
		NotBefore:             now.Add(-30 * 24 * time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	return &ca{cert: issue(tmpl, key, parent), key: key}
}

func newLeaf(host, kind string, issuer *ca, notBefore, notAfter time.Time) (*x509.Certificate, crypto.Signer) {
	key := genKey(kind)
	tmpl := &x509.Certificate{
		Subject:     pkix.Name{CommonName: host},
		DNSNames:    []string{host},
		NotBefore:   notBefore,
		NotAfter:    notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if _, ok := key.(*rsa.PrivateKey); ok {
		tmpl.KeyUsage |= x509.KeyUsageKeyEncipherment
	}
	return issue(tmpl, key, issuer), key
}

// site is one sample endpoint: its chain (leaf first, root not served) and
// the key-exchange groups its server accepts (nil = Go default, with hybrids).
type site struct {
	host   string
	chain  []*x509.Certificate
	key    crypto.Signer
	curves []tls.CurveID
	broken bool // behind a middlebox that drops a ClientHello split across segments
}

func serve(listen string, sites []site) (string, error) {
	configs := map[string]*tls.Config{}
	for _, s := range sites {
		cert := tls.Certificate{PrivateKey: s.key, Leaf: s.chain[0]}
		for _, c := range s.chain {
			cert.Certificate = append(cert.Certificate, c.Raw)
		}
		configs[s.host] = &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: s.curves, MinVersion: tls.VersionTLS12}
	}
	ln, err := tls.Listen("tcp", listen, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			if c, ok := configs[h.ServerName]; ok {
				return c, nil
			}
			return nil, errors.New("unknown server name")
		},
	})
	if err != nil {
		return "", err
	}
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
	return ln.Addr().String(), nil
}

// brokenMiddlebox forwards to backend but drops a connection whose first TLS
// record is larger than maxRecord, as middleboxes do that read only the first
// TCP segment of a large post-quantum ClientHello.
func brokenMiddlebox(listen, backend string, maxRecord int) (string, error) {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return "", err
	}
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
					return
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
	return ln.Addr().String(), nil
}

func port(addr string) string {
	_, p, _ := net.SplitHostPort(addr)
	return p
}

func main() {
	qshift := flag.String("qshift", "bin/qshift", "qshift binary to run")
	out := flag.String("out", "site/sample-scorecard.html", "HTML scorecard to write")
	listen := flag.String("listen", "127.0.0.1:8443", "address for the lab TLS server")
	mboxListen := flag.String("middlebox", "127.0.0.1:9443", "address for the broken middlebox")
	flag.Parse()
	for _, a := range []string{*listen, *mboxListen} {
		if h, _, err := net.SplitHostPort(a); err != nil || !net.ParseIP(h).IsLoopback() {
			log.Fatalf("%s: the lab listens on loopback only", a)
		}
	}

	now := time.Now().UTC().Truncate(time.Hour)
	cutoff := deadlines.ChromeP256CADistrust.At
	if !now.Before(cutoff.Add(-30 * 24 * time.Hour)) {
		log.Fatalf("the sample tells a story about the %s cutoff; it no longer applies", cutoff.Format("2006-01-02"))
	}

	p256Root := newCA("Lab P-256 Root", "p256", nil, now)
	p256Int := newCA("Lab P-256 Issuing CA", "p256", p256Root, now)
	p384Root := newCA("Lab P-384 Root", "p384", nil, now)
	p384Int := newCA("Lab P-384 Issuing CA", "p384", p384Root, now)
	rsaRoot := newCA("Lab RSA-3072 Root", "rsa3072", nil, now)
	rsaInt := newCA("Lab RSA-3072 Issuing CA", "rsa3072", rsaRoot, now)
	strayRoot := newCA("Unlisted Private Root", "p384", nil, now)

	year := now.Add(-time.Hour).AddDate(1, 0, 0)
	// A 90-day certificate that expires three weeks before the cutoff.
	shortEnd := cutoff.Add(-21 * 24 * time.Hour)
	shortStart := shortEnd.Add(-90 * 24 * time.Hour)
	if shortStart.After(now) {
		shortStart = now.Add(-time.Hour)
	}

	mk := func(host, kind string, issuer *ca, nb, na time.Time, curves []tls.CurveID, broken bool) site {
		leaf, key := newLeaf(host, kind, issuer, nb, na)
		return site{host: host, chain: []*x509.Certificate{leaf, issuer.cert}, key: key, curves: curves, broken: broken}
	}
	classical := []tls.CurveID{tls.X25519, tls.CurveP256}
	sites := []site{
		mk("checkout.lab.localhost", "p256", p256Int, now.Add(-time.Hour), year, nil, false),
		mk("login.lab.localhost", "p256", p256Int, shortStart, shortEnd, nil, false),
		mk("www.lab.localhost", "p256", p384Int, now.Add(-time.Hour), year, nil, false),
		mk("api.lab.localhost", "rsa2048", rsaInt, now.Add(-time.Hour), year, classical, false),
		mk("edge.lab.localhost", "p256", p384Int, now.Add(-time.Hour), year, nil, true),
		mk("intranet.lab.localhost", "p256", strayRoot, now.Add(-time.Hour), year, nil, false),
	}

	addr, err := serve(*listen, sites)
	if err != nil {
		log.Fatal(err)
	}
	mbox, err := brokenMiddlebox(*mboxListen, addr, 1200)
	if err != nil {
		log.Fatal(err)
	}

	dir, err := os.MkdirTemp("", "samplelab-")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)

	var roots []byte
	for _, r := range []*ca{p256Root, p384Root, rsaRoot} {
		roots = append(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.cert.Raw})...)
	}
	var targets []string
	for _, s := range sites {
		p := port(addr)
		if s.broken {
			p = port(mbox)
		}
		targets = append(targets, s.host+":"+p)
	}
	rootsFile := filepath.Join(dir, "roots.pem")
	domainsFile := filepath.Join(dir, "domains.txt")
	if err := os.WriteFile(rootsFile, roots, 0o600); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(domainsFile, []byte(strings.Join(targets, "\n")+"\n"), 0o600); err != nil {
		log.Fatal(err)
	}

	cmd := exec.Command(*qshift, "audit-2027", "--domains", domainsFile, "--roots", rootsFile, "--timeout", "5s", "-q", "-o", *out)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	err = cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee) && ee.ExitCode() == 2: // FAIL in the sample is expected
	default:
		log.Fatalf("qshift: %v", err)
	}
	fmt.Fprintf(os.Stderr, "wrote %s (%d endpoints)\n", *out, len(targets))
}
