//go:build interop

// Interop tests against a real OpenSSL 3.5 s_server in a container.
// Run with `make interop` (needs Docker or Podman). Every engine call has a
// timeout so a stuck daemon fails the test instead of hanging it.
package probe

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uddeshya-world/qshift/internal/testutil/tlstest"
)

const interopImage = "qshift-openssl35:test"

func engine(t *testing.T) string {
	t.Helper()
	for _, e := range []string{"docker", "podman"} {
		if p, err := exec.LookPath(e); err == nil {
			return p
		}
	}
	t.Skip("no container engine")
	return ""
}

func sh(t *testing.T, timeout time.Duration, name string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", filepath.Base(name), strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
}

// startOpenSSL serves a P-384 root → P-256 intermediate → leaf chain with
// `openssl s_server` and the given extra flags; returns host:port.
func startOpenSSL(t *testing.T, eng string, root tlstest.CA, extra ...string) string {
	t.Helper()
	inter := tlstest.NewCA(t, "Interop P256 Intermediate", "p256", &root)
	leaf, key := tlstest.NewLeaf(t, inter, time.Now().Add(400*24*time.Hour))
	dir := t.TempDir()
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, filepath.Join(dir, "leaf.pem"), "CERTIFICATE", leaf.Raw)
	writePEM(t, filepath.Join(dir, "leaf.key"), "PRIVATE KEY", keyDER) // throwaway test key
	writePEM(t, filepath.Join(dir, "inter.pem"), "CERTIFICATE", inter.Cert.Raw)

	args := []string{"run", "-d", "--rm", "-p", "127.0.0.1::4433", "-v", dir + ":/c:ro", interopImage,
		"s_server", "-accept", "4433", "-www", "-cert", "/c/leaf.pem", "-key", "/c/leaf.key", "-cert_chain", "/c/inter.pem"}
	id := sh(t, 60*time.Second, eng, append(args, extra...)...)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = exec.CommandContext(ctx, eng, "rm", "-f", id).Run()
	})
	addr := sh(t, 30*time.Second, eng, "port", id, "4433/tcp")
	addr = strings.Split(addr, "\n")[0]
	deadline := time.Now().Add(20 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			_ = c.Close()
			time.Sleep(300 * time.Millisecond) // s_server accepts before it is ready to read
			return addr
		}
		if time.Now().After(deadline) {
			t.Fatalf("openssl s_server not reachable at %s: %v", addr, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func TestInteropOpenSSL35(t *testing.T) {
	eng := engine(t)
	harness := filepath.Join("..", "..", "..", "harness")
	sh(t, 5*time.Minute, eng, "build", "-q", "-t", interopImage, "-f", filepath.Join(harness, "Dockerfile.openssl35"), harness)
	t.Logf("server: %s", sh(t, 60*time.Second, eng, "run", "--rm", interopImage, "version"))

	root := tlstest.NewCA(t, "Interop Root", "p384", nil)
	tests := []struct {
		name       string
		flags      []string
		version    string
		negotiated string
		supported  map[string]bool
	}{
		{"openssl defaults", nil, "TLS 1.3", "X25519MLKEM768",
			map[string]bool{"X25519MLKEM768": true}},
		{"all hybrids enabled", []string{"-groups", "SecP384r1MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768:X25519"}, "TLS 1.3", "",
			map[string]bool{"X25519MLKEM768": true, "SecP256r1MLKEM768": true, "SecP384r1MLKEM1024": true}},
		{"classical groups only", []string{"-groups", "X25519:secp256r1"}, "TLS 1.3", "X25519",
			map[string]bool{}},
		{"TLS 1.2 only", []string{"-no_tls1_3"}, "TLS 1.2", "",
			map[string]bool{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr := startOpenSSL(t, eng, root, tc.flags...)
			tg, err := ParseTarget(addr)
			if err != nil {
				t.Fatal(err)
			}
			r := Probe(context.Background(), tg, Options{Timeout: 5 * time.Second, Roots: tlstest.Pool(root.Cert)})
			if r.Error != "" {
				t.Fatalf("probe: %s", r.Error)
			}
			if r.TLS.Version != tc.version {
				t.Errorf("version = %s, want %s", r.TLS.Version, tc.version)
			}
			if tc.negotiated != "" && r.TLS.NegotiatedGroup != tc.negotiated {
				t.Errorf("negotiated = %s, want %s", r.TLS.NegotiatedGroup, tc.negotiated)
			}
			for _, g := range r.PQC.Groups {
				if g.Supported != tc.supported[g.Group] {
					t.Errorf("%s supported = %v, want %v (%s)", g.Group, g.Supported, tc.supported[g.Group], g.Error)
				}
			}
			if r.PQC.PQHelloBreaks {
				t.Errorf("OpenSSL 3.5 should not break on the PQ ClientHello: %s", r.PQC.PQHelloError)
			}
			if !r.Chain.Verified || r.Mar2027.Status != StatusFail {
				t.Errorf("chain verified=%v status=%s (P-256 intermediate, leaf outlives cutoff)", r.Chain.Verified, r.Mar2027.Status)
			}
			t.Logf("%s: %s %s hello=%dB groups=%v", tc.name, r.TLS.Version, r.TLS.NegotiatedGroup, r.TLS.ClientHelloBytes, r.PQC.Groups)
		})
	}
}
