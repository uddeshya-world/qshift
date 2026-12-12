package files

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uddeshya-world/qshift/internal/testutil/tlstest"
)

func pemOf(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func write(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func scan(t *testing.T, roots ...string) Report {
	t.Helper()
	rep, err := Scan(context.Background(), "test", roots)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// sshString is the SSH wire-format string encoding.
func sshString(b []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
}

// opensshKey hand-builds an openssh-key-v1 container around a public blob.
func opensshKey(cipher string, pub []byte) []byte {
	b := []byte(opensshMagic)
	b = append(b, sshString([]byte(cipher))...)
	kdf, opts := "none", []byte{}
	if cipher != "none" {
		kdf, opts = "bcrypt", sshString(make([]byte, 16))
		opts = append(opts, 0, 0, 0, 16)
	}
	b = append(b, sshString([]byte(kdf))...)
	b = append(b, sshString(opts)...)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = append(b, sshString(pub)...)
	b = append(b, sshString(make([]byte, 64))...) // opaque private section; never parsed
	return pemOf("OPENSSH PRIVATE KEY", b)
}

func TestInspectKeysAndCerts(t *testing.T) {
	rsa2048 := must(rsa.GenerateKey(rand.Reader, 2048))
	rsa3072 := must(rsa.GenerateKey(rand.Reader, 3072))
	p256 := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	p384 := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	_, ed := must2(ed25519.GenerateKey(rand.Reader))
	x25519 := must(ecdh.X25519().GenerateKey(rand.Reader))
	pkcs8 := func(k crypto.PrivateKey) []byte { return pemOf("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(k))) }
	pkix := func(k crypto.PublicKey) []byte { return pemOf("PUBLIC KEY", must(x509.MarshalPKIXPublicKey(k))) }

	edPub := ed.Public().(ed25519.PublicKey)
	sshEd := append(sshString([]byte("ssh-ed25519")), sshString(edPub)...)
	sshRSA := append(sshString([]byte("ssh-rsa")), sshString([]byte{1, 0, 1})...)
	sshRSA = append(sshRSA, sshString(append([]byte{0}, rsa3072.N.Bytes()...))...)
	p256pt := must(p256.ECDH()).PublicKey().Bytes()
	sshEC := append(sshString([]byte("ecdsa-sha2-nistp256")), sshString([]byte("nistp256"))...)
	sshEC = append(sshEC, sshString(p256pt)...)
	sshSK := sshString([]byte("sk-ssh-ed25519@openssh.com"))

	tests := []struct {
		name   string
		data   []byte
		kind   string
		format string
		alg    string
		bits   int
		enc    bool
		vuln   bool
	}{
		{"rsa2048 pkcs8", pkcs8(rsa2048), KindPrivateKey, FormatPEM, "RSA-2048", 2048, false, true},
		{"rsa3072 pkcs1", pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsa3072)), KindPrivateKey, FormatPEM, "RSA-3072", 3072, false, true},
		{"p256 sec1", pemOf("EC PRIVATE KEY", must(x509.MarshalECPrivateKey(p256))), KindPrivateKey, FormatPEM, "ECDSA-P256", 256, false, true},
		{"p384 pkcs8", pkcs8(p384), KindPrivateKey, FormatPEM, "ECDSA-P384", 384, false, true},
		{"ed25519 pkcs8", pkcs8(ed), KindPrivateKey, FormatPEM, "Ed25519", 256, false, true},
		{"x25519 pkcs8", pkcs8(x25519), KindPrivateKey, FormatPEM, "X25519", 256, false, true},
		{"rsa public pkix", pkix(&rsa2048.PublicKey), KindPublicKey, FormatPEM, "RSA-2048", 2048, false, true},
		{"rsa public pkcs1", pemOf("RSA PUBLIC KEY", x509.MarshalPKCS1PublicKey(&rsa2048.PublicKey)), KindPublicKey, FormatPEM, "RSA-2048", 2048, false, true},
		{"p256 public", pkix(&p256.PublicKey), KindPublicKey, FormatPEM, "ECDSA-P256", 256, false, true},
		{"encrypted pkcs8", pemOf("ENCRYPTED PRIVATE KEY", []byte("not really encrypted")), KindPrivateKey, FormatPEM, "unknown", 0, true, false},
		{"legacy encrypted", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-256-CBC,00112233445566778899AABBCCDDEEFF"}, Bytes: []byte("opaque")}),
			KindPrivateKey, FormatPEM, "unknown", 0, true, false},
		{"openssh ed25519", opensshKey("none", sshEd), KindPrivateKey, FormatOpenSSH, "Ed25519", 256, false, true},
		{"openssh ed25519 aes256-ctr", opensshKey("aes256-ctr", sshEd), KindPrivateKey, FormatOpenSSH, "Ed25519", 256, true, true},
		{"openssh rsa", opensshKey("none", sshRSA), KindPrivateKey, FormatOpenSSH, "RSA-3072", 3072, false, true},
		{"openssh ecdsa", opensshKey("none", sshEC), KindPrivateKey, FormatOpenSSH, "ECDSA-P256", 256, false, true},
		{"openssh sk", opensshKey("none", sshSK), KindPrivateKey, FormatOpenSSH, "SK-Ed25519", 256, false, true},
		{"unknown pem", pemOf("CERTIFICATE REQUEST", []byte("csr")), KindPEMUnknown, FormatPEM, "unknown", 0, false, false},
		{"der rsa key", must(x509.MarshalPKCS8PrivateKey(rsa2048)), KindPrivateKey, FormatDER, "RSA-2048", 2048, false, true},
		{"der ec key", must(x509.MarshalECPrivateKey(p384)), KindPrivateKey, FormatDER, "ECDSA-P384", 384, false, true},
		{"der public", must(x509.MarshalPKIXPublicKey(&p256.PublicKey)), KindPublicKey, FormatDER, "ECDSA-P256", 256, false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fs := Inspect("x/"+strings.ReplaceAll(tc.name, " ", "_")+".bin", tc.data)
			if len(fs) != 1 {
				t.Fatalf("got %d findings, want 1: %+v", len(fs), fs)
			}
			f := fs[0]
			if f.Kind != tc.kind || f.Format != tc.format || f.Algorithm != tc.alg || f.KeyBits != tc.bits || f.Encrypted != tc.enc || f.QuantumVulnerable != tc.vuln {
				t.Errorf("got %+v", f)
			}
			if tc.kind == KindPrivateKey && !hasNote(f, noteOnDisk) {
				t.Error("private key finding lacks the on-disk note")
			}
			if tc.enc && tc.format == FormatPEM && f.Cipher == "" && strings.Contains(tc.name, "legacy") {
				t.Error("legacy DEK-Info cipher not recorded")
			}
			if tc.name == "openssh ed25519 aes256-ctr" && f.Cipher != "aes256-ctr" {
				t.Errorf("cipher = %q", f.Cipher)
			}
			if tc.alg != "unknown" && tc.kind != KindPEMUnknown && tc.name != "openssh sk" && f.PublicKeySHA256 == "" {
				t.Error("missing SPKI hash")
			}
		})
	}
}

func must2[A, B any](a A, b B, err error) (A, B) {
	if err != nil {
		panic(err)
	}
	return a, b
}

func hasNote(f Finding, sub string) bool {
	for _, n := range f.Notes {
		if strings.Contains(n, sub) {
			return true
		}
	}
	return false
}

func TestPublicKeyHashMatchesAcrossPrivateAndPublic(t *testing.T) {
	k := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	priv := Inspect("a", pemOf("EC PRIVATE KEY", must(x509.MarshalECPrivateKey(k))))[0]
	pub := Inspect("b", pemOf("PUBLIC KEY", must(x509.MarshalPKIXPublicKey(&k.PublicKey))))[0]
	if priv.PublicKeySHA256 == "" || priv.PublicKeySHA256 != pub.PublicKeySHA256 {
		t.Fatalf("hashes differ: %q vs %q", priv.PublicKeySHA256, pub.PublicKeySHA256)
	}
}

func TestCertificatesAndP256CA(t *testing.T) {
	root := tlstest.NewCA(t, "P256 Root", "p256", nil)
	inter := tlstest.NewCA(t, "P384 Inter", "p384", &root)
	leaf, _ := tlstest.NewLeaf(t, inter, time.Now().Add(24*time.Hour))
	p256Inter := tlstest.NewCA(t, "P256 Inter", "p256", &inter)

	cert := func(c *x509.Certificate) []byte { return pemOf("CERTIFICATE", c.Raw) }
	tests := []struct {
		name     string
		data     []byte
		format   string
		p256CA   bool
		p256Root bool
	}{
		{"p256 root", cert(root.Cert), FormatPEM, true, true},
		{"p256 intermediate", cert(p256Inter.Cert), FormatPEM, true, false},
		{"p384 intermediate", cert(inter.Cert), FormatPEM, false, false},
		{"p256 leaf", cert(leaf), FormatPEM, false, false},
		{"der p256 root", root.Cert.Raw, FormatDER, true, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fs := Inspect("c.crt", tc.data)
			if len(fs) != 1 || fs[0].Kind != KindCertificate || fs[0].Cert == nil {
				t.Fatalf("got %+v", fs)
			}
			f := fs[0]
			if f.Format != tc.format || f.P256CA != tc.p256CA || f.P256Root != tc.p256Root {
				t.Errorf("format=%s p256CA=%v p256Root=%v", f.Format, f.P256CA, f.P256Root)
			}
			if f.P256CA && !(hasNote(f, "2027-03-15") && hasNote(f, "https://")) {
				t.Errorf("deadline note missing: %v", f.Notes)
			}
			if f.P256Root && !hasNote(f, "2027-02-23") {
				t.Errorf("windows note missing: %v", f.Notes)
			}
			if !f.QuantumVulnerable || f.Cert.SHA256 == "" || f.PublicKeySHA256 != f.Cert.PublicKeySHA256 {
				t.Errorf("cert fields: %+v", f)
			}
		})
	}
}

func TestBundleLineNumbers(t *testing.T) {
	root := tlstest.NewCA(t, "Root", "p384", nil)
	k := must(rsa.GenerateKey(rand.Reader, 2048))
	certPEM := pemOf("CERTIFICATE", root.Cert.Raw)
	keyPEM := pemOf("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(k)))
	pubPEM := pemOf("PUBLIC KEY", must(x509.MarshalPKIXPublicKey(&k.PublicKey)))
	head := "# bundle\n\n"
	data := []byte(head + string(certPEM) + "junk between blocks\n" + string(keyPEM) + string(pubPEM))

	lines := func(s string) int { return strings.Count(s, "\n") }
	want := []int{3, 3 + lines(string(certPEM)) + 1}
	want = append(want, want[1]+lines(string(keyPEM)))
	fs := Inspect("bundle.txt", data)
	if len(fs) != 3 {
		t.Fatalf("got %d findings", len(fs))
	}
	for i, f := range fs {
		if f.Line != want[i] {
			t.Errorf("finding %d line = %d, want %d", i, f.Line, want[i])
		}
		if !strings.HasPrefix(string(data[f.Offset:]), "-----BEGIN") {
			t.Errorf("finding %d offset %d does not point at BEGIN", i, f.Offset)
		}
	}
	if fs[0].Kind != KindCertificate || fs[1].Kind != KindPrivateKey || fs[2].Kind != KindPublicKey {
		t.Errorf("kinds: %s %s %s", fs[0].Kind, fs[1].Kind, fs[2].Kind)
	}
}

func TestKeystoresAndBinaries(t *testing.T) {
	// A minimal PFX header: SEQUENCE { INTEGER 3, SEQUENCE { OID pkcs7-data } }.
	pfx := []byte{0x30, 0x0f, 0x02, 0x01, 0x03, 0x30, 0x0a, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01}
	pfx[1] = byte(len(pfx) - 2)
	pfx[6] = byte(len(pfx) - 7)
	notV3 := append([]byte(nil), pfx...)
	notV3[4] = 2
	random := make([]byte, 4096)
	_, _ = rand.Read(random)
	random[0] = 0x30
	tests := []struct {
		name   string
		file   string
		data   []byte
		format string // empty: expect no finding
	}{
		{"jks", "store.bin", []byte{0xFE, 0xED, 0xFE, 0xED, 0, 0, 0, 2}, FormatJKS},
		{"jceks", "store.jceks", []byte{0xCE, 0xCE, 0xCE, 0xCE, 0, 0, 0, 2}, FormatJCEKS},
		{"pkcs12", "id.p12", pfx, FormatPKCS12},
		{"pkcs12 wrong version", "id.p12", notV3, ""},
		{"random binary", "blob.dat", random, ""},
		{"random binary der ext", "blob.der", random, ""},
		{"text", "README.md", []byte("hello -----BEGIN not a block"), ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fs := Inspect(tc.file, tc.data)
			if tc.format == "" {
				if len(fs) != 0 {
					t.Fatalf("false positive: %+v", fs)
				}
				return
			}
			if len(fs) != 1 || fs[0].Kind != KindKeystore || fs[0].Format != tc.format || fs[0].Algorithm != "unknown" || fs[0].QuantumVulnerable {
				t.Fatalf("got %+v", fs)
			}
			if !hasNote(fs[0], "owner decision") {
				t.Error("keystore note missing")
			}
		})
	}
}

func TestScanWalkRules(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	k := must(rsa.GenerateKey(rand.Reader, 2048))
	pub := pemOf("PUBLIC KEY", must(x509.MarshalPKIXPublicKey(&k.PublicKey)))

	write(t, dir, "b/keep.pub", pub)
	write(t, dir, "a/keep.txt", pub)
	for _, d := range []string{".git", "node_modules", "vendor", "dist", "bin"} {
		write(t, dir, d+"/ignored.pub", pub)
	}
	target := write(t, outside, "real.pub", pub)
	if err := os.Symlink(target, filepath.Join(dir, "link.pub")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "linkdir")); err != nil {
		t.Fatal(err)
	}
	big := write(t, dir, "big.pem", nil)
	if err := os.Truncate(big, MaxFileSize+1); err != nil {
		t.Fatal(err)
	}

	rep := scan(t, dir)
	var paths []string
	for _, f := range rep.Findings {
		paths = append(paths, strings.TrimPrefix(f.Path, filepath.ToSlash(dir)+"/"))
	}
	if strings.Join(paths, ",") != "a/keep.txt,b/keep.pub" {
		t.Errorf("findings = %v", paths)
	}
	reasons := map[string]int{}
	for _, s := range rep.Skipped {
		reasons[s.Reason]++
	}
	if reasons[SkipSymlink] != 2 || reasons[SkipTooLarge] != 1 || rep.Summary.Skipped != 3 || rep.Summary.SkippedByReason[SkipTooLarge] != 1 {
		t.Errorf("skipped = %+v summary=%+v", rep.Skipped, rep.Summary)
	}
	if rep.ExitCode() != ExitOK {
		t.Errorf("exit = %d", rep.ExitCode())
	}
}

func TestScanUnreadableAndMissing(t *testing.T) {
	if _, err := Scan(context.Background(), "t", []string{filepath.Join(t.TempDir(), "nope")}); err == nil {
		t.Error("missing root must be an error")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can read anything")
	}
	dir := t.TempDir()
	p := write(t, dir, "secret.key", []byte("x"))
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	rep := scan(t, dir)
	if rep.Summary.Unreadable != 1 || rep.ExitCode() != ExitError {
		t.Errorf("summary=%+v exit=%d", rep.Summary, rep.ExitCode())
	}
}

func TestScanDeterministicAndNoSecrets(t *testing.T) {
	dir := t.TempDir()
	root := tlstest.NewCA(t, "R", "p256", nil)
	k := must(rsa.GenerateKey(rand.Reader, 2048))
	keyPEM := pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k))
	for i, n := range []string{"z.pem", "m/a.pem", "a.pem", "m/b.crt"} {
		write(t, dir, n, append(pemOf("CERTIFICATE", root.Cert.Raw), keyPEM...))
		_ = i
	}
	render := func() []byte {
		var b bytes.Buffer
		if err := scan(t, dir).WriteJSON(&b); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	a, b := render(), render()
	if !bytes.Equal(a, b) {
		t.Fatal("two runs differ")
	}
	rep := scan(t, dir)
	for i := 1; i < len(rep.Findings); i++ {
		p, q := rep.Findings[i-1], rep.Findings[i]
		if p.Path > q.Path || (p.Path == q.Path && p.Offset > q.Offset) {
			t.Fatalf("not sorted at %d", i)
		}
	}
	// No key body line, and no private-key vocabulary beyond kind/notes, in output.
	for _, line := range strings.Split(string(keyPEM), "\n")[1:4] {
		if strings.Contains(string(a), line) {
			t.Fatalf("key bytes leaked into output: %q", line)
		}
	}
	var text bytes.Buffer
	if err := rep.WriteText(&text); err != nil || !strings.Contains(text.String(), "P-256 CA certificates: 4") {
		t.Errorf("text summary: %v\n%s", err, text.String())
	}
	if rep.ExitCode() != ExitActionable {
		t.Errorf("exit = %d, want %d", rep.ExitCode(), ExitActionable)
	}
}

func TestWriteTextQuotesControlCharsInPaths(t *testing.T) {
	r := Report{Findings: []Finding{{Path: "evil\x1b[2Jname.pem", Line: 3, Kind: KindPEMUnknown, Format: FormatPEM, Algorithm: algUnknown}}}
	r.finish()
	var buf bytes.Buffer
	if err := r.WriteText(&buf); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(buf.String(), 0x1b) {
		t.Fatalf("raw escape byte reached the table: %q", buf.String())
	}
	if !strings.Contains(buf.String(), `"evil\x1b[2Jname.pem":3`) {
		t.Fatalf("path not quoted: %q", buf.String())
	}
}
