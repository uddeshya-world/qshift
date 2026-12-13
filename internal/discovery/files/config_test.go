package files

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uddeshya-world/qshift/internal/discovery/tlsconf"
	"github.com/uddeshya-world/qshift/internal/testutil/tlstest"
)

func configFindings(rep Report) []Finding {
	var out []Finding
	for _, f := range rep.Findings {
		if f.Kind == KindTLSConfig {
			out = append(out, f)
		}
	}
	return out
}

func TestConfigScanLocationsAndCandidates(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "nginx/nginx.conf", []byte("http {\n  server {\n    ssl_protocols TLSv1.2;\n  }\n}\n"))
	write(t, dir, "nginx/sites-enabled/default", []byte("ssl_ecdh_curve X25519:prime256v1;\n"))
	write(t, dir, "conf.d/proxy", []byte("proxy_ssl_protocols TLSv1.2;\n"))
	write(t, dir, "apache/ssl.conf", []byte("SSLProtocol -all +TLSv1.2\n"))
	write(t, dir, "envoy/envoy.json", []byte("{\n \"tls_params\": {\n  \"tls_maximum_protocol_version\": \"TLSv1_2\"\n }\n}\n"))
	write(t, dir, "notes/other.txt", []byte("ssl_protocols TLSv1.2;\n"))                 // wrong extension: not a candidate
	write(t, dir, "misc/default", []byte("ssl_protocols TLSv1.2;\n"))                    // extensionless outside config dirs
	write(t, dir, "envoy/envoy.yaml", []byte("tls_maximum_protocol_version: TLSv1_2\n")) // YAML is not covered
	write(t, dir, "plain.conf", []byte("worker_processes 4;\nlisten 80;\n"))             // a config with nothing to report

	rep := scan(t, dir)
	var got []string
	for _, f := range configFindings(rep) {
		got = append(got, fmt.Sprintf("%s:%d:%s:%s", strings.TrimPrefix(f.Path, filepath.ToSlash(dir)+"/"), f.Line, f.Config.RuleID, f.Format))
	}
	want := []string{
		"apache/ssl.conf:1:TLSCONF-TLS13-DISABLED:apache",
		"conf.d/proxy:1:TLSCONF-TLS13-DISABLED:nginx",
		"envoy/envoy.json:3:TLSCONF-TLS13-DISABLED:envoy",
		"nginx/nginx.conf:3:TLSCONF-TLS13-DISABLED:nginx",
		"nginx/sites-enabled/default:1:TLSCONF-GROUPS-NO-HYBRID:nginx",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if rep.Summary.ByRule["TLSCONF-TLS13-DISABLED"] != 4 || rep.Summary.ByRule["TLSCONF-GROUPS-NO-HYBRID"] != 1 || rep.Summary.ByKind[KindTLSConfig] != 5 {
		t.Errorf("summary = %+v", rep.Summary)
	}
	if rep.ExitCode() != ExitOK {
		t.Errorf("config findings must not change the exit code, got %d", rep.ExitCode())
	}
	f := configFindings(rep)[0]
	if f.Config.Source == "" || f.Config.VerifiedBy != "vendor" || f.QuantumVulnerable || f.P256CA {
		t.Errorf("finding = %+v", f)
	}
}

func TestConfigNonConfigAndMalformedDoNotPanic(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.conf", []byte("# just a comment\n[section]\nkey = value\n"))
	write(t, dir, "b.conf", []byte("}}}{{{ ;;; \"unterminated \x00\xff\n\\\n\\"))
	write(t, dir, "c.json", []byte(`{"tls_params": {"ecdh_curves": [`))
	write(t, dir, "d.json", []byte(`[1, 2, 3]`))
	write(t, dir, "e.conf", bytes.Repeat([]byte("worker_processes "), 5000))
	rep := scan(t, dir)
	if n := len(configFindings(rep)); n != 0 {
		t.Errorf("got %d findings, want 0: %+v", n, configFindings(rep))
	}
}

func TestConfigCertCrossLink(t *testing.T) {
	dir := t.TempDir()
	root := tlstest.NewCA(t, "P256 Root", "p256", nil)
	inter := tlstest.NewCA(t, "P384 Inter", "p384", &root)
	leaf, _ := tlstest.NewLeaf(t, inter, time.Now().Add(time.Hour))
	pemFile := func(c *x509.Certificate) []byte { return pemOf("CERTIFICATE", c.Raw) }

	write(t, dir, "certs/root.crt", pemFile(root.Cert))
	write(t, dir, "certs/leaf.crt", pemFile(leaf))
	write(t, dir, "conf/nginx.conf", []byte(fmt.Sprintf(
		"ssl_certificate %s;\nssl_certificate ../certs/leaf.crt;\nssl_certificate /srv/$host/x.crt;\nproxy_ssl_certificate missing.crt;\nssl_certificate '%s';\n",
		filepath.ToSlash(filepath.Join(dir, "certs", "root.crt")), filepath.ToSlash(filepath.Join(dir, "certs", "leaf.crt")))))
	write(t, dir, "conf/httpd.conf", []byte("SSLCertificateFile ../certs/root.crt\nSSLCertificateFile \"pkcs11:token=t\"\n"))

	rep := scan(t, dir)
	byLine := map[string]Finding{}
	for _, f := range configFindings(rep) {
		if f.Config.RuleID == tlsconf.RuleCertRef {
			byLine[fmt.Sprintf("%s:%d", filepath.Base(f.Path), f.Line)] = f
		}
	}
	if len(byLine) != 6 {
		t.Fatalf("got %d cert refs: %v", len(byLine), keys(byLine))
	}
	abs := byLine["nginx.conf:1"]
	if len(abs.Config.LinkedCerts) != 1 || !abs.Config.LinkedCerts[0].P256CA || abs.Config.LinkedCerts[0].SHA256 == "" || abs.Config.LinkedCerts[0].Algorithm != "ECDSA-P256" {
		t.Errorf("absolute link = %+v", abs.Config.LinkedCerts)
	}
	if !hasNote(abs, "P-256 CA") {
		t.Errorf("notes = %v", abs.Notes)
	}
	rel := byLine["nginx.conf:2"]
	if len(rel.Config.LinkedCerts) != 1 || rel.Config.LinkedCerts[0].P256CA || !hasNote(rel, "relative path") {
		t.Errorf("relative link = %+v notes=%v", rel.Config.LinkedCerts, rel.Notes)
	}
	if v := byLine["nginx.conf:3"]; len(v.Config.LinkedCerts) != 0 || !hasNote(v, "dynamic path, not resolved") {
		t.Errorf("variable = %+v", v)
	}
	if m := byLine["nginx.conf:4"]; len(m.Config.LinkedCerts) != 0 || !hasNote(m, "not in scan roots or not found") || m.Config.Context != tlsconf.CtxProxy {
		t.Errorf("missing = %+v", m)
	}
	if a := byLine["httpd.conf:1"]; len(a.Config.LinkedCerts) != 1 || a.Format != "apache" {
		t.Errorf("apache = %+v", a)
	}
	if rep.ExitCode() != ExitActionable {
		t.Errorf("P-256 CA cert must still drive exit 2, got %d", rep.ExitCode())
	}
}

func keys[V any](m map[string]V) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestConfigTerminalEscapesAreNeutralised(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "evil.conf", []byte("ssl_protocols TLSv1.2 \x1b]0;pwned\x07\x1b[2J;\nssl_certificate \"/x/\x1b[31mred.crt\";\n"))
	rep := scan(t, dir)
	var text, js bytes.Buffer
	if err := rep.WriteText(&text); err != nil {
		t.Fatal(err)
	}
	if err := rep.WriteJSON(&js); err != nil {
		t.Fatal(err)
	}
	if bytes.ContainsAny(text.Bytes(), "\x1b\x07") {
		t.Errorf("escape bytes reached the table:\n%q", text.String())
	}
	if bytes.ContainsAny(js.Bytes(), "\x1b\x07") {
		t.Error("raw escape bytes in JSON")
	}
	if !strings.Contains(text.String(), "TLSCONF-TLS13-DISABLED high ssl_protocols=TLSv1.2") {
		t.Errorf("table row missing:\n%s", text.String())
	}
}

func TestConfigDeterministic(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"z.conf", "m/a.conf", "a.conf", "k/envoy.json"} {
		body := "ssl_protocols TLSv1.2;\nssl_ecdh_curve P-256;\nssl_certificate rel.crt;\n"
		if strings.HasSuffix(n, ".json") {
			body = `{"tls_params": {"ecdh_curves": ["P-256"], "tls_maximum_protocol_version": "TLSv1_2"}}`
		}
		write(t, dir, n, []byte(body))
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
		if p.Path > q.Path || (p.Path == q.Path && p.Offset == q.Offset && p.Line > q.Line) {
			t.Fatalf("not sorted at %d: %s:%d then %s:%d", i, p.Path, p.Line, q.Path, q.Line)
		}
	}
}

func TestConfigRespectsSizeCapAndSymlinks(t *testing.T) {
	dir := t.TempDir()
	big := write(t, dir, "big.conf", nil)
	if err := os.Truncate(big, MaxFileSize+1); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	target := write(t, outside, "real.conf", []byte("ssl_protocols TLSv1.2;\n"))
	if err := os.Symlink(target, filepath.Join(dir, "link.conf")); err != nil {
		t.Skip("symlinks unavailable")
	}
	rep := scan(t, dir)
	if n := len(configFindings(rep)); n != 0 {
		t.Errorf("config findings from skipped files: %d", n)
	}
	if rep.Summary.SkippedByReason[SkipTooLarge] != 1 || rep.Summary.SkippedByReason[SkipSymlink] != 1 {
		t.Errorf("skipped = %+v", rep.Summary.SkippedByReason)
	}
}
