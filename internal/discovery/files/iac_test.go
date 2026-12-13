package files

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/uddeshya-world/qshift/internal/testutil/tlstest"
)

func TestScanIaCFilesAndPruning(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "infra/main.tf", []byte("resource \"aws_lb_listener\" \"l\" {\n  protocol = \"HTTPS\"\n  ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-2021-06\"\n}\nresource \"aws_lb_listener\" \"d\" {\n  protocol = \"HTTPS\"\n  ssl_policy = var.p\n}\n"))
	write(t, dir, "infra/.terraform/modules/x/main.tf", []byte("resource \"tls_private_key\" \"k\" {\n  algorithm = \"RSA\"\n}\n"))
	write(t, dir, "infra/broken.tf", []byte("resource \"x\" {"))
	write(t, dir, "k8s/cm.yaml", []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  ssl-protocols: TLSv1.2\n"))
	write(t, dir, "k8s/helm.yaml", []byte("{{- if .Values.enabled }}\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}\n{{- end }}\n"))
	write(t, dir, "k8s/other.yml", []byte("name: ci\nsteps: [a, b]\n"))
	write(t, dir, "node_modules/x/main.tf", []byte("resource \"tls_private_key\" \"k\" {\n  algorithm = \"RSA\"\n}\n"))
	write(t, dir, "infra/tf.json", []byte("{}"))

	rep := scan(t, dir)
	var got []string
	for _, f := range configFindings(rep) {
		got = append(got, fmt.Sprintf("%s:%d:%s:%s:%s", strings.TrimPrefix(f.Path, filepath.ToSlash(dir)+"/"), f.Line, f.Config.RuleID, f.Format, f.Config.Context))
	}
	want := []string{
		"infra/main.tf:3:TLSCONF-GROUPS-NO-HYBRID:terraform:resource.aws_lb_listener.l",
		"k8s/cm.yaml:6:TLSCONF-TLS13-DISABLED:kubernetes:ConfigMap/-/c",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if rep.Summary.UnparsedConfigs != 2 || rep.Summary.DynamicValues != 1 {
		t.Errorf("summary = %+v", rep.Summary)
	}
	if rep.ExitCode() != ExitOK {
		t.Errorf("IaC findings and unparsed configs must not change the exit code, got %d", rep.ExitCode())
	}
	var text bytes.Buffer
	if err := rep.WriteText(&text); err != nil || !strings.Contains(text.String(), "unparsed configs (templates, syntax errors): 2") || !strings.Contains(text.String(), "dynamic IaC values") {
		t.Errorf("summary text missing:\n%s", text.String())
	}
}

func TestScanSecretCertificates(t *testing.T) {
	dir := t.TempDir()
	p256 := tlstest.NewCA(t, "P256 Root", "p256", nil)
	p384 := tlstest.NewCA(t, "P384 Root", "p384", nil)
	keyDER := pemOf("EC PRIVATE KEY", mustKeyDER(t, p256))
	keyB64 := base64.StdEncoding.EncodeToString(keyDER)
	keyBody := strings.Split(strings.TrimSpace(string(keyDER)), "\n")[1] // a line of private key material

	crt256 := base64.StdEncoding.EncodeToString(pemOf("CERTIFICATE", p256.Cert.Raw))
	secret := fmt.Sprintf("apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\nmetadata:\n  name: edge\n  namespace: prod\ndata:\n  tls.crt: %s\n  tls.key: %s\n", crt256, keyB64)
	write(t, dir, "tls.yaml", []byte(secret))
	// A second Secret via stringData holding a P-384 chain, then a non-TLS secret that must be ignored.
	chain := string(pemOf("CERTIFICATE", p384.Cert.Raw))
	indented := "    " + strings.ReplaceAll(strings.TrimSpace(chain), "\n", "\n    ")
	write(t, dir, "multi.yaml", []byte(fmt.Sprintf("apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\nmetadata:\n  name: inner\nstringData:\n  tls.crt: |\n%s\n  tls.key: %s\n---\napiVersion: v1\nkind: Secret\ntype: Opaque\nmetadata:\n  name: other\ndata:\n  tls.crt: %s\n", indented, keyB64, crt256)))

	rep := scan(t, dir)
	var certs []Finding
	for _, f := range rep.Findings {
		if f.Kind == KindCertificate {
			certs = append(certs, f)
		}
		if f.Kind == KindPrivateKey {
			t.Errorf("a Secret's private key must never become a finding: %+v", f)
		}
	}
	if len(certs) != 2 {
		t.Fatalf("got %d certificate findings: %+v", len(certs), rep.Findings)
	}
	byName := map[string]Finding{}
	for _, c := range certs {
		byName[filepath.Base(c.Path)] = c
	}
	a, b := byName["tls.yaml"], byName["multi.yaml"]
	if !a.P256CA || !a.P256Root || a.Line != 8 || !hasNote(a, "embedded in Secret prod/edge") || a.Format != FormatPEM {
		t.Errorf("tls.yaml cert = %+v", a)
	}
	if b.P256CA || b.Line != 7 || !hasNote(b, "embedded in Secret inner") {
		t.Errorf("multi.yaml cert = %+v", b)
	}
	if rep.Summary.P256CA != 1 || rep.ExitCode() != ExitActionable {
		t.Errorf("P-256 CA in a Secret must drive exit 2: summary=%+v exit=%d", rep.Summary, rep.ExitCode())
	}

	var js, text bytes.Buffer
	if err := rep.WriteJSON(&js); err != nil {
		t.Fatal(err)
	}
	if err := rep.WriteText(&text); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{js.String(), text.String()} {
		for _, leak := range []string{keyB64, keyBody, "EC PRIVATE KEY", "tls.key"} {
			if strings.Contains(out, leak) {
				t.Errorf("Secret key material or name leaked into output: %q", leak)
			}
		}
	}
}

func mustKeyDER(t *testing.T, ca tlstest.CA) []byte {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(ca.Key.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestScanIaCDeterministic(t *testing.T) {
	dir := t.TempDir()
	body := "resource \"aws_lb_listener\" \"l\" {\n  protocol = \"HTTPS\"\n}\nresource \"tls_private_key\" \"k\" {\n  algorithm = \"RSA\"\n}\n"
	for _, n := range []string{"z/a.tf", "a/b.tf", "m.tf"} {
		write(t, dir, n, []byte(body))
	}
	write(t, dir, "x.yaml", []byte("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c}\ndata: {ssl-protocols: TLSv1, ssl-ecdh-curve: P-256}\n"))
	render := func() []byte {
		var b bytes.Buffer
		if err := scan(t, dir).WriteJSON(&b); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	if a, b := render(), render(); !bytes.Equal(a, b) {
		t.Fatal("two runs differ")
	}
}
