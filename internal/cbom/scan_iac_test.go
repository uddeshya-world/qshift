package cbom

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uddeshya-world/qshift/internal/discovery/files"
	"github.com/uddeshya-world/qshift/internal/testutil/tlstest"
)

// A certificate in a Kubernetes TLS Secret is a real certificate finding and
// enters the CBOM; IaC findings next to it (Terraform here) do not.
func TestFromScanIncludesSecretCertsOnly(t *testing.T) {
	dir := t.TempDir()
	ca := tlstest.NewCA(t, "P256 Root", "p256", nil)
	crt := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw}))
	secret := fmt.Sprintf("apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\nmetadata:\n  name: edge\n  namespace: prod\ndata:\n  tls.crt: %s\n  tls.key: S0VZ\n", crt)
	files1 := map[string]string{
		"secret.yaml": secret,
		"main.tf":     "resource \"tls_private_key\" \"k\" {\n  algorithm = \"RSA\"\n}\nresource \"aws_lb_listener\" \"l\" {\n  protocol = \"HTTPS\"\n}\n",
	}
	for n, c := range files1 {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := files.Scan(context.Background(), "test", []string{dir})
	if err != nil {
		t.Fatal(err)
	}
	b := FromScan(rep, time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC))
	doc := render(t, b)
	validate(t, schema(t), doc)
	checkRefs(t, b)

	var certs int
	for _, c := range b.Components {
		if c.CryptoProperties.AssetType == "certificate" {
			certs++
			if c.Evidence == nil || len(c.Evidence.Occurrences) != 1 || c.Evidence.Occurrences[0].Line != 8 || !strings.HasSuffix(c.Evidence.Occurrences[0].Location, "secret.yaml") {
				t.Errorf("evidence = %+v", c.Evidence)
			}
		}
	}
	if certs != 1 {
		t.Errorf("certificates = %d, want 1", certs)
	}
	omitted := ""
	for _, p := range b.Metadata.Properties {
		if p.Name == "qshift:summary:omitted-from-cbom" {
			omitted = p.Value
		}
	}
	if omitted != "3" { // tls_private_key + ELB default (TLS13-DISABLED, LEGACY): 3 IaC findings
		t.Errorf("omitted = %q, want 3", omitted)
	}
	if strings.Contains(string(doc), "IAC-") || strings.Contains(string(doc), "S0VZ") {
		t.Error("IaC rule or Secret key leaked into the CBOM")
	}
}
