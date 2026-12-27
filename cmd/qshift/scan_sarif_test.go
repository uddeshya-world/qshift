package main

import (
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/uddeshya-world/qshift/internal/testutil/tlstest"
)

func sarifFixture(t *testing.T, withP256 bool) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.conf"), []byte("ssl_protocols TLSv1.2;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if withP256 {
		ca := tlstest.NewCA(t, "P256 Root", "p256", nil)
		b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw})
		if err := os.WriteFile(filepath.Join(dir, "ca.crt"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestScanSarifExitCodeUnchanged(t *testing.T) {
	for _, withP256 := range []bool{false, true} {
		dir := sarifFixture(t, withP256)
		outPlain, codePlain := run(t, "scan", dir)
		sarifPath := filepath.Join(t.TempDir(), "out.sarif")
		outSarif, codeSarif := run(t, "scan", "--sarif", sarifPath, dir)
		if codePlain != codeSarif {
			t.Errorf("p256=%v: exit %d without --sarif, %d with", withP256, codePlain, codeSarif)
		}
		if withP256 && codePlain != 2 {
			t.Errorf("exit = %d, want 2", codePlain)
		}
		if outPlain != outSarif {
			t.Errorf("text output changed by --sarif:\n%s\n---\n%s", outPlain, outSarif)
		}
		data, err := os.ReadFile(sarifPath)
		if err != nil {
			t.Fatal(err)
		}
		var l struct {
			Version string `json:"version"`
			Runs    []struct {
				Results []struct {
					RuleID string `json:"ruleId"`
				} `json:"results"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(data, &l); err != nil || l.Version != "2.1.0" {
			t.Fatalf("sarif file: %v %s", err, data)
		}
		want := 1
		if withP256 {
			want = 2
		}
		if len(l.Runs) != 1 || len(l.Runs[0].Results) != want {
			t.Errorf("p256=%v: results = %+v", withP256, l.Runs)
		}
	}
}

func TestScanSarifStdout(t *testing.T) {
	dir := sarifFixture(t, true)
	out, code := run(t, "scan", "--sarif", "-", dir)
	if code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}
	var l map[string]any
	if err := json.Unmarshal([]byte(out), &l); err != nil {
		t.Fatalf("stdout must be only SARIF: %v\n%s", err, out)
	}
	if strings.Contains(out, "P-256 CA certificates:") {
		t.Error("text report leaked into SARIF stdout")
	}
	out, _ = run(t, "scan", "--json", "--sarif", "-", dir)
	if strings.Contains(out, `"tool": "qshift scan"`) {
		t.Error("--json report leaked into SARIF stdout")
	}
}
