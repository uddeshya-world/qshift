package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uddeshya-world/qshift/internal/testutil/tlstest"
)

func TestCorrelateCommand(t *testing.T) {
	root := tlstest.NewCA(t, "Corr Root", "p384", nil)
	leaf, key := tlstest.NewLeaf(t, root, time.Now().Add(2*365*24*time.Hour))
	addr := tlstest.StartTLS(t, []*x509.Certificate{leaf}, key, nil)
	dir := t.TempDir()
	rootsPath := filepath.Join(dir, "roots.crt")
	if err := os.WriteFile(rootsPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Cert.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	site := filepath.Join(dir, "site")
	if err := os.MkdirAll(site, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(site, "api.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}

	probeJSON, scanJSON, bomPath := filepath.Join(dir, "probe.json"), filepath.Join(dir, "scan.json"), filepath.Join(dir, "cbom.json")
	if _, code := run(t, "probe", "-q", "--roots", rootsPath, "-o", probeJSON, addr); code != 0 {
		t.Fatalf("probe exit %d", code)
	}
	out, code := run(t, "scan", "--json", site)
	if code != 0 {
		t.Fatalf("scan exit %d", code)
	}
	if err := os.WriteFile(scanJSON, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}

	table, code := run(t, "correlate", "--probe", probeJSON, "--scan", scanJSON)
	if code != 0 || !strings.Contains(table, "cert-sha256") || !strings.Contains(table, "REACHABLE_PRODUCTION") {
		t.Fatalf("table: exit %d\n%s", code, table)
	}
	js1, code := run(t, "correlate", "--probe", probeJSON, "--scan", scanJSON, "--json", "--cbom", bomPath)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	js2, _ := run(t, "correlate", "--probe", probeJSON, "--scan", scanJSON, "--json")
	if js1 != js2 {
		t.Error("JSON output differs between runs")
	}
	var rep struct {
		Endpoints []struct {
			Target       string `json:"target"`
			Correlations []struct {
				Match        string `json:"match"`
				Confidence   string `json:"confidence"`
				Reachability string `json:"reachability"`
			} `json:"correlations"`
		} `json:"endpoints"`
	}
	if err := json.Unmarshal([]byte(js1), &rep); err != nil || len(rep.Endpoints) != 1 || len(rep.Endpoints[0].Correlations) != 1 ||
		rep.Endpoints[0].Correlations[0].Match != "cert-sha256" || rep.Endpoints[0].Correlations[0].Reachability != "REACHABLE_PRODUCTION" {
		t.Fatalf("report = %+v, err %v\n%s", rep, err, js1)
	}
	raw, err := os.ReadFile(bomPath)
	if err != nil || !strings.Contains(string(raw), `"qshift:correlation"`) || !strings.Contains(string(raw), `"cert-sha256 `+addr+`"`) {
		t.Errorf("cbom missing correlation property: %v\n%s", err, raw)
	}
	if st, _ := run(t, "correlate", "--probe", probeJSON, "--scan", scanJSON, "--cbom", "-"); !strings.Contains(st, `"bomFormat"`) || strings.Contains(st, "endpoints") {
		t.Errorf("--cbom - must write only the CBOM to stdout")
	}

	// Wrong or missing inputs are runtime errors (main maps them to exit 1),
	// not exit-code results.
	for _, args := range [][]string{
		{"correlate", "--probe", scanJSON, "--scan", scanJSON},
		{"correlate", "--probe", probeJSON, "--scan", probeJSON},
		{"correlate", "--probe", filepath.Join(dir, "missing.json"), "--scan", scanJSON},
		{"correlate", "--probe", probeJSON},
	} {
		cmd := newRoot()
		cmd.SetArgs(args)
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		var ee exitError
		if err := cmd.ExecuteContext(context.Background()); err == nil || errors.As(err, &ee) {
			t.Errorf("%v: want a plain runtime error, got %v", args, err)
		}
	}
}
