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

func TestPlanCommand(t *testing.T) {
	root := tlstest.NewCA(t, "Plan Root", "p384", nil)
	p256Inter := tlstest.NewCA(t, "Plan P256 Inter", "p256", &root)
	leaf, key := tlstest.NewLeaf(t, p256Inter, time.Now().Add(2*365*24*time.Hour))
	addr := tlstest.StartTLS(t, []*x509.Certificate{leaf, p256Inter.Cert}, key, nil)

	dir := t.TempDir()
	pemOf := func(c *x509.Certificate) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	write := func(p string, b []byte) string {
		p = filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	rootsPath := write("roots.crt", pemOf(root.Cert))
	write("site/certs/api.crt", pemOf(leaf))
	write("site/nginx/site.conf", []byte("server {\n    server_name nomatch.example.com;\n    ssl_certificate ../certs/api.crt;\n    ssl_protocols TLSv1.2;\n}\n"))
	ctxPath := write("business_context.yaml", []byte("version: 1\ndefault: {shelf_life_years: 12}\nassets:\n  - match: {path: \"site/nginx/**\"}\n    shelf_life_years: 5\n    label: edge\n"))

	probeJSON, scanJSON, corrJSON := filepath.Join(dir, "probe.json"), filepath.Join(dir, "scan.json"), filepath.Join(dir, "correlated.json")
	if _, code := run(t, "probe", "-q", "--roots", rootsPath, "-o", probeJSON, addr); code != 0 && code != 2 {
		t.Fatalf("probe exit %d", code)
	}
	out, code := run(t, "scan", "--json", filepath.Join(dir, "site"))
	if code != 0 && code != 2 {
		t.Fatalf("scan exit %d", code)
	}
	write("scan.json", []byte(out))
	out, code = run(t, "correlate", "--probe", probeJSON, "--scan", scanJSON, "--json")
	if code != 0 {
		t.Fatalf("correlate exit %d", code)
	}
	write("correlated.json", []byte(out))

	// Both input modes give the same plan.
	planA, planB := filepath.Join(dir, "a.json"), filepath.Join(dir, "b.json")
	table, code := run(t, "plan", "--correlate", corrJSON, "--context", ctxPath, "--json", planA, "--html", filepath.Join(dir, "plan.html"))
	if code != 0 || !strings.Contains(table, "qshift plan:") || !strings.Contains(table, "action:") {
		t.Fatalf("plan --correlate: exit %d\n%s", code, table)
	}
	if _, code := run(t, "plan", "--probe", probeJSON, "--scan", scanJSON, "--context", ctxPath, "--json", planB); code != 0 {
		t.Fatalf("plan --probe --scan: exit %d", code)
	}
	a, _ := os.ReadFile(planA)
	b, _ := os.ReadFile(planB)
	if len(a) == 0 || !bytes.Equal(a, b) {
		t.Fatal("--correlate and --probe/--scan must give the same plan")
	}
	var plan struct {
		Tool   string `json:"tool"`
		Tracks []struct {
			ID     string `json:"id"`
			Assets []struct {
				Name  string `json:"name"`
				Score int    `json:"score"`
				Shelf struct {
					Provided bool     `json:"provided"`
					Years    *float64 `json:"years"`
				} `json:"shelf"`
				Rules []struct {
					ID string `json:"id"`
				} `json:"interopRules"`
			} `json:"assets"`
		} `json:"tracks"`
	}
	if err := json.Unmarshal(a, &plan); err != nil || plan.Tool != "qshift plan" || len(plan.Tracks) != 3 {
		t.Fatalf("plan json: %v\n%s", err, a)
	}
	seen := map[string]bool{}
	for _, tr := range plan.Tracks {
		for _, as := range tr.Assets {
			seen[as.Name] = true
			if !as.Shelf.Provided || as.Shelf.Years == nil {
				t.Errorf("%s: the context file gives every asset a shelf life: %+v", as.Name, as.Shelf)
			}
		}
	}
	if !seen[addr] {
		t.Errorf("the probed endpoint is missing from the plan: %v", seen)
	}
	if page, err := os.ReadFile(filepath.Join(dir, "plan.html")); err != nil || !strings.Contains(string(page), "<html") {
		t.Errorf("html not written: %v", err)
	}
	// The block that loads the served certificate is high confidence, so its finding is in the plan with evidence.
	if !strings.Contains(string(a), "config-cert") {
		t.Errorf("expected the nginx block to be linked by config-cert:\n%s", a)
	}
	if stdout, code := run(t, "plan", "--correlate", corrJSON, "--json", "-"); code != 0 || !strings.HasPrefix(strings.TrimSpace(stdout), "{") {
		t.Errorf("--json - must print only JSON: exit %d\n%s", code, stdout)
	}

	// Bad input is a plain runtime error (main maps it to exit 1).
	badCtx := write("bad_context.yaml", []byte("version: 1\nowner: me\n"))
	for _, args := range [][]string{
		{"plan"},
		{"plan", "--probe", probeJSON},
		{"plan", "--correlate", corrJSON, "--probe", probeJSON, "--scan", scanJSON},
		{"plan", "--correlate", probeJSON},
		{"plan", "--correlate", filepath.Join(dir, "missing.json")},
		{"plan", "--correlate", corrJSON, "--context", badCtx},
		{"plan", "--correlate", corrJSON, "--context", filepath.Join(dir, "missing.yaml")},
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
