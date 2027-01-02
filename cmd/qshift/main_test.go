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

	"github.com/uddeshya-world/qshift/internal/discovery/probe"
	"github.com/uddeshya-world/qshift/internal/testutil/tlstest"
)

// run executes the CLI in-process and returns stdout and the exit code.
func run(t *testing.T, args ...string) (string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	root := newRoot()
	root.SetArgs(args)
	root.SetOut(&out)
	root.SetErr(&errb)
	err := root.ExecuteContext(context.Background())
	var ee exitError
	switch {
	case err == nil:
		return out.String(), 0
	case errors.As(err, &ee):
		return out.String(), ee.code
	default:
		t.Fatalf("qshift %v: %v\nstderr: %s", args, err, errb.String())
		return "", -1
	}
}

// fixture starts one compliant and one P-256-CA endpoint and returns their
// addresses plus a roots PEM file trusting both.
func fixture(t *testing.T) (good, bad, roots string) {
	t.Helper()
	far := time.Now().Add(2 * 365 * 24 * time.Hour) // outlives 2027-03-15

	r1 := tlstest.NewCA(t, "Good Root", "p384", nil)
	i1 := tlstest.NewCA(t, "Good Inter", "p384", &r1)
	l1, k1 := tlstest.NewLeaf(t, i1, far)
	good = tlstest.StartTLS(t, []*x509.Certificate{l1, i1.Cert}, k1, nil)

	r2 := tlstest.NewCA(t, "Bad Root", "p384", nil)
	i2 := tlstest.NewCA(t, "Bad P256 Inter", "p256", &r2)
	l2, k2 := tlstest.NewLeaf(t, i2, far)
	bad = tlstest.StartTLS(t, []*x509.Certificate{l2, i2.Cert}, k2, nil)

	var b bytes.Buffer
	for _, c := range []*x509.Certificate{r1.Cert, r2.Cert} {
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	roots = filepath.Join(t.TempDir(), "roots.pem")
	if err := os.WriteFile(roots, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return good, bad, roots
}

func TestHelpListsCommands(t *testing.T) {
	out, code := run(t, "--help")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, c := range []string{"probe", "audit-2027", "scan", "correlate", "plan", "version"} {
		if !strings.Contains(out, c) {
			t.Errorf("--help missing %s", c)
		}
	}
}

func TestProbeCommand(t *testing.T) {
	good, bad, roots := fixture(t)

	out, code := run(t, "probe", "-q", "--roots", roots, good)
	if code != 0 {
		t.Fatalf("good endpoint: exit %d\n%s", code, out)
	}
	var rep probe.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("probe.json: %v", err)
	}
	if rep.Summary.Mar2027Pass != 1 || rep.Summary.HybridSupported != 1 || rep.Deadline.ID != "CHROME-P256-CA-2027" {
		t.Errorf("summary = %+v", rep.Summary)
	}

	if _, code := run(t, "probe", "-q", "--roots", roots, good, bad); code != probe.ExitNonCompliant {
		t.Errorf("bad endpoint: exit %d, want 2", code)
	}
	if _, code := run(t, "probe", "-q", "--roots", roots, "--check-mar2027=false", bad); code != 0 {
		t.Errorf("mar2027 gate off: exit %d, want 0", code)
	}
}

func TestAudit2027Command(t *testing.T) {
	good, bad, roots := fixture(t)
	dir := t.TempDir()
	domains := filepath.Join(dir, "domains.txt")
	if err := os.WriteFile(domains, []byte("# fixture\n"+good+"\n"+bad+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	html := filepath.Join(dir, "scorecard.html")
	js := filepath.Join(dir, "probe.json")
	bomPath := filepath.Join(dir, "cbom.json")

	_, code := run(t, "audit-2027", "-q", "--roots", roots, "--domains", domains, "--html", html, "--json", js, "--cbom", bomPath)
	if code != probe.ExitNonCompliant {
		t.Fatalf("exit %d, want 2", code)
	}
	page, err := os.ReadFile(html)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(page), "1 of 2 endpoints will be rejected by Chrome") {
		t.Errorf("headline missing from scorecard")
	}
	if _, err := os.Stat(js); err != nil {
		t.Errorf("probe.json not written: %v", err)
	}
	if _, err := os.Stat(html + ".tmp"); !os.IsNotExist(err) {
		t.Errorf("temp file left behind")
	}
	raw, err := os.ReadFile(bomPath)
	if err != nil {
		t.Fatal(err)
	}
	var bom struct {
		BOMFormat   string            `json:"bomFormat"`
		SpecVersion string            `json:"specVersion"`
		Components  []json.RawMessage `json:"components"`
	}
	if err := json.Unmarshal(raw, &bom); err != nil || bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.7" || len(bom.Components) == 0 {
		t.Errorf("cbom = %+v, err %v", bom, err)
	}
}

func TestProbeSideOutputs(t *testing.T) {
	good, _, roots := fixture(t)
	dir := t.TempDir()
	bomPath, html := filepath.Join(dir, "c.json"), filepath.Join(dir, "r.html")
	if _, code := run(t, "probe", "-q", "--roots", roots, "--cbom", bomPath, "--html", html, "-o", filepath.Join(dir, "p.json"), good); code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, f := range []string{bomPath, html} {
		if st, err := os.Stat(f); err != nil || st.Size() == 0 {
			t.Errorf("%s not written: %v", f, err)
		}
	}
}

func TestMarkdownFlagRegistered(t *testing.T) {
	root := newRoot()
	for _, name := range []string{"probe", "audit-2027"} {
		c, _, err := root.Find([]string{name})
		if err != nil {
			t.Fatal(err)
		}
		if c.Flags().Lookup("md") == nil {
			t.Errorf("%s has no --md flag", name)
		}
	}
}

func TestMarkdownOutput(t *testing.T) {
	good, bad, roots := fixture(t)
	dir := t.TempDir()
	md := filepath.Join(dir, "s.md")
	if _, code := run(t, "audit-2027", "-q", "--roots", roots, "--md", md, "-o", filepath.Join(dir, "s.html"), good, bad); code != probe.ExitNonCompliant {
		t.Fatalf("exit %d, want 2", code)
	}
	raw, err := os.ReadFile(md)
	if err != nil || !strings.Contains(string(raw), "## Q-Shift March 2027 readiness") || !strings.Contains(string(raw), "| FAIL | 1 |") {
		t.Errorf("markdown = %q, err %v", raw, err)
	}
	out, code := run(t, "probe", "-q", "--roots", roots, "--md", "-", "-o", filepath.Join(dir, "p.json"), good)
	if code != 0 || !strings.Contains(out, "| Target | Verdict |") {
		t.Errorf("probe --md - : exit %d, out %q", code, out)
	}
}

func TestCSVFlag(t *testing.T) {
	c, _, err := newRoot().Find([]string{"audit-2027"})
	if err != nil || c.Flags().Lookup("csv") == nil {
		t.Fatalf("audit-2027 has no --csv flag: %v", err)
	}
	if p, _, err := newRoot().Find([]string{"probe"}); err != nil || p.Flags().Lookup("csv") != nil {
		t.Errorf("probe must not have --csv")
	}
	good, bad, roots := fixture(t)
	dir := t.TempDir()
	out, code := run(t, "audit-2027", "-q", "--roots", roots, "--csv", "-", "-o", filepath.Join(dir, "s.html"), good, bad)
	if code != probe.ExitNonCompliant || !strings.HasPrefix(out, "target,verdict,reason,") {
		t.Errorf("exit %d, out %q", code, out)
	}
}

func TestScanCommand(t *testing.T) {
	dir := t.TempDir()
	clean := filepath.Join(dir, "clean")
	dirty := filepath.Join(dir, "dirty")
	for _, d := range []string{clean, dirty} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	p384 := tlstest.NewCA(t, "P384 Root", "p384", nil)
	p256 := tlstest.NewCA(t, "P256 Root", "p256", nil)
	pemOf := func(c *x509.Certificate) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	if err := os.WriteFile(filepath.Join(clean, "ca.crt"), pemOf(p384.Cert), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirty, "ca.crt"), pemOf(p256.Cert), 0o600); err != nil {
		t.Fatal(err)
	}

	out, code := run(t, "scan", clean)
	if code != 0 || !strings.Contains(out, "1 findings") || !strings.Contains(out, "P-256 CA certificates: 0") {
		t.Fatalf("clean: exit %d\n%s", code, out)
	}

	bomPath := filepath.Join(dir, "cbom.json")
	out, code = run(t, "scan", "--json", "--cbom", bomPath, clean, dirty)
	if code != 2 {
		t.Fatalf("dirty: exit %d, want 2", code)
	}
	var rep struct {
		Summary struct {
			Findings int `json:"findings"`
			P256CA   int `json:"p256CA"`
		} `json:"summary"`
		Findings []struct {
			P256CA bool `json:"p256CA"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil || rep.Summary.Findings != 2 || rep.Summary.P256CA != 1 || len(rep.Findings) != 2 {
		t.Fatalf("json: %v %+v", err, rep)
	}
	if st, err := os.Stat(bomPath); err != nil || st.Size() == 0 {
		t.Errorf("cbom not written: %v", err)
	}

	root := newRoot()
	root.SetArgs([]string{"scan", filepath.Join(dir, "missing")})
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	var ee exitError
	if err := root.Execute(); err == nil || errors.As(err, &ee) {
		t.Fatalf("missing path must be a plain runtime error (exit 1), got %v", err)
	}
}

func TestNoTargets(t *testing.T) {
	root := newRoot()
	root.SetArgs([]string{"probe", "-q"})
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "no targets") {
		t.Fatalf("err = %v", err)
	}
}

func TestPublicOnlyFlag(t *testing.T) {
	good, _, roots := fixture(t)
	dir := t.TempDir()
	for _, args := range [][]string{
		{"probe", "--public-only", "--roots", roots, good},
		{"audit-2027", "--public-only", "--roots", roots, "-o", filepath.Join(dir, "s.html"), "--json", "-", good},
	} {
		out, code := run(t, args...)
		if code != 1 || !strings.Contains(out, "address is not public") {
			t.Errorf("%v: exit %d\n%s", args, code, out)
		}
	}
}
