package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/uddeshya-world/qshift/internal/testutil/tlstest"
)

// runErr runs the CLI and returns stdout, the exit code and any plain error.
func runErr(args ...string) (string, int, error) {
	var out, errb bytes.Buffer
	root := newRoot()
	root.SetArgs(args)
	root.SetOut(&out)
	root.SetErr(&errb)
	err := root.ExecuteContext(context.Background())
	if ee, ok := err.(exitError); ok {
		return out.String(), ee.code, nil
	}
	if err != nil {
		return out.String(), 1, err
	}
	return out.String(), 0, nil
}

// evidenceInputs writes real probe.json, scan.json and correlated.json.
func evidenceInputs(t *testing.T) (probeJSON, scanJSON, corrJSON string) {
	t.Helper()
	root := tlstest.NewCA(t, "Ev Root", "p384", nil)
	inter := tlstest.NewCA(t, "Ev P256 Inter", "p256", &root)
	leaf, key := tlstest.NewLeaf(t, inter, time.Now().Add(2*365*24*time.Hour))
	addr := tlstest.StartTLS(t, []*x509.Certificate{leaf, inter.Cert}, key, nil)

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

	probeJSON = filepath.Join(dir, "probe.json")
	if _, code, err := runErr("probe", "-q", "--roots", rootsPath, "-o", probeJSON, addr); err != nil || (code != 0 && code != 2) {
		t.Fatalf("probe: %d %v", code, err)
	}
	out, code, err := runErr("scan", "--json", filepath.Join(dir, "site"))
	if err != nil || (code != 0 && code != 2) {
		t.Fatalf("scan: %d %v", code, err)
	}
	scanJSON = write("scan.json", []byte(out))
	out, code, err = runErr("correlate", "--probe", probeJSON, "--scan", scanJSON, "--json")
	if err != nil || code != 0 {
		t.Fatalf("correlate: %d %v", code, err)
	}
	corrJSON = write("correlated.json", []byte(out))
	return
}

func cbomSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	for _, f := range []string{"bom-1.7.schema.json", "spdx.schema.json", "jsf-0.82.schema.json", "cryptography-defs.schema.json"} {
		fh, err := os.Open(filepath.Join("..", "..", "internal", "cbom", "schema", f))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(fh)
		_ = fh.Close()
		if err != nil {
			t.Fatal(err)
		}
		if err := c.AddResource("http://cyclonedx.org/schema/"+f, doc); err != nil {
			t.Fatal(err)
		}
	}
	s, err := c.Compile("http://cyclonedx.org/schema/bom-1.7.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func validateCBOM(t *testing.T, s *jsonschema.Schema, path string) {
	t.Helper()
	fh, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	inst, err := jsonschema.UnmarshalJSON(fh)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(inst); err != nil {
		t.Fatalf("%s fails CycloneDX 1.7 validation:\n%v", path, err)
	}
}

func TestEvidencePackEndToEnd(t *testing.T) {
	probeJSON, scanJSON, corrJSON := evidenceInputs(t)
	schema := cbomSchema(t)
	now := "2026-12-27T10:00:00Z"
	base := t.TempDir()

	packA, zipA := filepath.Join(base, "a"), filepath.Join(base, "a.zip")
	if _, code, err := runErr("evidence", "--probe", probeJSON, "--scan", scanJSON, "--correlate", corrJSON,
		"--out", packA, "--zip", zipA, "--org", "Example Org", "--now", now); err != nil || code != 0 {
		t.Fatalf("evidence: %d %v", code, err)
	}
	for _, f := range []string{"cbom.json", "scorecard.html", "scorecard.md", "scorecard.csv", "plan.json", "plan.html",
		"inputs/probe.json", "inputs/scan.json", "inputs/correlate.json", "README.txt", "MANIFEST.sha256"} {
		if _, err := os.Stat(filepath.Join(packA, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	validateCBOM(t, schema, filepath.Join(packA, "cbom.json"))

	// Inputs are copied byte for byte.
	for name, src := range map[string]string{"probe": probeJSON, "scan": scanJSON, "correlate": corrJSON} {
		want, _ := os.ReadFile(src)
		got, _ := os.ReadFile(filepath.Join(packA, "inputs", name+".json"))
		if !bytes.Equal(want, got) {
			t.Errorf("inputs/%s.json differs from the original", name)
		}
	}
	// The merged CBOM carries scan evidence.
	cb, _ := os.ReadFile(filepath.Join(packA, "cbom.json"))
	if !strings.Contains(string(cb), "qshift:reachability") {
		t.Error("probe+scan CBOM should be the merged correlation CBOM")
	}

	if out, code, err := runErr("evidence", "verify", packA); err != nil || code != 0 || !strings.Contains(out, "ok:") {
		t.Fatalf("verify: %q %d %v", out, code, err)
	}

	// Same inputs and --now: identical pack and zip.
	packB, zipB := filepath.Join(base, "b"), filepath.Join(base, "b.zip")
	if _, _, err := runErr("evidence", "--probe", probeJSON, "--scan", scanJSON, "--correlate", corrJSON,
		"--out", packB, "--zip", zipB, "--org", "Example Org", "--now", now); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"cbom.json", "plan.json", "plan.html", "scorecard.html", "README.txt", "MANIFEST.sha256"} {
		a, _ := os.ReadFile(filepath.Join(packA, f))
		b, _ := os.ReadFile(filepath.Join(packB, f))
		if !bytes.Equal(a, b) {
			t.Errorf("%s is not reproducible", f)
		}
	}
	// The zip differs only by its name-derived root folder, so compare sizes of the same-named copy.
	zc := filepath.Join(base, "c.zip")
	if _, _, err := runErr("evidence", "--probe", probeJSON, "--scan", scanJSON, "--correlate", corrJSON,
		"--out", filepath.Join(base, "c"), "--zip", zc, "--org", "Example Org", "--now", now); err != nil {
		t.Fatal(err)
	}
	za, _ := os.ReadFile(zipA)
	zcb, _ := os.ReadFile(zc)
	if len(za) != len(zcb) {
		t.Errorf("zips of identical packs differ in size: %d vs %d", len(za), len(zcb))
	}

	// Tampering: exit 2.
	if err := os.WriteFile(filepath.Join(packA, "cbom.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, code, err := runErr("evidence", "verify", packA); err != nil || code != 2 || !strings.Contains(out, "FAILED cbom.json") {
		t.Fatalf("tampered verify: %q %d %v", out, code, err)
	}
	// Unreadable manifest: exit 1.
	if _, code, err := runErr("evidence", "verify", filepath.Join(base, "nonexistent")); err == nil || code != 1 {
		t.Fatalf("verify on a missing dir: %d %v", code, err)
	}
}

func TestEvidenceScanOnlyAndProbeOnlyCBOMValidate(t *testing.T) {
	probeJSON, scanJSON, _ := evidenceInputs(t)
	schema := cbomSchema(t)
	base := t.TempDir()
	for name, args := range map[string][]string{
		"probe": {"--probe", probeJSON},
		"scan":  {"--scan", scanJSON},
	} {
		out := filepath.Join(base, name)
		if _, _, err := runErr(append([]string{"evidence", "--out", out, "--now", "2026-12-27T10:00:00Z"}, args...)...); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		validateCBOM(t, schema, filepath.Join(out, "cbom.json"))
		if _, err := os.Stat(filepath.Join(out, "plan.json")); err == nil {
			t.Errorf("%s: a plan needs probe+scan or a correlation report", name)
		}
	}
	if _, err := os.Stat(filepath.Join(base, "scan", "scorecard.html")); err == nil {
		t.Error("scan-only pack must not contain a scorecard")
	}
}

func TestEvidenceFlagErrors(t *testing.T) {
	probeJSON, _, _ := evidenceInputs(t)
	out := filepath.Join(t.TempDir(), "p")
	if _, _, err := runErr("evidence", "--out", out); err == nil {
		t.Error("no inputs must fail")
	}
	if _, _, err := runErr("evidence", "--probe", probeJSON, "--out", out, "--framework", "NOPE-1"); err == nil || !strings.Contains(err.Error(), "available:") {
		t.Errorf("unknown framework must list available ids: %v", err)
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("nothing may be written when --framework is unknown")
	}
	if _, _, err := runErr("evidence", "--probe", probeJSON, "--out", out, "--now", "yesterday"); err == nil {
		t.Error("bad --now must fail")
	}
}

func TestEvidenceSourceDateEpoch(t *testing.T) {
	probeJSON, _, _ := evidenceInputs(t)
	t.Setenv("SOURCE_DATE_EPOCH", "1798365600") // 2026-12-27T10:00:00Z
	out := filepath.Join(t.TempDir(), "p")
	if _, _, err := runErr("evidence", "--probe", probeJSON, "--out", out); err != nil {
		t.Fatal(err)
	}
	rd, _ := os.ReadFile(filepath.Join(out, "README.txt"))
	if !strings.Contains(string(rd), "2026-12-27T10:00:00Z") {
		t.Errorf("SOURCE_DATE_EPOCH ignored:\n%s", rd)
	}
}
