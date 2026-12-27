package sarif

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/uddeshya-world/qshift/internal/discovery/files"
	"github.com/uddeshya-world/qshift/internal/testutil/tlstest"
)

func schema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	fh, err := os.Open(filepath.Join("schema", "sarif-schema-2.1.0.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	doc, err := jsonschema.UnmarshalJSON(fh)
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource(Schema, doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile(Schema)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func validate(t *testing.T, s *jsonschema.Schema, doc []byte) {
	t.Helper()
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(inst); err != nil {
		t.Fatalf("SARIF 2.1.0 schema validation failed:\n%v", err)
	}
}

func put(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// fixture writes a tree with TLS, IaC, P-256 CA and key findings. It returns
// the directory and the private key body lines.
func fixture(t *testing.T) (string, []string) {
	t.Helper()
	dir := t.TempDir()
	put(t, dir, "nginx/nginx.conf", []byte("http {\n  server {\n    ssl_protocols TLSv1.2;\n  }\n}\n"))
	put(t, dir, "infra/main.tf", []byte("resource \"aws_lb_listener\" \"l\" {\n  protocol = \"HTTPS\"\n  ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-2021-06\"\n}\nresource \"tls_private_key\" \"k\" {\n  algorithm = \"RSA\"\n}\n"))
	ca := tlstest.NewCA(t, "P256 Root", "p256", nil)
	p384 := tlstest.NewCA(t, "P384 Root", "p384", nil)
	put(t, dir, "certs/ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw}))
	put(t, dir, "certs/p384.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p384.Cert.Raw}))
	der, err := x509.MarshalECPrivateKey(ca.Key.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	put(t, dir, "certs/ca.key", keyPEM)
	var body []string
	for _, l := range strings.Split(strings.TrimSpace(string(keyPEM)), "\n") {
		if !strings.HasPrefix(l, "-----") {
			body = append(body, l)
		}
	}
	return dir, body
}

func scan(t *testing.T, dir string) files.Report {
	t.Helper()
	rep, err := files.Scan(context.Background(), "v9.9.9", []string{dir})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func render(t *testing.T, rep files.Report) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := FromScan(rep).WriteJSON(&b); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestFixtureValidatesAgainstSchema(t *testing.T) {
	dir, _ := fixture(t)
	out := render(t, scan(t, dir))
	validate(t, schema(t), out)

	var l Log
	if err := json.Unmarshal(out, &l); err != nil {
		t.Fatal(err)
	}
	run := l.Runs[0]
	if run.Tool.Driver.Name != "qshift" || run.Tool.Driver.Version != "v9.9.9" || run.Tool.Driver.InformationURI != ToolURI {
		t.Errorf("driver = %+v", run.Tool.Driver)
	}
	var ids []string
	for _, r := range run.Tool.Driver.Rules {
		ids = append(ids, r.ID)
		if !strings.HasPrefix(r.HelpURI, "https://") || r.ShortDescription.Text == "" {
			t.Errorf("rule %s: %+v", r.ID, r)
		}
	}
	want := []string{"IAC-CLASSICAL-KEY", "QSHIFT-P256-CA-CERT", "TLSCONF-GROUPS-NO-HYBRID", "TLSCONF-TLS13-DISABLED"}
	if strings.Join(ids, ",") != strings.Join(want, ",") {
		t.Errorf("rules = %v, want %v", ids, want)
	}
	// The P-384 certificate and the key file are inventory, not results.
	if len(run.Results) != 4 {
		t.Errorf("results = %d, want 4: %s", len(run.Results), out)
	}
	for _, r := range run.Results {
		if r.RuleID == RuleP256CA && r.Level != "error" {
			t.Errorf("P-256 level = %s", r.Level)
		}
		uri := r.Locations[0].PhysicalLocation.ArtifactLocation.URI
		if !strings.HasPrefix(uri, "file:///") || strings.Contains(uri, "\\") {
			t.Errorf("uri %q", uri)
		}
	}
}

func TestLevelMapping(t *testing.T) {
	for sev, want := range map[string]string{"high": "error", "medium": "warning", "low": "note", "info": "note", "": "note"} {
		if got := Level(sev); got != want {
			t.Errorf("Level(%q) = %q, want %q", sev, got, want)
		}
	}
}

func TestURI(t *testing.T) {
	for in, want := range map[string]string{
		"./a/b.conf":     "a/b.conf",
		"a/b.conf":       "a/b.conf",
		"/etc/ssl/x.crt": "file:///etc/ssl/x.crt",
		"/a b/x.crt":     "file:///a%20b/x.crt",
	} {
		if got := URI(in); got != want {
			t.Errorf("URI(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSortedAndDeterministic(t *testing.T) {
	dir, _ := fixture(t)
	rep := scan(t, dir)
	a, b := render(t, rep), render(t, scan(t, dir))
	if !bytes.Equal(a, b) {
		t.Error("two runs differ")
	}
	if !bytes.HasSuffix(a, []byte("}\n")) || !bytes.Contains(a, []byte("\n  \"runs\"")) {
		t.Error("want 2-space indent and trailing newline")
	}
	// Reverse the findings: output must not depend on input order.
	rev := rep
	rev.Findings = append([]files.Finding(nil), rep.Findings...)
	sort.SliceStable(rev.Findings, func(i, j int) bool { return i > j })
	if !bytes.Equal(a, render(t, rev)) {
		t.Error("output depends on finding order")
	}
	l := FromScan(rep)
	rs := l.Runs[0].Results
	if !sort.SliceIsSorted(rs, func(i, j int) bool {
		x, y := rs[i], rs[j]
		xu, yu := x.Locations[0].PhysicalLocation.ArtifactLocation.URI, y.Locations[0].PhysicalLocation.ArtifactLocation.URI
		if xu != yu {
			return xu < yu
		}
		if line(x) != line(y) {
			return line(x) < line(y)
		}
		return x.RuleID < y.RuleID
	}) {
		t.Error("results not sorted by uri, line, rule")
	}
	rules := l.Runs[0].Tool.Driver.Rules
	if !sort.SliceIsSorted(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID }) {
		t.Error("rules not sorted")
	}
}

func TestLineZeroHasNoRegion(t *testing.T) {
	dir, _ := fixture(t)
	rep := scan(t, dir)
	var sawZero, sawLine bool
	for _, f := range rep.Findings {
		if f.P256CA && f.Line == 0 {
			t.Fatal("fixture: PEM cert should have a line; adjust test")
		}
	}
	// Force Line 0 on the P-256 finding (e.g. a DER certificate).
	for i := range rep.Findings {
		if rep.Findings[i].P256CA {
			rep.Findings[i].Line = 0
		}
	}
	out := render(t, rep)
	validate(t, schema(t), out)
	for _, r := range FromScan(rep).Runs[0].Results {
		reg := r.Locations[0].PhysicalLocation.Region
		if r.RuleID == RuleP256CA {
			sawZero = true
			if reg != nil {
				t.Errorf("Line 0 must have no region: %+v", reg)
			}
		} else if reg != nil && reg.StartLine > 0 {
			sawLine = true
		}
	}
	if !sawZero || !sawLine {
		t.Errorf("sawZero=%v sawLine=%v", sawZero, sawLine)
	}
}

func TestNoKeyMaterial(t *testing.T) {
	dir, body := fixture(t)
	out := string(render(t, scan(t, dir)))
	if strings.Contains(out, "PRIVATE KEY") || strings.Contains(out, "BEGIN") {
		t.Error("PEM block text in SARIF")
	}
	if len(body) == 0 {
		t.Fatal("fixture key has no body")
	}
	for _, l := range body {
		if strings.Contains(out, l) {
			t.Errorf("key body line %q in SARIF", l)
		}
	}
}

func TestEmptyScan(t *testing.T) {
	out := render(t, scan(t, t.TempDir()))
	validate(t, schema(t), out)
	if !strings.Contains(string(out), `"results": []`) || !strings.Contains(string(out), `"rules": []`) {
		t.Errorf("empty arrays expected:\n%s", out)
	}
}
