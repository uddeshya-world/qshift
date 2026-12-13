package cbom_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/uddeshya-world/qshift/internal/cbom"
	"github.com/uddeshya-world/qshift/internal/correlate"
	"github.com/uddeshya-world/qshift/internal/deadlines"
	"github.com/uddeshya-world/qshift/internal/discovery/files"
	"github.com/uddeshya-world/qshift/internal/discovery/probe"
	"github.com/uddeshya-world/qshift/internal/testutil/tlstest"
)

func compileSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	for _, f := range []string{"bom-1.7.schema.json", "spdx.schema.json", "jsf-0.82.schema.json", "cryptography-defs.schema.json"} {
		fh, err := os.Open(filepath.Join("schema", f))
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

func props(c cbom.Component, name string) []string {
	var out []string
	for _, p := range c.Properties {
		if p.Name == name {
			out = append(out, p.Value)
		}
	}
	return out
}

// TestCorrelateEndToEnd serves a certificate from a local TLS server, writes
// the same certificate, its key and an nginx config to disk, then probes,
// scans and correlates.
func TestCorrelateEndToEnd(t *testing.T) {
	root := tlstest.NewCA(t, "E2E Root", "p384", nil)
	inter := tlstest.NewCA(t, "E2E Inter", "p384", &root)
	leaf, key := tlstest.NewLeaf(t, inter, time.Now().Add(400*24*time.Hour))
	addr := tlstest.StartTLS(t, []*x509.Certificate{leaf, inter.Cert}, key, nil)
	_, port, _ := net.SplitHostPort(addr)

	dir := t.TempDir()
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pemOf := func(typ string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}) }
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	write("api.crt", pemOf("CERTIFICATE", leaf.Raw))
	write("api.key", pemOf("PRIVATE KEY", pkcs8))
	write("inter.crt", pemOf("CERTIFICATE", inter.Cert.Raw))
	write("stray.crt", pemOf("CERTIFICATE", root.Cert.Raw)) // never served: not part of the chain
	write("site.conf", []byte("server {\n    listen 443 ssl;\n    server_name localhost;\n    ssl_protocols TLSv1.2;\n}\n"))

	targets, err := probe.NormalizeTargets([]string{addr, "localhost:" + port})
	if err != nil {
		t.Fatal(err)
	}
	res := probe.ProbeAll(context.Background(), targets, probe.Options{Timeout: 3 * time.Second, Roots: tlstest.Pool(root.Cert)}, 2)
	pr := probe.NewReport("test", "custom", time.Now(), deadlines.ChromeP256CADistrust, res)
	sr, err := files.Scan(context.Background(), "test", []string{dir})
	if err != nil {
		t.Fatal(err)
	}

	rep := correlate.Correlate(pr, sr)
	if len(rep.Endpoints) != 2 {
		t.Fatalf("endpoints = %+v", rep.Endpoints)
	}
	var ip, name correlate.Endpoint
	for _, e := range rep.Endpoints {
		if e.Host == "localhost" {
			name = e
		} else {
			ip = e
		}
	}
	has := func(e correlate.Endpoint, file, kind, match, conf string) bool {
		for _, c := range e.Correlations {
			if strings.HasSuffix(c.Path, file) && c.Kind == kind && c.Match == match && c.Confidence == conf {
				return true
			}
		}
		return false
	}
	for _, e := range []correlate.Endpoint{ip, name} {
		if !has(e, "api.crt", "certificate", "cert-sha256", "high") ||
			!has(e, "inter.crt", "certificate", "cert-sha256", "high") ||
			!has(e, "api.key", "private-key", "spki", "high") {
			t.Errorf("%s: missing wire matches: %+v", e.Target, e.Correlations)
		}
		for _, c := range e.Correlations {
			if strings.HasSuffix(c.Path, "stray.crt") {
				t.Errorf("%s: unserved certificate matched: %+v", e.Target, c)
			}
		}
	}
	if !has(name, "site.conf", "hostnames", "hostname", "medium") || !has(name, "site.conf", "tls-config", "hostname", "medium") {
		t.Errorf("localhost: missing server block association: %+v", name.Correlations)
	}
	if has(ip, "site.conf", "hostnames", "hostname", "medium") || has(ip, "site.conf", "tls-config", "hostname", "medium") {
		t.Errorf("IP-literal target must not hostname-match: %+v", ip.Correlations)
	}
	if rep.Summary.FindingsUnmatched != 1 {
		t.Errorf("summary = %+v, unmatched = %+v", rep.Summary, rep.Unmatched)
	}

	// Merged CBOM: schema-valid, deduplicated, annotated.
	bom := cbom.FromCorrelation(pr, sr, rep.Annotations())
	var buf bytes.Buffer
	if err := bom.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if err := compileSchema(t).Validate(inst); err != nil {
		t.Fatalf("merged CBOM fails the CycloneDX 1.7 schema:\n%v", err)
	}
	have := map[string]cbom.Component{}
	for _, c := range bom.Components {
		if _, dup := have[c.BOMRef]; dup {
			t.Errorf("duplicate bom-ref %s", c.BOMRef)
		}
		have[c.BOMRef] = c
	}
	for _, d := range bom.Dependencies {
		if _, ok := have[d.Ref]; !ok {
			t.Errorf("dependency from missing %s", d.Ref)
		}
		for _, to := range d.DependsOn {
			if _, ok := have[to]; !ok {
				t.Errorf("dependency %s -> missing %s", d.Ref, to)
			}
		}
	}

	leafC, ok := have["crypto/certificate/sha256:"+probe.DescribeCert(leaf).SHA256]
	if !ok {
		t.Fatal("served leaf missing from merged CBOM")
	}
	if got := props(leafC, "qshift:reachability"); len(got) != 1 || got[0] != "REACHABLE_PRODUCTION" {
		t.Errorf("leaf reachability = %v", got)
	}
	wantCorr := []string{"cert-sha256 " + addr, "cert-sha256 localhost:" + port}
	if got := props(leafC, "qshift:correlation"); strings.Join(got, "|") != strings.Join(sortedCopy(wantCorr), "|") {
		t.Errorf("leaf correlations = %v, want %v", got, sortedCopy(wantCorr))
	}
	if leafC.Evidence == nil || len(leafC.Evidence.Occurrences) != 1 || !strings.HasSuffix(leafC.Evidence.Occurrences[0].Location, "api.crt") {
		t.Errorf("leaf evidence = %+v", leafC.Evidence)
	}
	spki := probe.DescribeCert(leaf).PublicKeySHA256
	keyC := have["crypto/key/private/spki-sha256:"+spki]
	if got := props(keyC, "qshift:reachability"); len(got) != 1 || got[0] != "REACHABLE_PRODUCTION" {
		t.Errorf("private key reachability = %v (%+v)", got, keyC)
	}
	if got := props(keyC, "qshift:correlation"); len(got) != 2 || !strings.HasPrefix(got[0], "spki ") {
		t.Errorf("private key correlations = %v", got)
	}
	stray := have["crypto/certificate/sha256:"+probe.DescribeCert(root.Cert).SHA256]
	if got := props(stray, "qshift:reachability"); len(got) != 1 || got[0] != "UNKNOWN" {
		t.Errorf("unserved cert reachability = %v", got)
	}
	if got := props(stray, "qshift:correlation"); len(got) != 0 {
		t.Errorf("unserved cert has correlations %v", got)
	}
	if _, ok := have["crypto/protocol/tls/"+addr]; !ok {
		t.Error("endpoint protocol component missing from merged CBOM")
	}
	// Probe-only components (algorithms, the endpoint) carry no reachability.
	if got := props(have["crypto/protocol/tls/"+addr], "qshift:reachability"); len(got) != 0 {
		t.Errorf("protocol component reachability = %v", got)
	}
	for _, c := range bom.Components {
		for _, v := range props(c, "qshift:reachability") {
			switch v {
			case "REACHABLE_PRODUCTION", "REACHABLE_STATIC", "DORMANT_LIBRARY", "UNKNOWN":
			default:
				t.Errorf("%s: bad reachability %q", c.BOMRef, v)
			}
		}
		if strings.Contains(c.BOMRef, "tls-config") {
			t.Errorf("config finding leaked into the CBOM: %s", c.BOMRef)
		}
	}

	// Determinism: same inputs, same bytes.
	var again bytes.Buffer
	if err := cbom.FromCorrelation(pr, sr, correlate.Correlate(pr, sr).Annotations()).WriteJSON(&again); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), again.Bytes()) {
		t.Error("merged CBOM differs between runs")
	}
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}
