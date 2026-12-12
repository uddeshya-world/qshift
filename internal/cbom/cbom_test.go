package cbom

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/uddeshya-world/qshift/internal/deadlines"
	"github.com/uddeshya-world/qshift/internal/discovery/probe"
	"github.com/uddeshya-world/qshift/internal/testutil/tlstest"
)

// schema compiles the vendored CycloneDX 1.7.2 schema (see schema/SOURCE.txt)
// with format assertions on. No network access.
func schema(t *testing.T) *jsonschema.Schema {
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

func validate(t *testing.T, s *jsonschema.Schema, doc []byte) {
	t.Helper()
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(inst); err != nil {
		t.Fatalf("CycloneDX 1.7 schema validation failed:\n%v", err)
	}
}

// checkRefs asserts every bom-ref the document points at exists.
func checkRefs(t *testing.T, b BOM) {
	t.Helper()
	have := map[string]bool{}
	for _, c := range b.Components {
		if have[c.BOMRef] {
			t.Errorf("duplicate bom-ref %s", c.BOMRef)
		}
		have[c.BOMRef] = true
	}
	need := func(from, ref string) {
		if !have[ref] {
			t.Errorf("%s points at missing bom-ref %q", from, ref)
		}
	}
	for _, d := range b.Dependencies {
		need("dependency", d.Ref)
		for _, r := range d.DependsOn {
			need(d.Ref, r)
		}
	}
	for _, c := range b.Components {
		cp := c.CryptoProperties
		if p := cp.ProtocolProperties; p != nil {
			for _, r := range p.RelatedCryptographicAssets {
				need(c.BOMRef, r.Ref)
			}
			for _, s := range p.CipherSuites {
				for _, a := range s.Algorithms {
					need(c.BOMRef, a)
				}
			}
		}
		if p := cp.CertificateProperties; p != nil {
			need(c.BOMRef, p.SignatureAlgorithmRef)
			need(c.BOMRef, p.SubjectPublicKeyRef)
		}
		if p := cp.RelatedCryptoMaterialProperties; p != nil && p.AlgorithmRef != "" { // optional: unknown for encrypted keys
			need(c.BOMRef, p.AlgorithmRef)
		}
		for _, p := range c.Properties {
			if p.Name == "qshift:certificate:issuer-ref" {
				need(c.BOMRef, p.Value)
			}
		}
	}
}

func render(t *testing.T, b BOM) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := b.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// liveReport probes real local TLS servers: a P-256-CA chain with hybrid PQC
// and a classical-only P-384 chain.
func liveReport(t *testing.T) probe.Report {
	t.Helper()
	root := tlstest.NewCA(t, "Root", "p384", nil)
	p256 := tlstest.NewCA(t, "P256 Inter", "p256", &root)
	p384 := tlstest.NewCA(t, "P384 Inter", "p384", &root)
	l1, k1 := tlstest.NewLeaf(t, p256, time.Now().Add(400*24*time.Hour))
	l2, k2 := tlstest.NewLeaf(t, p384, time.Now().Add(400*24*time.Hour))
	a1 := tlstest.StartTLS(t, []*x509.Certificate{l1, p256.Cert}, k1, nil)
	a2 := tlstest.StartTLS(t, []*x509.Certificate{l2, p384.Cert}, k2, []tls.CurveID{tls.X25519})

	targets, err := probe.NormalizeTargets([]string{a1, a2, "127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	res := probe.ProbeAll(context.Background(), targets, probe.Options{Timeout: 2 * time.Second, Roots: tlstest.Pool(root.Cert)}, 4)
	return probe.NewReport("test", "custom", time.Now(), deadlines.ChromeP256CADistrust, res)
}

func TestCBOMFromLiveProbeIsSchemaValid(t *testing.T) {
	rep := liveReport(t)
	b := FromProbe(rep)
	validate(t, schema(t), render(t, b))
	checkRefs(t, b)

	var protocols, certs, keys int
	for _, c := range b.Components {
		switch c.CryptoProperties.AssetType {
		case "protocol":
			protocols++
			cs := c.CryptoProperties.ProtocolProperties.CipherSuites[0]
			if len(cs.TLSGroups) == 0 || len(cs.Identifiers) != 2 || len(cs.Algorithms) != 2 {
				t.Errorf("%s cipher suite incomplete: %+v", c.BOMRef, cs)
			}
			if cs.TLSSignatureSchemes[0] != "ecdsa_secp256r1_sha256" {
				t.Errorf("signature schemes %v", cs.TLSSignatureSchemes)
			}
		case "certificate":
			certs++
		case "related-crypto-material":
			keys++
		}
	}
	if protocols != 2 { // the unreachable endpoint produces no protocol asset
		t.Errorf("protocols = %d, want 2", protocols)
	}
	if certs != 5 || keys != 5 { // 2 leaves + 2 intermediates + 1 root, one key each
		t.Errorf("certs = %d keys = %d, want 5/5", certs, keys)
	}

	js := string(render(t, b))
	for _, want := range []string{
		`"name": "X25519MLKEM768"`, `"nistQuantumSecurityLevel": 3`,
		`"tlsGroups": [`, `"x25519"`, `"SecP384r1MLKEM1024"`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("CBOM missing %s", want)
		}
	}
	props := map[string]bool{}
	for _, c := range b.Components {
		for _, p := range c.Properties {
			props[p.Name+"="+p.Value] = true
		}
	}
	for _, p := range b.Metadata.Properties {
		props[p.Name+"="+p.Value] = true
	}
	for _, want := range []string{"qshift:chrome-p256-ca-2027:status=FAIL", "qshift:chrome-p256-ca-2027:status=PASS",
		"qshift:certificate:p256-ca=true", "qshift:summary:unreachable=1", "qshift:pqc:hybrid-supported=false"} {
		if !props[want] {
			t.Errorf("missing property %s", want)
		}
	}
	if strings.Contains(js, "PRIVATE KEY") {
		t.Fatal("private key material in CBOM")
	}
}

func TestCBOMCoversLegacyAndUnknownAlgorithms(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	leaf := probe.CertInfo{Subject: "legacy.example", Issuer: "Legacy CA", KeyAlgorithm: "RSA-2048", KeyBits: 2048, SignatureAlgorithm: "SHA1-RSA",
		NotBefore: now, NotAfter: now.AddDate(1, 0, 0), SHA256: "aa", PublicKeySHA256: "a1", SerialNumber: "1f"}
	ca := probe.CertInfo{Subject: "Legacy CA", Issuer: "Legacy CA", IsCA: true, KeyAlgorithm: "UNKNOWN(DSA)", SignatureAlgorithm: "Some-New-Alg",
		NotBefore: now, NotAfter: now.AddDate(10, 0, 0), SHA256: "bb", PublicKeySHA256: "b1", SerialNumber: "2"}
	rep := probe.NewReport("test", "system", now, deadlines.ChromeP256CADistrust, []probe.Result{{
		Target: "legacy.example:443",
		TLS: &probe.TLSInfo{Version: "TLS 1.2", CipherSuite: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", CipherSuiteID: 0xC012,
			NegotiatedGroup: "CurveP256"},
		PQC:     &probe.PQC{Groups: []probe.GroupResult{{Group: "X25519MLKEM768"}}},
		Chain:   &probe.Chain{Served: []probe.CertInfo{leaf, ca}, VerifyError: "unknown authority"},
		Mar2027: &probe.Mar2027{Status: probe.StatusUnknown},
	}})
	b := FromProbe(rep)
	validate(t, schema(t), render(t, b))
	checkRefs(t, b)
	js := string(render(t, b))
	for _, want := range []string{`"3DES-EDE-CBC"`, `"SHA-1"`, `"0xC0"`, `"0x12"`, `"secp256r1"`, `"version": "1.2"`} {
		if !strings.Contains(js, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(js, "tlsSignatureSchemes") {
		t.Error("signature scheme must not be guessed for TLS 1.2 / RSA")
	}
}

func TestCBOMIsDeterministic(t *testing.T) {
	rep := liveReport(t)
	a, b := render(t, FromProbe(rep)), render(t, FromProbe(rep))
	if !bytes.Equal(a, b) {
		t.Fatal("same input produced different CBOM bytes")
	}
	var doc BOM
	if err := json.Unmarshal(a, &doc); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < len(doc.Components); i++ {
		if doc.Components[i-1].BOMRef >= doc.Components[i].BOMRef {
			t.Fatalf("components not sorted at %d", i)
		}
	}
}

// TestValidateFile validates an existing CBOM: QSHIFT_CBOM=path go test -run TestValidateFile
func TestValidateFile(t *testing.T) {
	path := os.Getenv("QSHIFT_CBOM")
	if path == "" {
		t.Skip("set QSHIFT_CBOM to validate a file")
	}
	doc, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	validate(t, schema(t), doc)
	var b BOM
	if err := json.Unmarshal(doc, &b); err != nil {
		t.Fatal(err)
	}
	checkRefs(t, b)
	t.Logf("%s: valid CycloneDX %s, %d components", path, b.SpecVersion, len(b.Components))
}

// The blueprint's sample CBOM (§2.6A) uses "algorithmFamily": "RSA", which is
// not in the CycloneDX 1.7 enum. Guard that the validator really rejects it.
func TestSchemaRejectsInvalidFamily(t *testing.T) {
	bad := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[{
	  "type":"cryptographic-asset","bom-ref":"crypto/algorithm/rsa-2048","name":"RSA-2048",
	  "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"pke","algorithmFamily":"RSA","nistQuantumSecurityLevel":0}}}]}`)
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(bad))
	if err != nil {
		t.Fatal(err)
	}
	if err := schema(t).Validate(inst); err == nil {
		t.Fatal(`schema accepted algorithmFamily "RSA"; validator is not enforcing enums`)
	}
}
