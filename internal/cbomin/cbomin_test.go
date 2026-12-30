package cbomin

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/uddeshya-world/qshift/internal/reachability"
)

func load(t *testing.T, name string) *Doc {
	t.Helper()
	d, err := Load(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func byName(d *Doc, name string) *Asset {
	for i := range d.Assets {
		if d.Assets[i].Name == name {
			return &d.Assets[i]
		}
	}
	return nil
}

func TestRealSonarCryptographyExample(t *testing.T) {
	d := load(t, "sonar-cryptography-readme-example.cdx.json")
	if d.SpecVersion != "1.7" || len(d.Assets) != 2 || d.Skipped != 1 {
		t.Fatalf("spec %s assets %d skipped %d", d.SpecVersion, len(d.Assets), d.Skipped)
	}
	aes, mldsa := byName(d, "AES-128"), byName(d, "ML-DSA-44")
	if aes == nil || mldsa == nil {
		t.Fatal("missing asset")
	}
	if aes.Primitive != "block-cipher" || aes.Family != "AES" || aes.ParameterSet != "128" || aes.OID != "2.16.840.1.101.3.4.1" {
		t.Fatalf("aes %+v", aes)
	}
	if aes.KeySize != 128 {
		t.Fatalf("key size from the linked secret-key: %d", aes.KeySize)
	}
	if aes.QuantumVulnerable || mldsa.QuantumVulnerable {
		t.Fatal("AES-128 and ML-DSA are not quantum-vulnerable")
	}
	wantOcc := []Occurrence{{Path: "src/main/java/com/example/CryptoConfig.java", Line: 20, Offset: 46,
		Context: "org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator#<init>()V"}}
	if !reflect.DeepEqual(mldsa.Occurrences, wantOcc) {
		t.Fatalf("occurrences %+v", mldsa.Occurrences)
	}
	for _, a := range d.Assets {
		if a.Reachability != reachability.ReachableStatic {
			t.Fatalf("%s reachability %s", a.Name, a.Reachability)
		}
		if a.NISTQuantumSecurityLevel != nil {
			t.Fatalf("%s: nistQuantumSecurityLevel is absent in the source and must stay nil", a.Name)
		}
	}
}

func TestRealCBOMkitAssessmentExample(t *testing.T) {
	d := load(t, "cbomkit-assessment-example.cdx.json")
	rsa, kem, unk, md5 := byName(d, "RSA-2048"), byName(d, "ML-KEM-768"), byName(d, "Unknown"), byName(d, "MD5")
	if rsa == nil || kem == nil || unk == nil || md5 == nil {
		t.Fatalf("assets %+v", d.Assets)
	}
	// RSA-2048 with primitive pke and no cryptoFunctions: an RSA key, use not stated.
	if !rsa.QuantumVulnerable || rsa.Role != "" || rsa.ParameterSet != "2048" || rsa.KeySize != 2048 {
		t.Fatalf("rsa %+v", rsa)
	}
	if kem.QuantumVulnerable || unk.QuantumVulnerable || md5.QuantumVulnerable {
		t.Fatal("ML-KEM, unknown and MD5 are not flagged as quantum-vulnerable")
	}
	if unk.Primitive != "unknown" || len(unk.Occurrences) != 1 || unk.Occurrences[0].Line != 9 {
		t.Fatalf("unknown %+v", unk)
	}
	if rsa.Occurrences[0].Line != 0 {
		t.Fatal("a missing line stays 0, it is not invented")
	}
}

func TestSynthetic16(t *testing.T) {
	d := load(t, "synthetic-1.6.cdx.json")
	if d.SpecVersion != "1.6" {
		t.Fatal(d.SpecVersion)
	}
	wantWarn := []string{
		`component "Weird": unknown assetType "post-quantum-widget" skipped`,
		`duplicate bom-ref "rsa-sig": later component ignored`,
	}
	if !reflect.DeepEqual(d.Warnings, wantWarn) {
		t.Fatalf("warnings %q", d.Warnings)
	}
	if len(d.Assets) != 7 {
		t.Fatalf("%d assets", len(d.Assets))
	}
	rsa := byName(d, "SHA256withRSA")
	if rsa == nil {
		t.Fatal("rsa missing: the first of the duplicate bom-refs must win")
	}
	if !rsa.QuantumVulnerable || rsa.Role != RoleSignature || !rsa.Jose || rsa.Family != "RSA" || rsa.KeySize != 3072 || rsa.OID != "1.2.840.113549.1.1.11" {
		t.Fatalf("rsa %+v", rsa)
	}
	ecdh := byName(d, "ECDH")
	if !ecdh.QuantumVulnerable || ecdh.Role != RoleKeyExchange || ecdh.Curve != "secp256r1" || ecdh.Jose {
		t.Fatalf("ecdh %+v", ecdh)
	}
	if ecdh.Occurrences[0].Line != 3 || ecdh.Occurrences[1].Line != 12 {
		t.Fatalf("occurrences not sorted: %+v", ecdh.Occurrences)
	}
	if ed := byName(d, "Ed25519"); !ed.QuantumVulnerable || ed.Role != RoleSignature {
		t.Fatalf("ed %+v", ed)
	}
	for _, n := range []string{"ML-KEM-768", "ML-DSA-65", "AES-128", "SHA-1"} {
		if byName(d, n).QuantumVulnerable {
			t.Fatalf("%s must not be quantum-vulnerable", n)
		}
	}
	if m := byName(d, "ML-KEM-768"); m.NISTQuantumSecurityLevel == nil || *m.NISTQuantumSecurityLevel != 3 {
		t.Fatal("document-supplied level lost")
	}
}

func TestSynthetic17Sparse(t *testing.T) {
	d := load(t, "synthetic-1.7-sparse.cdx.json")
	if len(d.Assets) != 5 {
		t.Fatalf("%d assets (nested components are read too)", len(d.Assets))
	}
	bare := byName(d, "RSA")
	if bare == nil || !bare.QuantumVulnerable || bare.Role != "" || bare.Primitive != "" || bare.Family != "" {
		t.Fatalf("bare RSA: vulnerable by name, role undetermined, nothing invented: %+v", bare)
	}
	if dh := byName(d, "DH"); !dh.QuantumVulnerable || dh.Role != RoleKeyExchange {
		t.Fatalf("dh %+v", dh)
	}
	ec := byName(d, "ECDSA-P256")
	if ec.Curve != "nist/P-256" || ec.OID != "1.2.840.10045.4.3.2" || ec.ClassicalSecurityLevel == nil || *ec.ClassicalSecurityLevel != 128 || ec.Role != RoleSignature {
		t.Fatalf("ec %+v", ec)
	}
	if byName(d, "SLH-DSA-SHA2-128s").QuantumVulnerable || byName(d, "container").QuantumVulnerable {
		t.Fatal("false positive")
	}
}

func TestRejectsUnsupported(t *testing.T) {
	if _, err := Load(filepath.Join("testdata", "synthetic-1.5.cdx.json")); err == nil || !strings.Contains(err.Error(), "1.5") {
		t.Fatalf("1.5 must be rejected: %v", err)
	}
	for _, bad := range []string{`{}`, `not json`, `{"bomFormat":"SPDX","specVersion":"1.7"}`} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	if _, err := Load(filepath.Join("testdata", "nope.json")); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestDeterministicAndMerge(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "synthetic-1.6.cdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := Parse(data)
	b, _ := Parse(data)
	if !reflect.DeepEqual(a, b) {
		t.Fatal("parse is not deterministic")
	}
	for i := 1; i < len(a.Assets); i++ {
		if a.Assets[i-1].Ref >= a.Assets[i].Ref {
			t.Fatal("assets not sorted by ref, or duplicated")
		}
	}
	if m := Merge(a, b); len(m) != len(a.Assets) {
		t.Fatalf("merging a document with itself must not duplicate: %d vs %d", len(m), len(a.Assets))
	}
}

func TestClassifyTable(t *testing.T) {
	two := 2
	for _, c := range []struct {
		a    Asset
		qv   bool
		role string
	}{
		{Asset{Name: "RSA-2048", Primitive: "pke"}, true, ""},
		{Asset{Name: "RSA", Primitive: "pke", CryptoFunctions: []string{"keygen"}}, true, ""},
		{Asset{Name: "RSA", Primitive: "pke", CryptoFunctions: []string{"encrypt", "decrypt"}}, true, RoleKeyExchange},
		{Asset{Name: "RSA", Primitive: "pke", CryptoFunctions: []string{"sign"}}, true, RoleSignature},
		{Asset{Name: "RSA", CryptoFunctions: []string{"Verify"}}, true, RoleSignature},
		{Asset{Name: "RSA", CryptoFunctions: []string{"sign", "decrypt"}}, true, ""},
		{Asset{Name: "ECDH", Primitive: "pke"}, true, RoleKeyExchange},
		{Asset{Name: "ECDSA", Primitive: "signature", CryptoFunctions: []string{"keygen"}}, true, RoleSignature},
		{Asset{Name: "X25519", Primitive: "key-agree"}, true, RoleKeyExchange},
		{Asset{Name: "X25519"}, true, RoleKeyExchange},
		{Asset{Name: "DSA", Primitive: "signature"}, true, RoleSignature},
		{Asset{Name: "k", Primitive: "signature", Curve: "nist/P-256"}, true, RoleSignature},
		{Asset{Name: "ML-DSA-44", Family: "ML-DSA"}, false, ""},
		{Asset{Name: "SLH-DSA", Primitive: "signature"}, false, ""},
		{Asset{Name: "X25519MLKEM768", Primitive: "kem"}, false, ""},
		{Asset{Name: "AES-128", Primitive: "block-cipher"}, false, ""},
		{Asset{Name: "SHA-256", Primitive: "hash"}, false, ""},
		{Asset{Name: "RSA-2048", NISTQuantumSecurityLevel: &two}, false, ""},
	} {
		a := c.a
		Classify(&a)
		if a.QuantumVulnerable != c.qv || a.Role != c.role {
			t.Errorf("%s: got qv=%v role=%q", c.a.Name, a.QuantumVulnerable, a.Role)
		}
	}
	// A JWS id alone names no family: it sets Jose, not quantum-vulnerability.
	es := Asset{Name: "ES256"}
	Classify(&es)
	if es.QuantumVulnerable || !es.Jose {
		t.Fatalf("ES256: %+v", es)
	}
}

// A real sonar-cryptography scan (cbomkit-action v2.4.0 on PyJWT): CycloneDX
// 1.6, RSA with primitive pke and cryptoFunctions [keygen] at four places where
// PyJWT builds RS256 keys from a JWK. The use is not stated, so no role.
func TestRealCBOMkitScanPyJWT(t *testing.T) {
	d := load(t, "cbomkit-action-pyjwt.cdx.json")
	rsa := byName(d, "RSA")
	if rsa == nil || len(d.Assets) != 1 {
		t.Fatalf("assets %+v", d.Assets)
	}
	if !rsa.QuantumVulnerable || rsa.Role != "" || rsa.OID != "1.2.840.113549.1.1.1" || len(rsa.Occurrences) != 4 {
		t.Fatalf("rsa %+v", rsa)
	}
	if o := rsa.Occurrences[0]; o.Path != "work/jwt/algorithms.py" || o.Line != 648 || o.Context != "RSAPublicNumbers" {
		t.Fatalf("occurrence %+v", o)
	}
}
