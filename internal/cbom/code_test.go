package cbom_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/uddeshya-world/qshift/internal/cbom"
	"github.com/uddeshya-world/qshift/internal/correlate"
	"github.com/uddeshya-world/qshift/internal/discovery/files"
	"github.com/uddeshya-world/qshift/internal/discovery/probe"
)

// TestIngestedCodeAssetsRoundTripIntoSchemaValidCBOM ingests CBOMkit CBOMs (1.6
// and 1.7, real and synthetic) and checks the 1.7 output validates against the
// vendored 1.7.2 schema, keeps the source locations as evidence.occurrences, and
// drops values outside the 1.7 enums (the 1.6 family "RSA", a free-text curve)
// instead of approximating them.
func TestIngestedCodeAssetsRoundTripIntoSchemaValidCBOM(t *testing.T) {
	code, _, err := correlate.LoadCode([]string{
		"../cbomin/testdata/synthetic-1.6.cdx.json",
		"../cbomin/testdata/synthetic-1.7-sparse.cdx.json",
		"../cbomin/testdata/cbomkit-assessment-example.cdx.json",
		"../cbomin/testdata/sonar-cryptography-readme-example.cdx.json",
	})
	if err != nil {
		t.Fatal(err)
	}
	pr, sr := probe.Report{Tool: "qshift", Results: []probe.Result{}}, files.Report{Tool: "qshift scan", Findings: []files.Finding{}}
	rep := correlate.WithCode(correlate.Correlate(pr, sr), code)
	doc := cbom.AddCode(cbom.FromCorrelation(pr, sr, rep.Annotations()), rep.CodeAssets)

	var buf bytes.Buffer
	if err := doc.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if err := compileSchema(t).Validate(inst); err != nil {
		t.Fatalf("CBOM with code assets fails the CycloneDX 1.7 schema:\n%v", err)
	}

	var out cbom.BOM
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Components) != len(code) {
		t.Fatalf("%d components for %d code assets", len(out.Components), len(code))
	}
	for i, c := range out.Components {
		if i > 0 && out.Components[i-1].BOMRef >= c.BOMRef {
			t.Fatal("components not sorted by bom-ref")
		}
		if got := props(c, "qshift:reachability"); len(got) != 1 || got[0] != "REACHABLE_STATIC" {
			t.Fatalf("%s reachability %v", c.Name, got)
		}
		if c.Name == "SHA256withRSA" {
			ap := c.CryptoProperties.AlgorithmProperties
			if ap.AlgorithmFamily != "" {
				t.Fatalf(`1.6 family "RSA" is not in the 1.7 enum and must be dropped, got %q`, ap.AlgorithmFamily)
			}
			if ap.NISTQuantumSecurityLevel != nil {
				t.Fatal("level absent in the source must stay absent")
			}
			if c.Evidence == nil || len(c.Evidence.Occurrences) != 1 || c.Evidence.Occurrences[0] != (cbom.Occurrence{Location: "src/Auth.java", Line: 40, Offset: 9}) {
				t.Fatalf("evidence %+v", c.Evidence)
			}
			if got := props(c, "qshift:code:role"); len(got) != 1 || got[0] != "signature" {
				t.Fatalf("role %v", got)
			}
		}
		if c.Name == "ECDH" && c.CryptoProperties.AlgorithmProperties.EllipticCurve != "" {
			t.Fatal(`free-text 1.6 curve "secp256r1" is not a 1.7 enum value and must be dropped`)
		}
		if c.Name == "ECDSA-P256" && c.CryptoProperties.AlgorithmProperties.EllipticCurve != "nist/P-256" {
			t.Fatal("a valid 1.7 curve is kept")
		}
	}

	var again bytes.Buffer
	_ = cbom.AddCode(cbom.FromCorrelation(pr, sr, rep.Annotations()), rep.CodeAssets).WriteJSON(&again)
	if !bytes.Equal(buf.Bytes(), again.Bytes()) {
		t.Fatal("CBOM with code assets is not deterministic")
	}
}
