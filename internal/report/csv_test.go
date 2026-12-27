package report

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"

	"github.com/uddeshya-world/qshift/internal/discovery/probe"
)

func TestCSVGolden(t *testing.T) {
	var b bytes.Buffer
	if err := WriteCSV(&b, goldenReport()); err != nil {
		t.Fatal(err)
	}
	golden(t, "scorecard.csv", b.Bytes())
}

func TestCSVParsesAndQuotes(t *testing.T) {
	r := goldenReport()
	nasty := "a, \"b\"\nc"
	r.Results = []probe.Result{
		{Target: "x:443", Error: nasty},
		{Target: "y:443", Mar2027: &probe.Mar2027{Status: probe.StatusWarn, Reasons: []string{"=HYPERLINK(\"http://evil\")", "+1"}}},
	}
	r.Summary = probe.Summarize(r.Results)
	var b bytes.Buffer
	if err := WriteCSV(&b, r); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&b).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(rows[0], ","); got != "target,verdict,reason,ca_key_types,leaf_not_after,renewal_cutoff,hybrid_groups,pq_clienthello_broken" {
		t.Errorf("header = %s", got)
	}
	if len(rows) != 3 {
		t.Fatalf("%d rows, want 3", len(rows))
	}
	// worst first: the WARN row (rank 2) precedes the ERROR row (rank 3)
	if rows[1][0] != "y:443" || rows[2][0] != "x:443" {
		t.Errorf("order = %q, %q", rows[1][0], rows[2][0])
	}
	if rows[2][1] != "ERROR" || rows[2][2] != nasty {
		t.Errorf("error row = %q", rows[2])
	}
	if want := `'=HYPERLINK("http://evil"); +1`; rows[1][2] != want {
		t.Errorf("reason = %q, want %q", rows[1][2], want)
	}
}

func TestCSVFormulaInjection(t *testing.T) {
	for in, want := range map[string]string{
		"=1+1": "'=1+1", "+1": "'+1", "-1": "'-1", "@x": "'@x", "\tx": "'\tx", "\rx": "'\rx",
		"plain": "plain", "": "", "a=b": "a=b", "–": "–",
	} {
		if got := csvSafe(in); got != want {
			t.Errorf("csvSafe(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCSVFields(t *testing.T) {
	var b bytes.Buffer
	if err := WriteCSV(&b, goldenReport()); err != nil {
		t.Fatal(err)
	}
	rows, _ := csv.NewReader(&b).ReadAll()
	by := map[string][]string{}
	for _, row := range rows[1:] {
		by[row[0]] = row
	}
	// distinct, sorted CA key types; leaf date from Mar2027; hybrid groups
	if got := by["c-warn.example:443"]; got[3] != "ECDSA-P256;RSA-4096" || got[4] != "2027-09-01" || got[6] != "X25519MLKEM768" || got[7] != "false" {
		t.Errorf("c-warn = %q", got)
	}
	// no Mar2027: leaf date falls back to the served leaf; empty verdict; PQC present
	if got := by["g-nomar.example:443"]; got[1] != "" || got[4] != "" || got[7] != "false" {
		t.Errorf("g-nomar = %q", got)
	}
	// no PQC: empty pq_clienthello_broken
	if got := by["h-nopqc.example:443"]; got[7] != "" || got[6] != "" {
		t.Errorf("h-nopqc = %q", got)
	}
	if got := by["f-pqbreak.example:443"]; got[7] != "true" {
		t.Errorf("f-pqbreak = %q", got)
	}
}

func TestCSVLeafFallsBackToServedChain(t *testing.T) {
	r := goldenReport()
	r.Results = []probe.Result{{Target: "z:443", Chain: &probe.Chain{Served: []probe.CertInfo{{NotAfter: r.GeneratedAt}}}}}
	var b bytes.Buffer
	if err := WriteCSV(&b, r); err != nil {
		t.Fatal(err)
	}
	rows, _ := csv.NewReader(&b).ReadAll()
	if rows[1][4] != "2026-12-10" {
		t.Errorf("leaf_not_after = %q", rows[1][4])
	}
}
