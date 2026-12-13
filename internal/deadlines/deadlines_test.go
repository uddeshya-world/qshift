package deadlines

import (
	"strings"
	"testing"
	"time"
)

func TestEveryDeadlineIsSourced(t *testing.T) {
	seen := map[string]bool{}
	for _, d := range All() {
		if seen[d.ID] {
			t.Errorf("duplicate id %s", d.ID)
		}
		seen[d.ID] = true
		if !strings.HasPrefix(d.Source, "https://") || d.Title == "" || d.At.IsZero() {
			t.Errorf("%s: incomplete: %+v", d.ID, d)
		}
		if _, err := time.Parse("2006-01-02", d.Checked); err != nil {
			t.Errorf("%s: checked date %q: %v", d.ID, d.Checked, err)
		}
	}
	for _, id := range []string{
		"NIST-IR8547-DEPRECATE-2030", "NIST-IR8547-DISALLOW-2035",
		"US-EO14412-KEX-2030", "US-EO14412-SIG-2031", "US-OMB-TLS13-2030",
	} {
		if _, ok := ByID(id); !ok {
			t.Errorf("missing %s", id)
		}
	}
	for _, id := range []string{"US-EO14412-KEX-2030", "US-EO14412-SIG-2031", "US-OMB-TLS13-2030"} {
		if d, _ := ByID(id); d.Scope != USFederalScope {
			t.Errorf("%s scope = %q", id, d.Scope)
		}
	}
	if d, _ := ByID("US-OMB-TLS13-2030"); d.At.Format("2006-01-02") != "2030-01-02" {
		t.Errorf("TLS 1.3 date = %v", d.At)
	}
	for _, d := range All() {
		if strings.Contains(strings.ToUpper(d.ID), "CNSA") {
			t.Errorf("CNSA 2.0 dates are unverified and must not ship: %s", d.ID)
		}
	}
}
