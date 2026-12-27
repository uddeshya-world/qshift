package knowledge

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// TestFrameworkYAMLWellFormed checks that every knowledge/frameworks/*.yaml
// file parses strictly and carries the fields the evidence loader expects. It
// is a data check only; the loader owns the real schema.
func TestFrameworkYAMLWellFormed(t *testing.T) {
	type control struct {
		ID     string   `yaml:"id"`
		Quote  string   `yaml:"quote"`
		MapsTo []string `yaml:"maps_to"`
	}
	type framework struct {
		ID       string    `yaml:"id"`
		Issuer   string    `yaml:"issuer"`
		Title    string    `yaml:"title"`
		Ref      string    `yaml:"ref"`
		Issued   time.Time `yaml:"issued"`
		Status   string    `yaml:"status"`
		URL      string    `yaml:"url"`
		Checked  time.Time `yaml:"checked"`
		Controls []control `yaml:"controls"`
	}
	tags := map[string]bool{
		"inventory": true, "key-management": true, "tls-config": true,
		"certificate-lifecycle": true, "crypto-agility": true, "pqc": true,
	}
	statuses := map[string]bool{"draft": true, "consultation": true, "in-force": true, "guidance": true}

	files, err := filepath.Glob("frameworks/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no framework files: %v", err)
	}
	ids := map[string]string{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		dec.KnownFields(true)
		var fw framework
		if err := dec.Decode(&fw); err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		if prev, dup := ids[fw.ID]; dup {
			t.Errorf("%s: id %s also in %s", f, fw.ID, prev)
		}
		ids[fw.ID] = f
		if fw.ID != strings.ToUpper(fw.ID) || fw.Issuer == "" || fw.Title == "" || fw.Ref == "" ||
			!strings.HasPrefix(fw.URL, "https://") || fw.Issued.IsZero() || fw.Checked.IsZero() ||
			!statuses[fw.Status] || len(fw.Controls) == 0 {
			t.Errorf("%s: incomplete: %+v", f, fw)
		}
		for _, c := range fw.Controls {
			if c.ID == "" || c.Quote == "" || len(c.MapsTo) == 0 {
				t.Errorf("%s: incomplete control %+v", f, c)
			}
			for _, tag := range c.MapsTo {
				if !tags[tag] {
					t.Errorf("%s: control %q: unknown maps_to tag %q", f, c.ID, tag)
				}
			}
		}
	}
}
