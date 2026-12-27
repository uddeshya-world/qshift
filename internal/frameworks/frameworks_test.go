package frameworks

import (
	"os"
	"strings"
	"testing"
	"testing/fstest"
)

const base = `id: X-1
issuer: I
title: T
ref: R
issued: 2024-01-01
status: in-force
url: https://example.org/x
checked: 2026-12-27
controls:
  - id: a
    quote: q
    maps_to: [inventory]
`

func TestParseValid(t *testing.T) {
	f, err := Parse([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	if f.ID != "X-1" || f.Issued != "2024-01-01" || len(f.Controls) != 1 {
		t.Fatalf("%+v", f)
	}
}

func TestSchemaRejects(t *testing.T) {
	cases := map[string]struct{ old, new, want string }{
		"unknown field":    {"issuer: I", "issuer: I\nbogus: 1", "bogus"},
		"bad status":       {"status: in-force", "status: final", "status"},
		"http url":         {"https://example.org/x", "http://example.org/x", "https"},
		"no url host":      {"https://example.org/x", "https://", "https"},
		"empty quote":      {"    quote: q\n", "    quote: \"\"\n", "no quote"},
		"absent quote":     {"    quote: q\n", "", "no quote"},
		"unknown tag":      {"[inventory]", "[inventory, vibes]", "unknown tag"},
		"empty maps_to":    {"[inventory]", "[]", "empty maps_to"},
		"bad id":           {"id: X-1", "id: x_1", "uppercase"},
		"bad issued":       {"issued: 2024-01-01", "issued: 01/01/2024", "YYYY-MM-DD"},
		"bad issued month": {"issued: 2024-01-01", "issued: 2024-13", "YYYY-MM-DD"},
		"bad checked":      {"checked: 2026-12-27", "checked: soon", "YYYY-MM-DD"},
		"no controls":      {"controls:\n  - id: a\n    quote: q\n    maps_to: [inventory]\n", "controls: []\n", "no controls"},
		"missing title":    {"title: T", "title: \"\"", "title"},
		"duplicate ctrl":   {"    maps_to: [inventory]\n", "    maps_to: [inventory]\n  - id: a\n    quote: q\n    maps_to: [pqc]\n", "duplicate control"},
		"second document":  {"controls:", "---\nid: Y\ncontrols:", "more than one"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(base, c.old) {
				t.Fatalf("test bug: %q not in base", c.old)
			}
			_, err := Parse([]byte(strings.Replace(base, c.old, c.new, 1)))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want error containing %q", err, c.want)
			}
		})
	}
}

func TestLoadFSSortsIgnoresNonYAMLAndRejectsDuplicateIDs(t *testing.T) {
	all, err := LoadFS(os.DirFS("testdata"), ".")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(IDs(all), ","); got != "TEST-FW-0,TEST-FW-1" {
		t.Fatalf("ids %s", got)
	}
	fsys := fstest.MapFS{
		"d/a.yaml": {Data: []byte(base)},
		"d/b.yaml": {Data: []byte(base)},
	}
	if _, err := LoadFS(fsys, "d"); err == nil || !strings.Contains(err.Error(), "already defined") {
		t.Fatalf("duplicate id across files: %v", err)
	}
	fsys = fstest.MapFS{"d/bad.yaml": {Data: []byte("id: nope")}}
	if _, err := LoadFS(fsys, "d"); err == nil || !strings.Contains(err.Error(), "bad.yaml") {
		t.Fatalf("error should name the file: %v", err)
	}
}

func TestSelect(t *testing.T) {
	all, err := LoadFS(os.DirFS("testdata"), ".")
	if err != nil {
		t.Fatal(err)
	}
	got, err := Select(all, []string{"TEST-FW-1", " TEST-FW-0", "TEST-FW-1"})
	if err != nil || len(got) != 2 || got[0].ID != "TEST-FW-0" {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := Select(all, []string{"NOPE"}); err == nil || !strings.Contains(err.Error(), "TEST-FW-0, TEST-FW-1") {
		t.Fatalf("unknown id should list available: %v", err)
	}
	if _, err := Select(nil, []string{"NOPE"}); err == nil || !strings.Contains(err.Error(), "available: none") {
		t.Fatalf("%v", err)
	}
}

// TestEmbeddedAreValid validates whatever framework files ship in the binary;
// an empty directory is fine.
func TestEmbeddedAreValid(t *testing.T) {
	all, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d embedded frameworks", len(all))
}
