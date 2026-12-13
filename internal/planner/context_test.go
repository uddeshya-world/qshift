package planner

import (
	"strings"
	"testing"
)

func TestParseContextRejects(t *testing.T) {
	tests := []struct{ name, doc, want string }{
		{"unknown top-level field", "version: 1\nowner: me\n", "field owner not found"},
		{"unknown entry field", "version: 1\nassets:\n  - match: {host: a.example.com}\n    shelf_life_years: 1\n    tier: gold\n", "field tier not found"},
		{"unknown match field", "version: 1\nassets:\n  - match: {hostname: a.example.com}\n    shelf_life_years: 1\n", "field hostname not found"},
		{"bad version", "version: 2\n", "version must be 1"},
		{"no version", "assets: []\n", "version must be 1"},
		{"both host and path", "version: 1\nassets:\n  - match: {host: a.example.com, path: x}\n    shelf_life_years: 1\n", "exactly one of host or path"},
		{"neither host nor path", "version: 1\nassets:\n  - match: {}\n    shelf_life_years: 1\n", "exactly one of host or path"},
		{"missing shelf life", "version: 1\nassets:\n  - match: {host: a.example.com}\n", "shelf_life_years"},
		{"negative shelf life", "version: 1\nassets:\n  - match: {host: a.example.com}\n    shelf_life_years: -1\n", "shelf_life_years"},
		{"default without years", "version: 1\ndefault: {}\n", "default needs"},
		{"bad host", "version: 1\nassets:\n  - match: {host: \"a b\"}\n    shelf_life_years: 1\n", "host pattern"},
		{"bad glob", "version: 1\nassets:\n  - match: {path: \"k8s/[\"}\n    shelf_life_years: 1\n", "path pattern"},
		{"two documents", "version: 1\n---\nversion: 1\n", "exactly one document"},
		{"empty", "", "empty"},
		{"not yaml", "version: [", "context:"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseContext([]byte(tt.doc)); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestContextLookup(t *testing.T) {
	c, err := LoadContext("testdata/context.yaml")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		a     *Asset
		prov  bool
		years float64
		label string
	}{
		{"host, first match wins over the broader wildcard", &Asset{Hosts: []string{"api.pay.example.com"}}, true, 15, "payments"},
		{"broader wildcard", &Asset{Hosts: []string{"www.example.com"}}, true, 0.5, "marketing"},
		{"wildcard is one label: two labels fall to the default", &Asset{Hosts: []string{"a.b.example.com"}}, true, 2, ""},
		{"wildcard does not match the apex", &Asset{Hosts: []string{"example.com"}}, true, 2, ""},
		{"path in order beats the later host entry", &Asset{Path: "/repo/k8s/payments/ingress.yaml", Hosts: []string{"www.example.com"}}, true, 10, "payments-config"},
		{"path glob needs ** for depth", &Asset{Path: "k8s/payments/a/b/c.yaml"}, true, 10, "payments-config"},
		{"unrelated path gets the default", &Asset{Path: "terraform/main.tf"}, true, 2, ""},
		{"no host or path gets the default", &Asset{}, true, 2, ""},
	}
	for _, tt := range tests {
		got := c.Lookup(tt.a)
		if got.Provided != tt.prov || got.Years == nil || *got.Years != tt.years || got.Label != tt.label {
			t.Errorf("%s: %+v", tt.name, got)
		}
	}
	// No default: an unmatched asset has no shelf life, and nothing is assumed.
	noDef, err := ParseContext([]byte("version: 1\nassets:\n  - match: {host: a.example.com}\n    shelf_life_years: 5\n"))
	if err != nil {
		t.Fatal(err)
	}
	if s := noDef.Lookup(&Asset{Hosts: []string{"b.example.com"}}); s.Provided || s.Years != nil {
		t.Errorf("unmatched without default = %+v", s)
	}
	if s := (*Context)(nil).Lookup(&Asset{Hosts: []string{"a.example.com"}}); s.Provided {
		t.Errorf("nil context = %+v", s)
	}
}

func TestMatchPath(t *testing.T) {
	for _, tt := range []struct {
		pat, p string
		want   bool
	}{
		{"k8s/payments/**", "k8s/payments/ingress.yaml", true},
		{"k8s/payments/**", "k8s/payments", true},
		{"k8s/payments/**", "/abs/k8s/payments/a/b.yaml", true},
		{"k8s/payments/**", "k8s/billing/a.yaml", false},
		{"k8s/*/ingress.yaml", "k8s/payments/ingress.yaml", true},
		{"k8s/*/ingress.yaml", "k8s/a/b/ingress.yaml", false},
		{"**/ingress.yaml", "a/b/c/ingress.yaml", true},
		{"**/*.tf", "main.tf", true},
		{"*.tf", "infra/main.tf", true},
		{"*.tf", "infra/main.tfvars", false},
		{"k8s/pay?ents/*", "k8s/payments/x", true},
		{"k8s/payments", "k8s/payments-old/x", false},
		{"", "a", false},
	} {
		if got := MatchPath(tt.pat, tt.p); got != tt.want {
			t.Errorf("MatchPath(%q, %q) = %v, want %v", tt.pat, tt.p, got, tt.want)
		}
	}
}
