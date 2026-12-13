package planner

import (
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/uddeshya-world/qshift/internal/discovery/files"
	"github.com/uddeshya-world/qshift/internal/discovery/tlsconf"
	"github.com/uddeshya-world/qshift/internal/reachability"
)

const goodRule = `id: INTEROP-TEST
title: test rule
severity: low
applies_to:
  - endpoint:
      tls_version_below: "1.3"
failure_mode: it breaks
mitigation: [fix it]
sources:
  - url: https://example.com/doc
    checked: "2026-12-13"
verified_by: vendor
`

func TestEmbeddedRulesAreValid(t *testing.T) {
	rules, err := EmbeddedRules()
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 17 {
		t.Errorf("got %d rules, want 17", len(rules))
	}
	seen := map[string]bool{}
	for _, r := range rules {
		if seen[r.ID] {
			t.Errorf("duplicate id %s", r.ID)
		}
		seen[r.ID] = true
		if len(r.Sources) == 0 || r.VerifiedBy == "" || len(r.AppliesTo) == 0 {
			t.Errorf("%s: incomplete", r.ID)
		}
		for _, s := range r.Sources {
			if !strings.HasPrefix(s.URL, "https://") || s.Checked < "2026-12-10" {
				t.Errorf("%s: source %+v", r.ID, s)
			}
		}
	}
	cve := ruleByID(t, rules, "INTEROP-CVE-2026-2673")
	if cve.Severity != "low" || len(cve.AffectedVersions) != 2 || cve.AffectedVersions[0].Source != "https://openssl-library.org/news/secadv/20260313.txt" {
		t.Errorf("CVE rule = %+v", cve)
	}
	if strings.Contains(strings.ToLower(cve.FailureMode), "fragment") || strings.Contains(strings.ToLower(cve.FailureMode), "mtu") {
		t.Error("CVE-2026-2673 is a group-selection bug, not about fragmentation (AGENTS.md rule 2)")
	}
	if ruleByID(t, rules, "INTEROP-SPLIT-CLIENTHELLO").VerifiedBy != "field" || ruleByID(t, rules, "INTEROP-OPENSSL-GROUPS-DEFAULT").VerifiedBy != "harness" {
		t.Error("verified_by of the harness/field rules")
	}
}

func ruleByID(t *testing.T, rules []Rule, id string) Rule {
	t.Helper()
	for _, r := range rules {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("no rule %s", id)
	return Rule{}
}

func TestRuleSchemaRejects(t *testing.T) {
	if _, err := ParseRule("good.yaml", []byte(goodRule)); err != nil {
		t.Fatalf("baseline rule rejected: %v", err)
	}
	mutate := func(old, new string) string {
		if !strings.Contains(goodRule, old) {
			t.Fatalf("fixture lacks %q", old)
		}
		return strings.Replace(goodRule, old, new, 1)
	}
	tests := []struct {
		name, doc, want string
	}{
		{"missing sources", mutate("sources:\n  - url: https://example.com/doc\n    checked: \"2026-12-13\"\n", ""), "sources needs at least one"},
		{"empty sources", mutate("sources:\n  - url: https://example.com/doc\n    checked: \"2026-12-13\"\n", "sources: []\n"), "sources needs at least one"},
		{"missing verified_by", mutate("verified_by: vendor\n", ""), "verified_by"},
		{"bad verified_by", mutate("verified_by: vendor", "verified_by: rumour"), "verified_by"},
		{"unknown field", mutate("severity: low\n", "severity: low\nconfidence: high\n"), "field confidence not found"},
		{"bad date", mutate(`"2026-12-13"`, `"2026-13-45"`), "not a YYYY-MM-DD date"},
		{"missing date", mutate("    checked: \"2026-12-13\"\n", ""), "not a YYYY-MM-DD date"},
		{"http source", mutate("https://example.com/doc", "http://example.com/doc"), "must be https"},
		{"bad severity", mutate("severity: low", "severity: critical"), "severity"},
		{"no matcher", mutate("applies_to:\n  - endpoint:\n      tls_version_below: \"1.3\"\n", "applies_to: []\n"), "knowledge-only"},
		{"empty endpoint matcher", mutate("      tls_version_below: \"1.3\"\n", "      {}\n"), "at least one condition"},
		{"two matcher kinds", mutate("  - endpoint:\n      tls_version_below: \"1.3\"\n", "  - endpoint:\n      tls_version_below: \"1.3\"\n    cert:\n      p256_ca: true\n"), "exactly one of"},
		{"unknown scan rule", mutate("  - endpoint:\n      tls_version_below: \"1.3\"\n", "  - finding:\n      rule_ids: [TLSCONF-NOPE]\n"), "unknown scan rule id"},
		{"finding without rule ids", mutate("  - endpoint:\n      tls_version_below: \"1.3\"\n", "  - finding:\n      software: [nginx]\n"), "needs rule_ids"},
		{"unknown software", mutate("  - endpoint:\n      tls_version_below: \"1.3\"\n", "  - finding:\n      rule_ids: [TLSCONF-TLS13-DISABLED]\n      software: [iis]\n"), "unknown software"},
		{"bad id", mutate("id: INTEROP-TEST", "id: test"), "must start with INTEROP-"},
		{"no mitigation", mutate("mitigation: [fix it]\n", ""), "mitigation needs"},
		{"affected version without source", mutate("verified_by: vendor\n", "verified_by: vendor\naffected_versions:\n  - component: openssl\n    range: \"<3.5.6\"\n"), "source"},
		{"two documents", goodRule + "---\n" + goodRule, "exactly one rule per file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseRule("bad.yaml", []byte(tt.doc))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tt.want)
			}
		})
	}
}

func TestLoadRulesRejectsDuplicateIDs(t *testing.T) {
	fsys := fstest.MapFS{"r/a.yaml": {Data: []byte(goodRule)}, "r/b.yaml": {Data: []byte(goodRule)}}
	if _, err := LoadRules(fsys, "r"); err == nil || !strings.Contains(err.Error(), "duplicate rule id") {
		t.Fatalf("err = %v", err)
	}
	if _, err := LoadRules(fstest.MapFS{"r/a.yaml": {Data: []byte(goodRule)}}, "r"); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRules(fstest.MapFS{"r/readme.md": {Data: []byte("x")}}, "r"); err == nil {
		t.Error("an empty rule directory must be an error")
	}
}

func FuzzParseRule(f *testing.F) {
	f.Add([]byte(goodRule))
	f.Add([]byte("id: [\n"))
	f.Add([]byte("---\n---\n"))
	if entries, err := os.ReadDir("../../knowledge/interop_rules"); err == nil {
		for _, e := range entries {
			if b, err := os.ReadFile("../../knowledge/interop_rules/" + e.Name()); err == nil {
				f.Add(b)
			}
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<16 {
			return
		}
		if r, err := ParseRule("fuzz.yaml", data); err == nil {
			if err := r.Validate(); err != nil {
				t.Fatalf("ParseRule accepted a rule Validate rejects: %v", err)
			}
		}
	})
}

// --- realistic fixtures -----------------------------------------------------

// assetsFrom turns analyzer results into planner assets.
func assetsFrom(path string, rs []tlsconf.Result) []*Asset {
	var out []*Asset
	for _, r := range rs {
		out = append(out, &Asset{
			ID: path + r.Info.RuleID + r.Info.Directive, Kind: files.KindTLSConfig, Path: path, Line: r.Line, RuleID: r.Info.RuleID,
			Software: r.Info.Software, Context: r.Info.Context, Directive: r.Info.Directive, Value: r.Info.Value, Usage: r.Info.Usage,
			Reachability: reachability.Unknown,
		})
	}
	return out
}

func with(as []*Asset, rule, directive string) *Asset {
	for _, a := range as {
		if a.RuleID == rule && (directive == "" || a.Directive == directive) {
			return a
		}
	}
	return nil
}

func tf(t *testing.T, src string) []*Asset {
	t.Helper()
	return assetsFrom("main.tf", tlsconf.AnalyzeTerraform("main.tf", []byte(src)).Results)
}

func yamlAssets(src string) []*Asset {
	return assetsFrom("k8s.yaml", tlsconf.AnalyzeYAML([]byte(src)).Results)
}

func tptr(b bool) *bool { return &b }

// ruleFixtures holds, for every shipped rule, an asset it must fire on.
func ruleFixtures(t *testing.T) map[string]*Asset {
	nginx := assetsFrom("nginx.conf", tlsconf.AnalyzeNginx([]byte("server {\n ssl_ecdh_curve prime256v1;\n ssl_conf_command Groups DEFAULT:-X25519MLKEM768;\n ssl_protocols TLSv1.2;\n}\n")))
	apache := assetsFrom("httpd.conf", tlsconf.AnalyzeApache([]byte("SSLOpenSSLConfCmd Groups prime256v1\n")))
	envoy := assetsFrom("envoy.json", tlsconf.AnalyzeEnvoy([]byte(`{"tls_params": {"ecdh_curves": ["X25519", "P-256"]}}`)))
	elbDefault := tf(t, "resource \"aws_lb_listener\" \"l\" {\n  protocol = \"HTTPS\"\n}\n")
	elbOld := tf(t, "resource \"aws_lb_listener\" \"l\" {\n  protocol = \"HTTPS\"\n  ssl_policy = \"ELBSecurityPolicy-TLS-1-2-2017-01\"\n}\n")
	elbNoPQ := tf(t, "resource \"aws_lb_listener\" \"l\" {\n  protocol = \"HTTPS\"\n  ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-2021-06\"\n}\n")
	gcp := tf(t, "resource \"google_compute_ssl_policy\" \"p\" {\n  name = \"p\"\n  post_quantum_key_exchange = \"DEFERRED\"\n}\n")
	azure := tf(t, "resource \"azurerm_application_gateway\" \"g\" {\n  ssl_policy {\n    policy_type = \"Predefined\"\n    policy_name = \"AppGwSslPolicy20170401S\"\n  }\n}\n")
	kms := tf(t, "resource \"aws_kms_key\" \"k\" {\n  customer_master_key_spec = \"RSA_2048\"\n  key_usage = \"SIGN_VERIFY\"\n}\n")
	ingCM := yamlAssets("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\n  namespace: ingress-nginx\ndata:\n  ssl-ecdh-curve: prime256v1\n")

	pick := func(as []*Asset, rule, directive string) *Asset {
		a := with(as, rule, directive)
		if a == nil {
			t.Fatalf("fixture has no %s %s among %d assets", rule, directive, len(as))
		}
		return a
	}
	return map[string]*Asset{
		"INTEROP-OPENSSL-GROUPS-DEFAULT":  pick(nginx, tlsconf.RuleGroupsNoHyb, "ssl_ecdh_curve"),
		"INTEROP-CVE-2026-2673":           pick(nginx, tlsconf.RuleGroupsNoHyb, "ssl_conf_command"),
		"INTEROP-SPLIT-CLIENTHELLO":       {Kind: KindEndpoint, Ep: &EndpointFacts{TLSVersion: "1.3", PQHelloBreaks: tptr(true)}},
		"INTEROP-TLS12-ONLY":              {Kind: KindEndpoint, Ep: &EndpointFacts{TLSVersion: "1.2", HybridSupported: tptr(false)}},
		"INTEROP-AWS-ELB-NO-TLS13":        pick(elbOld, tlsconf.RuleTLS13Disabled, "ssl_policy"),
		"INTEROP-AWS-ELB-NO-PQ":           pick(elbNoPQ, tlsconf.RuleGroupsNoHyb, "ssl_policy"),
		"INTEROP-AWS-ELB-DEFAULT-2016-08": pick(elbDefault, tlsconf.RuleTLS13Disabled, "ssl_policy"),
		"INTEROP-GCP-PQ-DEFERRED":         pick(gcp, tlsconf.RuleGroupsNoHyb, "post_quantum_key_exchange"),
		"INTEROP-AZURE-APPGW-POLICY":      pick(azure, tlsconf.RuleTLS13Disabled, "ssl_policy.policy_name"),
		"INTEROP-NGINX-PINNED-GROUPS":     pick(nginx, tlsconf.RuleGroupsNoHyb, "ssl_ecdh_curve"),
		"INTEROP-APACHE-PINNED-GROUPS":    pick(apache, tlsconf.RuleGroupsNoHyb, ""),
		"INTEROP-ENVOY-PINNED-GROUPS":     pick(envoy, tlsconf.RuleGroupsNoHyb, ""),
		"INTEROP-INGRESS-NGINX-CURVES":    pick(ingCM, tlsconf.RuleGroupsNoHyb, "ssl-ecdh-curve"),
		"INTEROP-CHROME-P256-CA-2027":     {Kind: KindEndpoint, Ep: &EndpointFacts{TLSVersion: "1.3", Mar2027: "WARN"}},
		"INTEROP-WINDOWS-P256-ROOT-2027":  {Kind: files.KindCertificate, P256CA: true, P256Root: true},
		"INTEROP-KMS-PQ-KEY-SPECS":        pick(kms, tlsconf.RuleClassicalKey, "customer_master_key_spec"),
		"INTEROP-US-FEDERAL-TLS13-2030":   pick(nginx, tlsconf.RuleTLS13Disabled, "ssl_protocols"),
	}
}

func TestEveryRuleFiresOnARealisticFixture(t *testing.T) {
	eng, err := EmbeddedEngine()
	if err != nil {
		t.Fatal(err)
	}
	fx := ruleFixtures(t)
	for _, r := range eng.Rules() {
		a, ok := fx[r.ID]
		if !ok {
			t.Errorf("rule %s has no fixture: add one so it is known to fire", r.ID)
			continue
		}
		fired := false
		for _, m := range eng.Match(a) {
			fired = fired || m.ID == r.ID
		}
		if !fired {
			t.Errorf("rule %s did not fire on its fixture %+v", r.ID, a)
		}
	}
	if len(fx) != len(eng.Rules()) {
		t.Errorf("%d fixtures for %d rules", len(fx), len(eng.Rules()))
	}
}

func TestRulesDoNotOverfire(t *testing.T) {
	eng, _ := EmbeddedEngine()
	fx := ruleFixtures(t)
	fires := func(a *Asset, id string) bool {
		for _, r := range eng.Match(a) {
			if r.ID == id {
				return true
			}
		}
		return false
	}
	// A pinned list without DEFAULT is not CVE-2026-2673.
	if fires(fx["INTEROP-OPENSSL-GROUPS-DEFAULT"], "INTEROP-CVE-2026-2673") {
		t.Error("CVE rule fired on a list with no DEFAULT token")
	}
	// The 2016-08 default rule is for that policy only; another legacy policy is just "no TLS 1.3".
	if fires(fx["INTEROP-AWS-ELB-NO-TLS13"], "INTEROP-AWS-ELB-DEFAULT-2016-08") || !fires(fx["INTEROP-AWS-ELB-DEFAULT-2016-08"], "INTEROP-AWS-ELB-NO-TLS13") {
		t.Error("ELB rules 5 and 7 are mixed up")
	}
	// An Azure ELB-style directive must not trigger the AWS rules.
	if fires(fx["INTEROP-AZURE-APPGW-POLICY"], "INTEROP-AWS-ELB-NO-TLS13") {
		t.Error("AWS rule fired on an Azure policy")
	}
	// A healthy TLS 1.3 endpoint trips no endpoint rule.
	ok := &Asset{Kind: KindEndpoint, Ep: &EndpointFacts{TLSVersion: "1.3", HybridSupported: tptr(true), PQHelloBreaks: tptr(false), Mar2027: "PASS"}}
	if m := eng.Match(ok); len(m) != 0 {
		t.Errorf("healthy endpoint matched %v", m)
	}
	// Windows rule is about roots; a P-256 CA that is not a root is Chrome's rule only.
	ca := &Asset{Kind: files.KindCertificate, P256CA: true}
	if fires(ca, "INTEROP-WINDOWS-P256-ROOT-2027") || !fires(ca, "INTEROP-CHROME-P256-CA-2027") {
		t.Error("P-256 CA/root rules")
	}
	// nginx rules do not fire on Apache settings.
	if fires(fx["INTEROP-APACHE-PINNED-GROUPS"], "INTEROP-NGINX-PINNED-GROUPS") {
		t.Error("nginx rule fired on Apache")
	}
}

func TestGroupsHasToken(t *testing.T) {
	for _, tt := range []struct {
		v    string
		want bool
	}{
		{"Groups DEFAULT:-X25519MLKEM768", true},
		{"DEFAULT", true},
		{"default:secp384r1", true},
		{"*DEFAULT", true},
		{"X25519:-DEFAULT", false},
		{"X25519:P-256", false},
		{"DEFAULTS", false},
		{"", false},
	} {
		if got := GroupsHasToken(tt.v, "DEFAULT"); got != tt.want {
			t.Errorf("GroupsHasToken(%q) = %v, want %v", tt.v, got, tt.want)
		}
	}
}
