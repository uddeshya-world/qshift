package correlate

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/uddeshya-world/qshift/internal/discovery/files"
	"github.com/uddeshya-world/qshift/internal/discovery/probe"
	"github.com/uddeshya-world/qshift/internal/discovery/tlsconf"
	"github.com/uddeshya-world/qshift/internal/reachability"
)

var served = probe.CertInfo{Subject: "api.example.com", SHA256: "aa11", PublicKeySHA256: "k1", KeyAlgorithm: "ECDSA-P256"}
var inter = probe.CertInfo{Subject: "Inter", SHA256: "bb22", PublicKeySHA256: "k2", IsCA: true}

func endpoint(host, port string, chain ...probe.CertInfo) probe.Result {
	r := probe.Result{Target: host + ":" + port, Host: host, Port: port}
	if len(chain) > 0 {
		r.Chain = &probe.Chain{Served: chain}
	}
	return r
}

func probeRep(rs ...probe.Result) probe.Report {
	return probe.Report{Tool: "qshift", Version: "test", GeneratedAt: time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC), Results: rs}
}

func scanRep(fs []files.Finding, hs ...files.HostEntry) files.Report {
	return files.Report{Tool: "qshift scan", Version: "test", Paths: []string{"."}, Findings: fs, Hostnames: hs}
}

func certFinding(path string, line int, c probe.CertInfo) files.Finding {
	cc := c
	return files.Finding{Path: path, Line: line, Kind: files.KindCertificate, Format: "pem", Algorithm: c.KeyAlgorithm, Cert: &cc, PublicKeySHA256: ""}
}

func keyFinding(kind, path string, line int, spki string) files.Finding {
	return files.Finding{Path: path, Line: line, Kind: kind, Format: "pem", Algorithm: "ECDSA-P256", PublicKeySHA256: spki}
}

func cfgFinding(path string, line int, rule, ctx string, block []int, sw string) files.Finding {
	return files.Finding{Path: path, Line: line, Kind: files.KindTLSConfig, Format: sw,
		Config: &tlsconf.Info{RuleID: rule, Software: sw, Directive: "ssl_protocols", Value: "TLSv1.2", Context: ctx, BlockPath: block}}
}

func find(t *testing.T, e Endpoint, path string, line int, kind string) Correlation {
	t.Helper()
	for _, c := range e.Correlations {
		if c.Path == path && c.Line == line && c.Kind == kind {
			return c
		}
	}
	t.Fatalf("%s: no correlation for %s:%d (%s); have %+v", e.Target, path, line, kind, e.Correlations)
	return Correlation{}
}

func absent(t *testing.T, e Endpoint, path string, line int, kind string) {
	t.Helper()
	for _, c := range e.Correlations {
		if c.Path == path && c.Line == line && c.Kind == kind {
			t.Fatalf("%s: unexpected correlation %+v", e.Target, c)
		}
	}
}

func TestWireMatches(t *testing.T) {
	renewed := served
	renewed.SHA256 = "aa99" // same key, new certificate
	sr := scanRep([]files.Finding{
		certFinding("certs/api.pem", 1, served),
		certFinding("certs/chain.pem", 40, inter),
		certFinding("certs/renewed.pem", 1, renewed),
		keyFinding(files.KindPrivateKey, "keys/api.key", 1, "k1"),
		keyFinding(files.KindPublicKey, "keys/api.pub", 1, "k1"),
		keyFinding(files.KindPrivateKey, "keys/other.key", 1, "zz"),
		certFinding("certs/unrelated.pem", 1, probe.CertInfo{SHA256: "cc33", PublicKeySHA256: "k3"}),
	})
	rep := Correlate(probeRep(endpoint("api.example.com", "443", served, inter)), sr)
	e := rep.Endpoints[0]

	c := find(t, e, "certs/api.pem", 1, files.KindCertificate)
	if c.Match != MatchCertSHA256 || c.Confidence != ConfHigh || c.Reachability != reachability.ReachableProduction || c.ServedAs != "leaf" {
		t.Errorf("cert match = %+v", c)
	}
	if c := find(t, e, "certs/chain.pem", 40, files.KindCertificate); c.Match != MatchCertSHA256 || c.ServedAs != "chain[1]" {
		t.Errorf("chain cert match = %+v", c)
	}
	if c := find(t, e, "keys/api.key", 1, files.KindPrivateKey); c.Match != MatchSPKI || c.Confidence != ConfHigh || c.Reachability != reachability.ReachableProduction {
		t.Errorf("private key match = %+v", c)
	}
	if c := find(t, e, "keys/api.pub", 1, files.KindPublicKey); c.Match != MatchSPKI {
		t.Errorf("public key match = %+v", c)
	}
	rn := find(t, e, "certs/renewed.pem", 1, files.KindCertificate)
	if rn.Match != MatchSPKI || rn.Confidence != ConfHigh || len(rn.Notes) != 1 || !strings.Contains(rn.Notes[0], "different certificate") {
		t.Errorf("renewed cert match = %+v", rn)
	}
	absent(t, e, "keys/other.key", 1, files.KindPrivateKey)
	absent(t, e, "certs/unrelated.pem", 1, files.KindCertificate)

	if rep.Summary.FindingsHigh != 5 || rep.Summary.FindingsUnmatched != 2 || len(rep.Unmatched) != 2 {
		t.Errorf("summary = %+v", rep.Summary)
	}
	for _, a := range rep.Unmatched {
		if a.Reachability != reachability.Unknown {
			t.Errorf("unmatched %+v must be UNKNOWN", a)
		}
	}
	if rep.Summary.EndpointsHigh != 1 || rep.Summary.EndpointsNoMatch != 0 {
		t.Errorf("endpoint summary = %+v", rep.Summary)
	}
	// CBOM annotations: strongest match per endpoint, REACHABLE_PRODUCTION for high.
	a := rep.Annotations()["crypto/certificate/sha256:aa11"]
	if a.Reachability != reachability.ReachableProduction || len(a.Correlations) != 1 || a.Correlations[0] != "cert-sha256 api.example.com:443" {
		t.Errorf("annotation = %+v", a)
	}
	if a := rep.Annotations()["crypto/key/private/spki-sha256:k1"]; len(a.Correlations) != 1 || a.Correlations[0] != "spki api.example.com:443" {
		t.Errorf("key annotation = %+v", a)
	}
}

func TestHostnameMatching(t *testing.T) {
	bind := func(names ...string) files.HostEntry {
		return files.HostEntry{Path: "deploy/ingress.yaml", Line: 10, Binding: tlsconf.HostBinding{Software: tlsconf.Kubernetes, Source: tlsconf.HostsIngress,
			Context: "Ingress/prod/web", Names: names}}
	}
	tests := []struct {
		name  string
		host  string
		names []string
		want  bool
	}{
		{"exact", "api.example.com", []string{"api.example.com"}, true},
		{"case and trailing dot", "API.Example.com.", []string{"api.example.com"}, true},
		{"wildcard one label", "api.example.com", []string{"*.example.com"}, true},
		{"wildcard not two labels", "a.b.example.com", []string{"*.example.com"}, false},
		{"wildcard not apex", "example.com", []string{"*.example.com"}, false},
		{"ip target never matches", "10.0.0.5", []string{"10.0.0.5", "*.0.5"}, false},
		{"ipv6 target never matches", "::1", []string{"::1"}, false},
		{"different host", "web.example.com", []string{"api.example.com"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rep := Correlate(probeRep(endpoint(tt.host, "443")), scanRep([]files.Finding{}, bind(tt.names...)))
			got := len(rep.Endpoints[0].Correlations) > 0
			if got != tt.want {
				t.Fatalf("matched = %v, want %v: %+v", got, tt.want, rep.Endpoints[0].Correlations)
			}
			if got {
				c := rep.Endpoints[0].Correlations[0]
				if c.Match != MatchHostname || c.Confidence != ConfMedium || c.Reachability != reachability.Unknown || c.Kind != KindHostnames {
					t.Errorf("correlation = %+v", c)
				}
			}
		})
	}
}

func TestCertDNSSANMatchStaysUnknown(t *testing.T) {
	c := probe.CertInfo{Subject: "x", SHA256: "dd44", PublicKeySHA256: "k9", DNSNames: []string{"*.example.com"}}
	rep := Correlate(probeRep(endpoint("api.example.com", "443", served)), scanRep([]files.Finding{certFinding("c.pem", 1, c)}))
	got := find(t, rep.Endpoints[0], "c.pem", 1, files.KindCertificate)
	if got.Match != MatchHostname || got.Confidence != ConfMedium || got.Reachability != reachability.Unknown || got.MatchedName != "*.example.com" {
		t.Errorf("SAN match = %+v", got)
	}
	if a := rep.Annotations()["crypto/certificate/sha256:dd44"]; a.Reachability != reachability.Unknown || a.Correlations[0] != "hostname api.example.com:443" {
		t.Errorf("annotation = %+v", a)
	}
	if rep.Summary.FindingsMediumOnly != 1 || rep.Summary.EndpointsMediumOnly != 1 {
		t.Errorf("summary = %+v", rep.Summary)
	}
}

func TestHostnameAndWireMatchMerge(t *testing.T) {
	c := served
	c.DNSNames = []string{"api.example.com"}
	rep := Correlate(probeRep(endpoint("api.example.com", "443", served)), scanRep([]files.Finding{certFinding("c.pem", 1, c)}))
	if len(rep.Endpoints[0].Correlations) != 1 {
		t.Fatalf("want one merged correlation: %+v", rep.Endpoints[0].Correlations)
	}
	got := rep.Endpoints[0].Correlations[0]
	if got.Match != MatchCertSHA256 || got.Confidence != ConfHigh || len(got.AlsoMatched) != 1 || got.AlsoMatched[0] != MatchHostname {
		t.Errorf("merged = %+v", got)
	}
}

func TestNginxBlockAssociation(t *testing.T) {
	const path = "etc/nginx/nginx.conf"
	sr := scanRep([]files.Finding{
		cfgFinding(path, 2, "TLSCONF-LEGACY-PROTOCOL", "server", []int{1}, tlsconf.Nginx),        // http-level
		cfgFinding(path, 6, "TLSCONF-TLS13-DISABLED", "server", []int{1, 3}, tlsconf.Nginx),      // this server
		cfgFinding(path, 8, "TLSCONF-GROUPS-NO-HYBRID", "server", []int{1, 3, 7}, tlsconf.Nginx), // location in this server
		cfgFinding(path, 13, "TLSCONF-TLS13-DISABLED", "server", []int{1, 11}, tlsconf.Nginx),    // another server
		cfgFinding("etc/nginx/other.conf", 6, "TLSCONF-TLS13-DISABLED", "server", []int{1, 3}, tlsconf.Nginx),
	}, files.HostEntry{Path: path, Line: 3, BlockPath: []int{1, 3},
		Binding: tlsconf.HostBinding{Software: tlsconf.Nginx, Source: tlsconf.HostsNginxServerName, Names: []string{"*.apps.example.com", "api.example.com"}}})

	rep := Correlate(probeRep(endpoint("api.example.com", "443"), endpoint("web.apps.example.com", "443"), endpoint("other.example.com", "443")), sr)
	for _, e := range rep.Endpoints {
		switch e.Host {
		case "api.example.com", "web.apps.example.com":
			find(t, e, path, 3, KindHostnames)
			c := find(t, e, path, 6, files.KindTLSConfig)
			if c.Match != MatchHostname || c.Confidence != ConfMedium || c.Reachability != reachability.Unknown || len(c.Notes) != 0 || c.Rules[0] != "TLSCONF-TLS13-DISABLED" {
				t.Errorf("%s: same-block finding = %+v", e.Host, c)
			}
			if c := find(t, e, path, 8, files.KindTLSConfig); len(c.Notes) != 0 {
				t.Errorf("%s: nested location finding should be same-block: %+v", e.Host, c)
			}
			if c := find(t, e, path, 2, files.KindTLSConfig); len(c.Notes) != 1 || c.Notes[0] != OuterNote {
				t.Errorf("%s: http-level finding = %+v", e.Host, c)
			}
			absent(t, e, path, 13, files.KindTLSConfig)
			absent(t, e, "etc/nginx/other.conf", 6, files.KindTLSConfig)
		default:
			if len(e.Correlations) != 0 {
				t.Errorf("%s matched: %+v", e.Host, e.Correlations)
			}
		}
	}
	// tls-config findings are never CBOM components.
	if len(rep.Annotations()) != 0 {
		t.Errorf("annotations for config findings: %+v", rep.Annotations())
	}
}

func TestApacheServerLevelAndVirtualHost(t *testing.T) {
	const path = "httpd.conf"
	sr := scanRep([]files.Finding{
		cfgFinding(path, 2, "TLSCONF-TLS13-DISABLED", "server", nil, tlsconf.Apache),
		cfgFinding(path, 7, "TLSCONF-TLS13-DISABLED", "server", []int{3, 4}, tlsconf.Apache),
	},
		files.HostEntry{Path: path, Line: 4, BlockPath: []int{3, 4}, Binding: tlsconf.HostBinding{Software: tlsconf.Apache, Names: []string{"web.example.com"}}},
		files.HostEntry{Path: path, Line: 1, Binding: tlsconf.HostBinding{Software: tlsconf.Apache, Names: []string{"global.example.com"}}})
	rep := Correlate(probeRep(endpoint("web.example.com", "443"), endpoint("global.example.com", "443")), sr)
	web, glob := rep.Endpoints[1], rep.Endpoints[0] // sorted by target
	if web.Host != "web.example.com" {
		web, glob = glob, web
	}
	if c := find(t, web, path, 2, files.KindTLSConfig); len(c.Notes) != 1 || c.Notes[0] != OuterNote {
		t.Errorf("server-level setting seen from a vhost = %+v", c)
	}
	find(t, web, path, 7, files.KindTLSConfig)
	if c := find(t, glob, path, 2, files.KindTLSConfig); len(c.Notes) != 0 {
		t.Errorf("server-level host owns server-level setting: %+v", c)
	}
	absent(t, glob, path, 7, files.KindTLSConfig)
}

func TestIngressSecretChainAndIaCContext(t *testing.T) {
	sec := probe.CertInfo{Subject: "shop", SHA256: "ee55", PublicKeySHA256: "k5"}
	other := probe.CertInfo{Subject: "other", SHA256: "ff66", PublicKeySHA256: "k6"}
	secFinding := certFinding("deploy/secret.yaml", 8, sec)
	secFinding.Secret = "prod/shop-tls"
	otherNS := certFinding("deploy/secret2.yaml", 8, other)
	otherNS.Secret = "staging/shop-tls"
	cfg := cfgFinding("deploy/ingress.yaml", 7, "IAC-ELB-LEGACY-POLICY", "Ingress/prod/web", nil, tlsconf.Kubernetes)
	cfgOther := cfgFinding("deploy/ingress.yaml", 40, "IAC-ELB-LEGACY-POLICY", "Ingress/prod/other", nil, tlsconf.Kubernetes)
	sr := scanRep([]files.Finding{secFinding, otherNS, cfg, cfgOther},
		files.HostEntry{Path: "deploy/ingress.yaml", Line: 1, Binding: tlsconf.HostBinding{
			Software: tlsconf.Kubernetes, Source: tlsconf.HostsIngress, Context: "Ingress/prod/web", Namespace: "prod",
			Names:      []string{"*.shop.example.com", "api.example.com", "shop.example.com"},
			TLSSecrets: []tlsconf.HostSecret{{Secret: "shop-tls", Hosts: []string{"*.shop.example.com", "shop.example.com"}}}}})
	rep := Correlate(probeRep(endpoint("shop.example.com", "443"), endpoint("api.example.com", "443")), sr)
	shop, api := rep.Endpoints[1], rep.Endpoints[0]
	if shop.Host != "shop.example.com" {
		shop, api = api, shop
	}
	c := find(t, shop, "deploy/secret.yaml", 8, files.KindCertificate)
	if c.Match != MatchHostname || c.Confidence != ConfMedium || c.Reachability != reachability.Unknown ||
		!strings.Contains(c.Via, "Ingress/prod/web") || !strings.Contains(c.Via, "Secret prod/shop-tls") {
		t.Errorf("secret cert = %+v", c)
	}
	absent(t, shop, "deploy/secret2.yaml", 8, files.KindCertificate) // other namespace
	if c := find(t, shop, "deploy/ingress.yaml", 7, files.KindTLSConfig); c.Rules[0] != "IAC-ELB-LEGACY-POLICY" || c.Match != MatchHostname {
		t.Errorf("ingress finding = %+v", c)
	}
	absent(t, shop, "deploy/ingress.yaml", 40, files.KindTLSConfig) // different Ingress object
	// api.example.com is not in the Secret's host list, so its certificate is not linked.
	absent(t, api, "deploy/secret.yaml", 8, files.KindCertificate)
	find(t, api, "deploy/ingress.yaml", 7, files.KindTLSConfig)
}

func TestACMSANs(t *testing.T) {
	f := cfgFinding("infra/main.tf", 12, "IAC-CLASSICAL-KEY", "resource.aws_acm_certificate.web", nil, tlsconf.Terraform)
	g := cfgFinding("infra/main.tf", 30, "IAC-CLASSICAL-KEY", "resource.aws_acm_certificate.other", nil, tlsconf.Terraform)
	sr := scanRep([]files.Finding{f, g}, files.HostEntry{Path: "infra/main.tf", Line: 10, Binding: tlsconf.HostBinding{
		Software: tlsconf.Terraform, Source: tlsconf.HostsACM, Context: "resource.aws_acm_certificate.web",
		Names: []string{"*.example.com", "example.com"}}})
	rep := Correlate(probeRep(endpoint("api.example.com", "443"), endpoint("example.com", "443"), endpoint("a.b.example.com", "443")), sr)
	for _, e := range rep.Endpoints {
		switch e.Host {
		case "api.example.com", "example.com":
			find(t, e, "infra/main.tf", 10, KindHostnames)
			find(t, e, "infra/main.tf", 12, files.KindTLSConfig)
			absent(t, e, "infra/main.tf", 30, files.KindTLSConfig)
		default:
			if len(e.Correlations) != 0 {
				t.Errorf("%s: two-label host matched a one-label wildcard: %+v", e.Host, e.Correlations)
			}
		}
	}
}

func TestNoMatchAndProbeError(t *testing.T) {
	bad := endpoint("down.example.com", "443")
	bad.Error = "dial tcp: refused"
	sr := scanRep([]files.Finding{certFinding("c.pem", 1, probe.CertInfo{SHA256: "00", PublicKeySHA256: "01"})})
	rep := Correlate(probeRep(endpoint("api.example.com", "443", served), bad), sr)
	if rep.Summary.EndpointsNoMatch != 2 || rep.Summary.ProbeErrors != 1 || rep.Summary.FindingsUnmatched != 1 {
		t.Errorf("summary = %+v", rep.Summary)
	}
	for _, e := range rep.Endpoints {
		if e.Correlations == nil || len(e.Correlations) != 0 {
			t.Errorf("%s correlations must be an empty list: %#v", e.Target, e.Correlations)
		}
	}
	if len(rep.Annotations()) != 0 {
		t.Errorf("annotations = %+v", rep.Annotations())
	}
}

func TestEndpointCarriesProbeStatus(t *testing.T) {
	r := endpoint("api.example.com", "443", served)
	r.Mar2027 = &probe.Mar2027{Status: probe.StatusWarn}
	r.PQC = &probe.PQC{HybridSupported: true}
	e := Correlate(probeRep(r), scanRep([]files.Finding{})).Endpoints[0]
	if e.Mar2027 != "WARN" || e.HybridSupported == nil || !*e.HybridSupported {
		t.Errorf("endpoint = %+v", e)
	}
}

func TestDeterministic(t *testing.T) {
	sr := scanRep([]files.Finding{
		certFinding("b.pem", 1, served), certFinding("a.pem", 1, served),
		keyFinding(files.KindPrivateKey, "k.key", 1, "k1"),
		cfgFinding("n.conf", 5, "TLSCONF-TLS13-DISABLED", "server", []int{1, 2}, tlsconf.Nginx),
	}, files.HostEntry{Path: "n.conf", Line: 2, BlockPath: []int{1, 2}, Binding: tlsconf.HostBinding{Software: tlsconf.Nginx, Names: []string{"api.example.com"}}})
	pr := probeRep(endpoint("z.example.com", "443"), endpoint("api.example.com", "443", served, inter))
	var first []byte
	for i := 0; i < 5; i++ {
		var buf bytes.Buffer
		if err := Correlate(pr, sr).WriteJSON(&buf); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = buf.Bytes()
		} else if !bytes.Equal(first, buf.Bytes()) {
			t.Fatal("output differs between runs")
		}
	}
	var out struct {
		Endpoints []struct{ Target string }
	}
	if err := json.Unmarshal(first, &out); err != nil || out.Endpoints[0].Target != "api.example.com:443" {
		t.Errorf("endpoints not sorted: %v %+v", err, out)
	}
	if strings.Contains(string(first), "UNCORRELATED") {
		t.Error("UNCORRELATED is not a reachability value")
	}
}

func TestParseInputs(t *testing.T) {
	if _, err := ParseProbe([]byte(`{"tool":"qshift scan","findings":[]}`)); err == nil {
		t.Error("scan JSON accepted as probe report")
	}
	if _, err := ParseScan([]byte(`{"tool":"qshift","results":[]}`)); err == nil {
		t.Error("probe JSON accepted as scan report")
	}
	if _, err := ParseProbe([]byte(`not json`)); err == nil {
		t.Error("garbage accepted")
	}
	if _, err := ParseProbe([]byte(`{"tool":"qshift","results":[]}`)); err != nil {
		t.Error(err)
	}
}

func TestTextOutputIsTerminalSafe(t *testing.T) {
	f := certFinding("evil\x1b[31m.pem", 1, served)
	rep := Correlate(probeRep(endpoint("api.example.com", "443", served)), scanRep([]files.Finding{f}))
	var buf bytes.Buffer
	if err := rep.WriteText(&buf); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(buf.String(), 0x1b) {
		t.Errorf("escape sequence reached the terminal: %q", buf.String())
	}
}
