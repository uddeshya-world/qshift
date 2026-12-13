package correlate

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/uddeshya-world/qshift/internal/discovery/files"
	"github.com/uddeshya-world/qshift/internal/discovery/probe"
	"github.com/uddeshya-world/qshift/internal/reachability"
)

type tree struct {
	t   *testing.T
	dir string
}

func (tr tree) put(name, body string) {
	tr.t.Helper()
	p := filepath.Join(tr.dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		tr.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		tr.t.Fatal(err)
	}
}

// served returns the CertInfo a probe would report for a PEM certificate.
func servedInfo(t *testing.T, certPEM []byte) probe.CertInfo {
	t.Helper()
	b, _ := pem.Decode(certPEM)
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return probe.DescribeCert(c)
}

func (tr tree) scan() files.Report {
	tr.t.Helper()
	sr, err := files.Scan(context.Background(), "test", []string{tr.dir})
	if err != nil {
		tr.t.Fatal(err)
	}
	return sr
}

func byBase(e Endpoint, base string, kind string) []Correlation {
	var out []Correlation
	for _, c := range e.Correlations {
		if filepath.Base(c.Path) == base && c.Kind == kind {
			out = append(out, c)
		}
	}
	return out
}

func ruleCorr(e Endpoint, base, rule string) (Correlation, bool) {
	for _, c := range byBase(e, base, files.KindTLSConfig) {
		if len(c.Rules) == 1 && c.Rules[0] == rule {
			return c, true
		}
	}
	return Correlation{}, false
}

const nginxConf = `http {
    ssl_protocols TLSv1.2;
    server {
        server_name %s;
        ssl_certificate %s;
        ssl_protocols TLSv1.2;
    }
    server {
        server_name sibling.example.com;
        ssl_protocols TLSv1.2;
    }
}
`

func TestConfigCertUpgrade(t *testing.T) {
	servedPEM := selfSigned(t, "served.example.com")
	otherPEM := selfSigned(t, "other.example.com")
	info := servedInfo(t, servedPEM)

	setup := func(serverName, certPath string) (files.Report, tree) {
		tr := tree{t, t.TempDir()}
		tr.put("certs/site.crt", string(servedPEM))
		tr.put("certs/other.crt", string(otherPEM))
		tr.put("nginx/nginx.conf", fmt.Sprintf(nginxConf, serverName, certPath))
		return tr.scan(), tr
	}
	// The probed host never matches a declared name unless a case says so.
	run := func(sr files.Report, host string) (Report, Endpoint) {
		rep := Correlate(probeRep(endpoint(host, "443", info)), sr)
		return rep, rep.Endpoints[0]
	}

	t.Run("exact relative link, no hostname needed", func(t *testing.T) {
		sr, _ := setup("nomatch.example.com", "../certs/site.crt")
		rep, e := run(sr, "unrelated.example.com")
		ref, ok := ruleCorr(e, "nginx.conf", "TLSCONF-CERT-REF")
		if !ok || ref.Match != MatchConfigCert || ref.Confidence != ConfHigh || ref.Reachability != reachability.ReachableProduction {
			t.Fatalf("cert-ref = %+v (%v)", ref, ok)
		}
		if !strings.Contains(ref.Via, "block's ssl_certificate is the served certificate (") || !strings.Contains(ref.Via, "site.crt:1)") || ref.ServedAs != "leaf" {
			t.Errorf("via = %q servedAs = %q", ref.Via, ref.ServedAs)
		}
		hasRel := false
		for _, n := range ref.Notes {
			hasRel = hasRel || strings.HasPrefix(n, "relative path resolved")
		}
		if !hasRel {
			t.Errorf("the relative-path note was dropped: %+v", ref.Notes)
		}
		// Same block: upgraded. Sibling server block and http level: not listed at all (no hostname match).
		var inBlock, outer, sibling int
		for _, c := range byBase(e, "nginx.conf", files.KindTLSConfig) {
			switch c.Line {
			case 6:
				inBlock++
				if c.Match != MatchConfigCert || c.Confidence != ConfHigh || c.Reachability != reachability.ReachableProduction {
					t.Errorf("same-block finding = %+v", c)
				}
			case 2:
				outer++
			case 10:
				sibling++
			}
		}
		if inBlock != 1 || outer != 0 || sibling != 0 {
			t.Errorf("inBlock=%d outer=%d sibling=%d: %+v", inBlock, outer, sibling, e.Correlations)
		}
		if len(byBase(e, "nginx.conf", KindHostnames)) != 0 {
			t.Errorf("no hostname declaration should match: %+v", e.Correlations)
		}
		// Summary counts reflect the upgrade: cert file (cert-sha256) + cert-ref + same-block finding.
		if rep.Summary.FindingsHigh != 3 || rep.Summary.EndpointsHigh != 1 || rep.Summary.FindingsByReachability["REACHABLE_PRODUCTION"] != 3 {
			t.Errorf("summary = %+v", rep.Summary)
		}
	})

	t.Run("hostname match too: kept in alsoMatched, outer level stays medium", func(t *testing.T) {
		sr, _ := setup("served.example.com", "../certs/site.crt")
		_, e := run(sr, "served.example.com")
		var found bool
		for _, c := range byBase(e, "nginx.conf", files.KindTLSConfig) {
			switch c.Line {
			case 6:
				found = true
				if c.Match != MatchConfigCert || c.Confidence != ConfHigh || len(c.AlsoMatched) != 1 || c.AlsoMatched[0] != MatchHostname {
					t.Errorf("same-block = %+v", c)
				}
			case 2:
				if c.Match != MatchHostname || c.Confidence != ConfMedium || c.Reachability != reachability.Unknown || len(c.Notes) != 1 || c.Notes[0] != OuterNote {
					t.Errorf("outer-level finding must stay medium with the note: %+v", c)
				}
			case 10:
				t.Errorf("sibling server block must not associate: %+v", c)
			}
		}
		if !found {
			t.Errorf("same-block finding missing: %+v", e.Correlations)
		}
	})

	t.Run("link to an unserved certificate does not upgrade", func(t *testing.T) {
		sr, _ := setup("nomatch.example.com", "../certs/other.crt")
		rep, e := run(sr, "unrelated.example.com")
		for _, c := range e.Correlations {
			if c.Kind == files.KindTLSConfig {
				t.Errorf("unserved certificate produced %+v", c)
			}
		}
		if rep.Summary.EndpointsHigh != 1 { // only site.crt matches by hash
			t.Errorf("summary = %+v", rep.Summary)
		}
		// With a hostname match the block is medium, never high.
		_, e = run(sr, "nomatch.example.com")
		for _, c := range byBase(e, "nginx.conf", files.KindTLSConfig) {
			if c.Confidence != ConfMedium || c.Match != MatchHostname {
				t.Errorf("unserved link + hostname = %+v", c)
			}
		}
	})

	t.Run("dynamic and unresolved paths never upgrade", func(t *testing.T) {
		for _, p := range []string{"$ssl_dir/site.crt", "../certs/missing.crt"} {
			sr, _ := setup("nomatch.example.com", p)
			_, e := run(sr, "unrelated.example.com")
			for _, c := range e.Correlations {
				if c.Kind == files.KindTLSConfig {
					t.Errorf("path %q produced %+v", p, c)
				}
			}
		}
	})

	t.Run("proxy_ssl_certificate is not the served certificate", func(t *testing.T) {
		tr := tree{t, t.TempDir()}
		tr.put("certs/site.crt", string(servedPEM))
		tr.put("nginx/nginx.conf", "server {\n    proxy_ssl_certificate ../certs/site.crt;\n    ssl_protocols TLSv1.2;\n}\n")
		_, e := run(tr.scan(), "unrelated.example.com")
		for _, c := range e.Correlations {
			if c.Kind == files.KindTLSConfig {
				t.Errorf("upstream client certificate produced %+v", c)
			}
		}
	})

	t.Run("apache VirtualHost", func(t *testing.T) {
		tr := tree{t, t.TempDir()}
		tr.put("certs/site.crt", string(servedPEM))
		tr.put("httpd/site.conf", "SSLProtocol all -TLSv1.3\n<VirtualHost *:443>\n    SSLCertificateFile ../certs/site.crt\n    SSLProtocol all -TLSv1.3\n</VirtualHost>\n<VirtualHost *:8443>\n    SSLProtocol all -TLSv1.3\n</VirtualHost>\n")
		_, e := run(tr.scan(), "unrelated.example.com")
		lines := map[int]Correlation{}
		for _, c := range byBase(e, "site.conf", files.KindTLSConfig) {
			lines[c.Line] = c
		}
		if lines[4].Match != MatchConfigCert || lines[4].Confidence != ConfHigh || lines[3].Confidence != ConfHigh {
			t.Errorf("vhost findings = %+v", lines)
		}
		if _, ok := lines[7]; ok {
			t.Errorf("other VirtualHost associated: %+v", lines[7])
		}
	})
}

func TestIngressSecretUpgrade(t *testing.T) {
	servedPEM := selfSigned(t, "shop.example.com")
	otherPEM := selfSigned(t, "else.example.com")
	info := servedInfo(t, servedPEM)
	ingress := func(secret string) string {
		return fmt.Sprintf(`apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  namespace: prod
  annotations:
    alb.ingress.kubernetes.io/ssl-policy: ELBSecurityPolicy-2016-08
spec:
  tls:
    - hosts: [declared.example.com]
      secretName: %s
  rules:
    - host: declared.example.com
`, secret)
	}
	secret := func(name string, pemb []byte) string {
		return fmt.Sprintf("apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\nmetadata:\n  name: %s\n  namespace: prod\ndata:\n  tls.crt: %s\n", name, base64.StdEncoding.EncodeToString(pemb))
	}
	for _, tt := range []struct {
		name   string
		secret string // secretName used by the Ingress
		high   bool
	}{
		{"secret holds the served certificate", "shop-tls", true},
		{"secret holds a different certificate", "else-tls", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tr := tree{t, t.TempDir()}
			tr.put("k8s/ingress.yaml", ingress(tt.secret))
			tr.put("k8s/shop.yaml", secret("shop-tls", servedPEM))
			tr.put("k8s/else.yaml", secret("else-tls", otherPEM))
			// The probed host is not declared anywhere: only the Secret link can match.
			rep := Correlate(probeRep(endpoint("undeclared.example.com", "443", info)), tr.scan())
			c, ok := ruleCorr(rep.Endpoints[0], "ingress.yaml", "TLSCONF-TLS13-DISABLED")
			if tt.high {
				if !ok || c.Match != MatchConfigCert || c.Confidence != ConfHigh || c.Reachability != reachability.ReachableProduction ||
					!strings.Contains(c.Via, "Ingress/prod/shop tls secret prod/shop-tls holds the served certificate") {
					t.Fatalf("ingress finding = %+v (%v)", c, ok)
				}
				n := 0 // every finding of that Ingress is upgraded
				for _, c := range byBase(rep.Endpoints[0], "ingress.yaml", files.KindTLSConfig) {
					n++
					if c.Confidence != ConfHigh || c.Match != MatchConfigCert {
						t.Errorf("ingress finding = %+v", c)
					}
				}
				if n < 1 || rep.Summary.FindingsHigh != 1+n { // the Secret's certificate plus the Ingress findings
					t.Errorf("n=%d summary = %+v", n, rep.Summary)
				}
			} else if ok {
				t.Fatalf("different certificate produced %+v", c)
			}
		})
	}
}
