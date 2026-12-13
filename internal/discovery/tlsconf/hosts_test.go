package tlsconf

import (
	"reflect"
	"testing"
)

func TestMatchHost(t *testing.T) {
	tests := []struct {
		name, host string
		want       bool
	}{
		{"api.example.com", "api.example.com", true},
		{"API.Example.COM", "api.example.com", true},
		{"api.example.com.", "api.example.com", true},
		{"api.example.com", "API.example.com.", true},
		{"api.example.com", "web.example.com", false},
		{"*.example.com", "api.example.com", true},
		{"*.example.com", "a.b.example.com", false}, // one label only
		{"*.example.com", "example.com", false},     // not the apex
		{"*.example.com", ".example.com", false},
		{"*.example.com", "xexample.com", false},
		{"*.com", "example.com", false}, // no wildcard over a bare TLD
		{"*", "example.com", false},
		{"api.*.example.com", "api.x.example.com", false}, // only a leftmost wildcard
		{"a*.example.com", "ab.example.com", false},       // partial-label wildcards are not supported
		{"127.0.0.1", "127.0.0.1", false},                 // IP-literal targets never match by name
		{"*.0.0.1", "127.0.0.1", false},
		{"::1", "::1", false},
		{"api.example.com", "[::1]", false},
		{"", "api.example.com", false},
		{"_", "api.example.com", false},
		{"~^api\\..*$", "api.example.com", false},
		{"$host", "api.example.com", false},
	}
	for _, tt := range tests {
		if got := MatchHost(tt.name, tt.host); got != tt.want {
			t.Errorf("MatchHost(%q, %q) = %v, want %v", tt.name, tt.host, got, tt.want)
		}
	}
}

func FuzzMatchHost(f *testing.F) {
	for _, s := range []string{"*.example.com", "a.b", "", "*", "[::1]", "xn--a.example", "\x00"} {
		f.Add(s, s)
	}
	f.Fuzz(func(t *testing.T, name, host string) {
		if len(name) > 1000 || len(host) > 1000 {
			return
		}
		got := MatchHost(name, host)
		if got && IsIPLiteral(host) {
			t.Fatalf("IP literal %q matched %q", host, name)
		}
		if _, ok := NormalizeHost(name); !ok && got {
			t.Fatalf("invalid name %q matched %q", name, host)
		}
	})
}

const nginxHostsConf = `http {
    ssl_protocols TLSv1.2;
    server {
        listen 443 ssl;
        server_name api.example.com *.apps.example.com _ ~^re\.gex$ $dyn;
        ssl_protocols TLSv1.2;
        location /x {
            ssl_ecdh_curve prime256v1;
        }
    }
    server {
        server_name other.example.com;
        ssl_protocols TLSv1.2;
    }
}
`

func TestNginxHostsAndBlocks(t *testing.T) {
	an := AnalyzeNginxDoc([]byte(nginxHostsConf))
	if len(an.Hosts) != 2 {
		t.Fatalf("hosts = %+v", an.Hosts)
	}
	h := an.Hosts[0]
	if want := []string{"*.apps.example.com", "api.example.com"}; !reflect.DeepEqual(h.Binding.Names, want) {
		t.Errorf("names = %v, want %v (underscore, regex and variable names skipped)", h.Binding.Names, want)
	}
	if h.Line != 3 || !reflect.DeepEqual(h.BlockPath, []int{1, 3}) {
		t.Errorf("block = line %d path %v, want 3 [1 3]", h.Line, h.BlockPath)
	}
	if an.Hosts[1].Line != 11 || an.Hosts[1].Binding.Names[0] != "other.example.com" {
		t.Errorf("second host = %+v", an.Hosts[1])
	}
	paths := map[int][]int{}
	for _, r := range an.Results {
		paths[r.Line] = r.Info.BlockPath
	}
	for line, want := range map[int][]int{2: {1}, 6: {1, 3}, 8: {1, 3, 7}, 13: {1, 11}} {
		if got, ok := paths[line]; !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("finding at line %d: block path %v (present %v), want %v", line, got, ok, want)
		}
	}
}

const apacheHostsConf = `ServerName global.example.com
SSLProtocol all -TLSv1.3
<IfModule ssl_module>
<VirtualHost *:443>
    ServerName "Web.Example.com:443"
    ServerAlias www.example.com *.alias.example.com
    SSLProtocol all -TLSv1.3
</VirtualHost>
</IfModule>
<VirtualHost *:8443>
    ServerName second.example.com
</VirtualHost>
`

func TestApacheHostsAndBlocks(t *testing.T) {
	an := AnalyzeApacheDoc([]byte(apacheHostsConf))
	byLine := map[int]HostResult{}
	for _, h := range an.Hosts {
		byLine[h.Line] = h
	}
	if len(an.Hosts) != 3 {
		t.Fatalf("hosts = %+v", an.Hosts)
	}
	if g := byLine[1]; len(g.BlockPath) != 0 || g.Binding.Names[0] != "global.example.com" {
		t.Errorf("server-level host = %+v", g)
	}
	v := byLine[4]
	if want := []string{"*.alias.example.com", "web.example.com", "www.example.com"}; !reflect.DeepEqual(v.Binding.Names, want) {
		t.Errorf("vhost names = %v, want %v", v.Binding.Names, want)
	}
	if !reflect.DeepEqual(v.BlockPath, []int{3, 4}) {
		t.Errorf("vhost path = %v, want [3 4]", v.BlockPath)
	}
	if byLine[10].Binding.Names[0] != "second.example.com" {
		t.Errorf("second vhost = %+v", byLine[10])
	}
	paths := map[int][]int{}
	for _, r := range an.Results {
		paths[r.Line] = r.Info.BlockPath
	}
	if len(paths[2]) != 0 || !reflect.DeepEqual(paths[7], []int{3, 4}) {
		t.Errorf("finding block paths = %v", paths)
	}
}

func TestIngressAndACMHosts(t *testing.T) {
	ing := `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
  namespace: prod
  annotations:
    alb.ingress.kubernetes.io/ssl-policy: ELBSecurityPolicy-2016-08
spec:
  tls:
    - hosts: ["Shop.Example.com", "*.shop.example.com"]
      secretName: shop-tls
    - secretName: other-tls
  rules:
    - host: api.example.com
    - host: "{{ .Values.host }}"
`
	an := AnalyzeYAML([]byte(ing))
	if len(an.Hosts) != 1 {
		t.Fatalf("hosts = %+v", an.Hosts)
	}
	b := an.Hosts[0].Binding
	if b.Context != "Ingress/prod/web" || b.Namespace != "prod" || an.Hosts[0].Line != 1 {
		t.Errorf("binding = %+v line %d", b, an.Hosts[0].Line)
	}
	if want := []string{"*.shop.example.com", "api.example.com", "shop.example.com"}; !reflect.DeepEqual(b.Names, want) {
		t.Errorf("names = %v, want %v (templated host skipped)", b.Names, want)
	}
	if len(b.TLSSecrets) != 2 || b.TLSSecrets[0].Secret != "other-tls" || b.TLSSecrets[1].Secret != "shop-tls" ||
		!reflect.DeepEqual(b.TLSSecrets[1].Hosts, []string{"*.shop.example.com", "shop.example.com"}) {
		t.Errorf("secrets = %+v", b.TLSSecrets)
	}
	if len(an.Results) == 0 || an.Results[0].Info.Context != b.Context {
		t.Errorf("ingress findings must share the binding context %q: %+v", b.Context, an.Results)
	}

	tf := `resource "aws_acm_certificate" "web" {
  domain_name               = "Example.com"
  subject_alternative_names = ["*.example.com", "api.example.com", var.extra]
  validation_method         = "DNS"
}
resource "aws_acm_certificate" "dyn" {
  domain_name = var.domain
}
`
	ta := AnalyzeTerraform("main.tf", []byte(tf))
	if len(ta.Hosts) != 1 {
		t.Fatalf("acm hosts = %+v", ta.Hosts)
	}
	if got := ta.Hosts[0].Binding; got.Context != "resource.aws_acm_certificate.web" || got.Source != HostsACM {
		t.Errorf("acm binding = %+v", got)
	}
	// The SAN list holds a reference, so the whole list is dynamic: only the literal domain_name counts.
	if want := []string{"example.com"}; !reflect.DeepEqual(ta.Hosts[0].Binding.Names, want) {
		t.Errorf("acm names = %v, want %v", ta.Hosts[0].Binding.Names, want)
	}
	tf2 := `resource "aws_acm_certificate" "web" {
  domain_name               = "example.com"
  subject_alternative_names = ["*.example.com", "api.example.com"]
}
`
	ta = AnalyzeTerraform("main.tf", []byte(tf2))
	if want := []string{"*.example.com", "api.example.com", "example.com"}; len(ta.Hosts) != 1 || !reflect.DeepEqual(ta.Hosts[0].Binding.Names, want) {
		t.Errorf("acm names = %+v, want %v", ta.Hosts, want)
	}
}
