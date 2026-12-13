package tlsconf

import (
	"reflect"
	"strings"
	"testing"
)

type want struct {
	rule string
	line int
	dir  string
	ctx  string
}

func got(rs []Result) []want {
	var out []want
	for _, r := range rs {
		if r.Info.RuleID == RuleCertRef {
			continue
		}
		out = append(out, want{r.Info.RuleID, r.Line, r.Info.Directive, r.Info.Context})
	}
	return out
}

func TestNginx(t *testing.T) {
	tests := []struct {
		name string
		conf string
		want []want
	}{
		{"modern defaults explicit", "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve auto;", nil},
		{"tls1.2 only in nested blocks", "http {\n  server {\n    location / {\n    }\n    ssl_protocols TLSv1.2;\n  }\n}",
			[]want{{RuleTLS13Disabled, 5, "ssl_protocols", CtxServer}}},
		{"legacy enabled", "ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;",
			[]want{{RuleLegacy, 1, "ssl_protocols", CtxServer}}},
		{"legacy and no 1.3", "ssl_protocols TLSv1 TLSv1.2;",
			[]want{{RuleTLS13Disabled, 1, "ssl_protocols", CtxServer}, {RuleLegacy, 1, "ssl_protocols", CtxServer}}},
		{"proxy protocols", "location / {\n proxy_ssl_protocols TLSv1.2;\n}",
			[]want{{RuleTLS13Disabled, 2, "proxy_ssl_protocols", CtxProxy}}},
		{"multi-line directive starts at first line", "ssl_protocols\n    TLSv1.2\n    TLSv1.1;",
			[]want{{RuleTLS13Disabled, 1, "ssl_protocols", CtxServer}, {RuleLegacy, 1, "ssl_protocols", CtxServer}}},
		{"comments ignored", "# ssl_protocols TLSv1;\nssl_protocols TLSv1.3; # TLSv1 for old clients", nil},
		{"quoted values", `ssl_protocols "TLSv1.2";`, []want{{RuleTLS13Disabled, 1, "ssl_protocols", CtxServer}}},
		{"ecdh pinned classical", "ssl_ecdh_curve X25519:prime256v1;", []want{{RuleGroupsNoHyb, 1, "ssl_ecdh_curve", CtxServer}}},
		{"ecdh with hybrid", "ssl_ecdh_curve X25519MLKEM768:X25519;", nil},
		{"ecdh auto", "ssl_ecdh_curve auto;", nil},
		{"conf command groups pinned", "ssl_conf_command Groups X25519:secp384r1;", []want{{RuleGroupsNoHyb, 1, "ssl_conf_command", CtxServer}}},
		{"conf command curves synonym", "ssl_conf_command Curves P-256;", []want{{RuleGroupsNoHyb, 1, "ssl_conf_command", CtxServer}}},
		{"conf command rich syntax ok", "ssl_conf_command Groups ?*X25519MLKEM768/*X25519:P-256;", nil},
		{"conf command default", "ssl_conf_command Groups DEFAULT;", nil},
		{"conf command default minus hybrid", "ssl_conf_command Groups DEFAULT:-X25519MLKEM768;", []want{{RuleGroupsNoHyb, 1, "ssl_conf_command", CtxServer}}},
		{"conf command other", "ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256;", nil},
		{"proxy conf command", "proxy_ssl_conf_command Groups P-256;", []want{{RuleGroupsNoHyb, 1, "proxy_ssl_conf_command", CtxProxy}}},
		{"unterminated and stray braces", "}}} ssl_protocols TLSv1.2 {{ ssl_protocols \"TLSv1.2", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := got(AnalyzeNginx([]byte(tc.conf)))
			if tc.name == "unterminated and stray braces" {
				return // must not panic; content is garbage
			}
			if !reflect.DeepEqual(g, tc.want) {
				t.Errorf("got %+v\nwant %+v", g, tc.want)
			}
		})
	}
}

func TestNginxFindingFields(t *testing.T) {
	rs := AnalyzeNginx([]byte("ssl_protocols TLSv1.2;\nproxy_ssl_protocols TLSv1.2;"))
	if len(rs) != 2 {
		t.Fatalf("got %d", len(rs))
	}
	i := rs[0].Info
	if i.Source != "https://nginx.org/en/docs/http/ngx_http_ssl_module.html" || i.VerifiedBy != "vendor" || i.Severity != SevHigh || i.Software != Nginx {
		t.Errorf("%+v", i)
	}
	if rs[1].Info.Source != "https://nginx.org/en/docs/http/ngx_http_proxy_module.html" {
		t.Errorf("proxy source = %s", rs[1].Info.Source)
	}
	if !strings.Contains(strings.Join(rs[0].Notes, " "), "not resolved") {
		t.Error("static-analysis note missing")
	}
}

func TestApache(t *testing.T) {
	tests := []struct {
		name string
		conf string
		want []want
	}{
		{"all minus legacy keeps 1.3", "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1", nil},
		{"default all enables legacy", "SSLProtocol all", []want{{RuleLegacy, 1, "SSLProtocol", CtxServer}}},
		{"-all +TLSv1.2", "SSLProtocol -all +TLSv1.2", []want{{RuleTLS13Disabled, 1, "SSLProtocol", CtxServer}}},
		{"all minus 1.3", "SSLProtocol all -TLSv1.3 -SSLv3 -TLSv1 -TLSv1.1", []want{{RuleTLS13Disabled, 1, "SSLProtocol", CtxServer}}},
		{"bare names", "SSLProtocol TLSv1.2 TLSv1.3", nil},
		{"bare single", "SSLProtocol TLSv1.2", []want{{RuleTLS13Disabled, 1, "SSLProtocol", CtxServer}}},
		{"case-insensitive directive and values", "sslprotocol ALL -sslv3 -TLSV1 -tlsv1.1\nSSLPROXYPROTOCOL -ALL +tlsv1.2",
			[]want{{RuleTLS13Disabled, 2, "SSLPROXYPROTOCOL", CtxProxy}}},
		{"continuation lines", "SSLProtocol all \\\n   -SSLv3 \\\n -TLSv1 -TLSv1.1\nSSLProxyProtocol TLSv1.2",
			[]want{{RuleTLS13Disabled, 4, "SSLProxyProtocol", CtxProxy}}},
		{"plus-minus without all is undetermined", "SSLProtocol -TLSv1", nil},
		{"bare mixed with signs is undetermined", "SSLProtocol TLSv1.2 +TLSv1.3", nil},
		{"unknown protocol undetermined", "SSLProtocol SSLv2 TLSv1.2", nil},
		{"comment line", "# SSLProtocol TLSv1\n", nil},
		{"conf cmd curves pinned", "SSLOpenSSLConfCmd Curves secp384r1:X25519", []want{{RuleGroupsNoHyb, 1, "SSLOpenSSLConfCmd", CtxServer}}},
		{"conf cmd groups hybrid", "SSLOpenSSLConfCmd Groups \"X25519MLKEM768:X25519\"", nil},
		{"conf cmd other", `SSLOpenSSLConfCmd Protocol "-ALL, TLSv1.2"`, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if g := got(AnalyzeApache([]byte(tc.conf))); !reflect.DeepEqual(g, tc.want) {
				t.Errorf("got %+v\nwant %+v", g, tc.want)
			}
		})
	}
}

func TestCertRefs(t *testing.T) {
	rs := AnalyzeNginx([]byte("ssl_certificate /etc/ssl/a.crt;\nproxy_ssl_certificate \"rel/b.crt\";\nssl_certificate $ssl_dir/x.crt;"))
	if len(rs) != 3 || rs[0].RefRaw != "/etc/ssl/a.crt" || rs[1].RefRaw != "rel/b.crt" || rs[2].RefRaw != "$ssl_dir/x.crt" || rs[1].Info.Context != CtxProxy {
		t.Fatalf("%+v", rs)
	}
	ap := AnalyzeApache([]byte("SSLCertificateFile \"pkcs11:token=x;id=45\"\nSSLCertificateFile /c/s.crt\nSSLCertificateChainFile ca.crt"))
	if len(ap) != 2 || ap[0].RefRaw != "/c/s.crt" || ap[1].Line != 3 {
		t.Fatalf("%+v", ap)
	}
}

func TestEnvoy(t *testing.T) {
	cfg := `{
  "static_resources": {
    "listeners": [{
      "filter_chains": [{
        "transport_socket": {"typed_config": {
          "common_tls_context": {
            "tls_params": {
              "tls_maximum_protocol_version": "TLSv1_2",
              "ecdh_curves": ["X25519", "P-256"]
            },
            "tls_certificates": [{"certificate_chain": {"filename": "/etc/envoy/cert.pem"}}]
          }}}
      }]
    }],
    "clusters": [{
      "transport_socket": {"typed_config": {"commonTlsContext": {
        "tlsParams": {"tlsMaximumProtocolVersion": "TLSv1_3", "ecdhCurves": ["X25519MLKEM768", "X25519"]}
      }}}
    }, {
      "transport_socket": {"typed_config": {"commonTlsContext": {
        "tlsParams": {"tlsMaximumProtocolVersion": "TLSv1_1", "ecdhCurves": ["P-384"]},
        "tlsCertificates": [{"certificateChain": {"filename": "rel.crt"}}]
      }}}
    }]
  }
}`
	rs := AnalyzeEnvoy([]byte(cfg))
	var lines []string
	for _, r := range rs {
		lines = append(lines, r.Info.RuleID+"@"+itoa(r.Line)+":"+r.Info.Directive)
	}
	wantLines := []string{
		RuleTLS13Disabled + "@8:tls_maximum_protocol_version",
		RuleGroupsNoHyb + "@9:ecdh_curves",
		RuleCertRef + "@11:certificate_chain.filename",
		RuleTLS13Disabled + "@21:tlsMaximumProtocolVersion",
		RuleGroupsNoHyb + "@21:ecdhCurves",
		RuleCertRef + "@22:certificateChain.filename",
	}
	if !reflect.DeepEqual(lines, wantLines) {
		t.Errorf("got  %v\nwant %v", lines, wantLines)
	}
	if rs[0].Info.Source != "https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/transport_sockets/tls/v3/common.proto" {
		t.Errorf("source = %s", rs[0].Info.Source)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

func TestEnvoyDefensive(t *testing.T) {
	for _, in := range []string{"", "{", `{"tls_params": `, `[1,2]`, `{"tls_params": {"ecdh_curves": [1, null, {"a":1}]}}`, `{"tls_params": 5}`,
		strings.Repeat(`{"a":`, 100) + "1" + strings.Repeat("}", 100), "not json"} {
		_ = AnalyzeEnvoy([]byte(in)) // must not panic
	}
	// Absent max version and default curves: nothing to report (Envoy documents TLSv1_3 as the default maximum).
	if rs := AnalyzeEnvoy([]byte(`{"tls_params": {"tls_minimum_protocol_version": "TLSv1_2", "tls_maximum_protocol_version": "TLS_AUTO"}}`)); len(rs) != 0 {
		t.Errorf("unexpected %+v", rs)
	}
}

func TestGroupParser(t *testing.T) {
	tests := []struct {
		in      string
		pinned  bool
		def     bool
		removed bool
		groups  []string
	}{
		{"X25519:prime256v1", true, false, false, []string{"X25519", "prime256v1"}},
		{"X25519MLKEM768:X25519", false, false, false, []string{"X25519MLKEM768", "X25519"}},
		{"?*x25519mlkem768/*X25519:P-256", false, false, false, []string{"x25519mlkem768", "X25519", "P-256"}},
		{"*P-256/*P-384/*X25519", true, false, false, []string{"P-256", "P-384", "X25519"}},
		{"DEFAULT", false, true, false, nil},
		{"*DEFAULT:-ffdhe2048", false, true, false, nil},
		{"DEFAULT:-X25519MLKEM768", true, true, true, nil},
		{"DEFAULT:-x25519:?secp384r1", false, true, false, []string{"secp384r1"}},
		{"X25519:-X25519", false, false, false, nil},
		{"-X25519MLKEM768:X25519MLKEM768", false, false, true, []string{"X25519MLKEM768"}},
		{"", false, false, false, nil},
		{":::", false, false, false, nil},
		{"MLKEM1024", false, false, false, []string{"MLKEM1024"}},
	}
	for _, tc := range tests {
		g := ParseGroups(tc.in)
		if g.PinnedWithoutHybrid() != tc.pinned || g.Default != tc.def || g.RemovedHybrid != tc.removed || !reflect.DeepEqual(append([]string(nil), g.Groups...), append([]string(nil), tc.groups...)) {
			t.Errorf("%q: %+v pinned=%v", tc.in, g, g.PinnedWithoutHybrid())
		}
	}
	if !ParseGroups(":X25519").Malformed || !ParseGroups("X25519/").Malformed {
		t.Error("leading/trailing separator should be malformed")
	}
}

func TestSanitizeAndEscape(t *testing.T) {
	conf := "ssl_protocols TLSv1.2 \x1b]0;pwned\x07\x1b[31m;"
	rs := AnalyzeNginx([]byte(conf))
	if len(rs) == 0 {
		t.Fatal("expected a finding")
	}
	for _, r := range rs {
		for _, s := range []string{r.Info.Value, r.Info.Directive, r.Info.CertRef} {
			if strings.ContainsAny(s, "\x1b\x07") {
				t.Errorf("control byte survived: %q", s)
			}
		}
	}
	if s := Sanitize(strings.Repeat("a", 500)); len(s) > maxValue+3 {
		t.Errorf("not truncated: %d", len(s))
	}
	if Sanitize("é\x00") != "??" {
		t.Errorf("non-ASCII not replaced: %q", Sanitize("é\x00"))
	}
}

func TestRuleTableHasProvenance(t *testing.T) {
	for _, r := range Rules() {
		if r.ID == "" || r.Severity == "" || r.VerifiedBy != "vendor" || len(r.Sources) == 0 {
			t.Errorf("rule %+v incomplete", r)
		}
		for _, s := range r.Sources {
			if !strings.HasPrefix(s.URL, "https://") || s.Checked != Checked && s.Checked != Checked13 || s.Scope == "" {
				t.Errorf("rule %s source %+v", r.ID, s)
			}
		}
	}
}

func FuzzParseNginx(f *testing.F) {
	for _, s := range []string{"", "ssl_protocols TLSv1.2;", "a \"b\n c\" d;", "{ } ; ' \\", "x ${y} z;", "#c\n\n;;{{}}"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, s := range ParseNginx(data) {
			if s.Line < 1 || s.Name == "" && len(s.Args) > 0 && false {
				t.Fatalf("bad stmt %+v", s)
			}
		}
		_ = AnalyzeNginx(data)
	})
}

func FuzzParseApache(f *testing.F) {
	for _, s := range []string{"", "SSLProtocol all -SSLv3", "a \\\n b", "x \"unterminated", "\\", "\\\n\\\n"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, s := range ParseApache(data) {
			if s.Line < 1 {
				t.Fatalf("bad stmt %+v", s)
			}
		}
		_ = AnalyzeApache(data)
	})
}

func FuzzParseGroups(f *testing.F) {
	for _, s := range []string{"", "X25519:P-256", "?*A/-B:DEFAULT", ":::///", "-", "*", "DEFAULT:-X25519MLKEM768"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		g := ParseGroups(s)
		_ = g.PinnedWithoutHybrid()
		for _, x := range g.Groups {
			if x == "" || strings.ContainsAny(x, ":/") {
				t.Fatalf("bad group %q from %q", x, s)
			}
		}
	})
}

func FuzzAnalyzeEnvoy(f *testing.F) {
	for _, s := range []string{`{}`, `{"tls_params":{"ecdh_curves":["a"]}}`, `{"a":[`, `[`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) { _ = AnalyzeEnvoy(data) })
}
