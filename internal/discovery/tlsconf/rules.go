// Package tlsconf statically analyses nginx, Apache httpd and Envoy (JSON)
// configuration text for TLS settings that block or weaken hybrid
// post-quantum key exchange. It parses directive by directive: includes and
// inheritance between http/server/location levels are not resolved, so every
// finding is about one directive as written, not about the effective
// configuration of a running server.
package tlsconf

// Severity is a small fixed enum:
//
//	high   hybrid post-quantum key exchange cannot happen with this directive
//	medium hybrid key exchange is overridden away from the library default
//	low    a classical weakness, unrelated to post-quantum readiness
//	info   an inventory item (for example a referenced certificate file)
const (
	SevHigh   = "high"
	SevMedium = "medium"
	SevLow    = "low"
	SevInfo   = "info"
)

// Checked is the date every source below was read.
const Checked = "2026-12-12"

// Source scopes. A finding cites the source whose scope matches its directive.
const (
	ScopeNginxSSL   = "nginx:ngx_http_ssl_module"
	ScopeNginxProxy = "nginx:ngx_http_proxy_module"
	ScopeApache     = "apache:mod_ssl"
	ScopeEnvoy      = "envoy:TlsParameters"
	ScopeOpenSSL    = "openssl:SSL_CTX_set1_groups_list"
	ScopeHybrid     = "ietf:draft-ietf-tls-ecdhe-mlkem"
	ScopeLegacy     = "ietf:rfc8996"
)

// Source is a primary document backing a rule.
type Source struct {
	Scope   string `json:"scope"`
	URL     string `json:"url"`
	Checked string `json:"checked"`
}

// Rule is one check. VerifiedBy is "vendor": the behaviour was confirmed in
// the vendor's own documentation, not by running the software.
type Rule struct {
	ID         string
	Severity   string
	Title      string
	VerifiedBy string
	Sources    []Source
}

// Rule IDs.
const (
	RuleTLS13Disabled = "TLSCONF-TLS13-DISABLED"
	RuleLegacy        = "TLSCONF-LEGACY-PROTOCOL"
	RuleGroupsNoHyb   = "TLSCONF-GROUPS-NO-HYBRID"
	RuleCertRef       = "TLSCONF-CERT-REF"
)

func src(scope, url string) Source { return Source{Scope: scope, URL: url, Checked: Checked} }

var (
	srcNginxSSL   = src(ScopeNginxSSL, "https://nginx.org/en/docs/http/ngx_http_ssl_module.html")
	srcNginxProxy = src(ScopeNginxProxy, "https://nginx.org/en/docs/http/ngx_http_proxy_module.html")
	srcApache     = src(ScopeApache, "https://httpd.apache.org/docs/2.4/mod/mod_ssl.html")
	srcEnvoy      = src(ScopeEnvoy, "https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/transport_sockets/tls/v3/common.proto")
	srcOpenSSL    = src(ScopeOpenSSL, "https://raw.githubusercontent.com/openssl/openssl/openssl-3.5/doc/man3/SSL_CTX_set1_curves.pod")
	srcHybrid     = src(ScopeHybrid, "https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/")
	srcLegacy     = src(ScopeLegacy, "https://www.rfc-editor.org/rfc/rfc8996.html")
)

var rules = []Rule{
	{
		ID: RuleTLS13Disabled, Severity: SevHigh, VerifiedBy: "vendor",
		Title:   "TLS 1.3 disabled: the hybrid ML-KEM groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) are defined for TLS 1.3, so hybrid post-quantum key exchange cannot be negotiated",
		Sources: []Source{srcNginxSSL, srcNginxProxy, srcApache, srcEnvoy, srcHybrid},
	},
	{
		ID: RuleLegacy, Severity: SevLow, VerifiedBy: "vendor",
		Title:   "legacy protocol enabled (SSLv2, SSLv3, TLS 1.0 or TLS 1.1): a classical weakness, not a post-quantum one",
		Sources: []Source{srcNginxSSL, srcNginxProxy, srcApache, srcLegacy},
	},
	{
		ID: RuleGroupsNoHyb, Severity: SevMedium, VerifiedBy: "vendor",
		Title:   "pinned group list without a hybrid ML-KEM group: if linked against OpenSSL 3.5 or later, this overrides the built-in default list, which selects X25519MLKEM768",
		Sources: []Source{srcNginxSSL, srcNginxProxy, srcApache, srcEnvoy, srcOpenSSL},
	},
	{
		ID: RuleCertRef, Severity: SevInfo, VerifiedBy: "vendor",
		Title:   "certificate file referenced by the configuration",
		Sources: []Source{srcNginxSSL, srcNginxProxy, srcApache, srcEnvoy},
	},
}

// Rules returns the rule table (a copy, in ID order).
func Rules() []Rule { return append([]Rule(nil), rules...) }

func ruleByID(id string) Rule {
	for _, r := range rules {
		if r.ID == id {
			return r
		}
	}
	return Rule{ID: id}
}

// SourceURL returns the URL of the rule's source with the given scope.
func (r Rule) SourceURL(scope string) string {
	for _, s := range r.Sources {
		if s.Scope == scope {
			return s.URL
		}
	}
	return ""
}
