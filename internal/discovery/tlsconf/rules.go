// Package tlsconf statically analyses nginx, Apache httpd, Envoy (JSON and
// YAML), Terraform and Kubernetes configuration for TLS and key settings that
// block or weaken hybrid post-quantum key exchange, or that fix a
// quantum-vulnerable key algorithm. It parses directive by directive:
// includes, modules and inheritance between configuration levels are not
// resolved, so every finding is about one setting as written, not about the
// effective configuration of a running system.
package tlsconf

// Severity is a small fixed enum:
//
//	high   hybrid post-quantum key exchange cannot happen with this setting
//	medium hybrid key exchange is overridden away from the library default
//	low    a classical weakness, unrelated to post-quantum readiness
//	info   an inventory item (a referenced certificate, a classical key choice)
const (
	SevHigh   = "high"
	SevMedium = "medium"
	SevLow    = "low"
	SevInfo   = "info"
)

// Checked is the date the slice 2 sources were read; Checked13 the slice 3 ones.
const (
	Checked   = "2026-12-12"
	Checked13 = "2026-12-13"
)

// Source scopes. A finding cites the sources whose scope matches its setting.
const (
	ScopeNginxSSL   = "nginx:ngx_http_ssl_module"
	ScopeNginxProxy = "nginx:ngx_http_proxy_module"
	ScopeApache     = "apache:mod_ssl"
	ScopeEnvoy      = "envoy:TlsParameters"
	ScopeOpenSSL    = "openssl:SSL_CTX_set1_groups_list"
	ScopeHybrid     = "ietf:draft-ietf-tls-ecdhe-mlkem"
	ScopeLegacy     = "ietf:rfc8996"

	ScopeALBPolicies     = "aws:alb-security-policies"
	ScopeNLBPolicies     = "aws:nlb-security-policies"
	ScopeTFLBListener    = "terraform-aws:lb_listener"
	ScopeCloudFront      = "aws:cloudfront-viewer-protocols"
	ScopeGCPSSLPolicy    = "gcp:ssl-policies"
	ScopeTFGCPSSLPolicy  = "terraform-google:compute_ssl_policy"
	ScopeAzureAppGW      = "azure:appgw-ssl-policy"
	ScopeTFAzureAppGW    = "terraform-azurerm:application_gateway"
	ScopeKMSKeySpec      = "aws:kms-key-spec"
	ScopeTFKMSKey        = "terraform-aws:kms_key"
	ScopeACM             = "aws:acm-request-certificate"
	ScopeTLSPrivateKey   = "terraform-tls:private_key"
	ScopeIngressNginxCM  = "ingress-nginx:configmap"
	ScopeIngressNginxAnn = "ingress-nginx:annotations"
	ScopeLBCIngress      = "aws-lbc:ingress-annotations"
	ScopeLBCService      = "aws-lbc:service-annotations"
	ScopeCertManager     = "cert-manager:api"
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
	RulePolicyUnknown = "TLSCONF-POLICY-UNRECOGNISED"
	RuleClassicalKey  = "IAC-CLASSICAL-KEY"
)

func src(scope, url string) Source   { return Source{Scope: scope, URL: url, Checked: Checked} }
func src13(scope, url string) Source { return Source{Scope: scope, URL: url, Checked: Checked13} }

var (
	srcNginxSSL   = src(ScopeNginxSSL, "https://nginx.org/en/docs/http/ngx_http_ssl_module.html")
	srcNginxProxy = src(ScopeNginxProxy, "https://nginx.org/en/docs/http/ngx_http_proxy_module.html")
	srcApache     = src(ScopeApache, "https://httpd.apache.org/docs/2.4/mod/mod_ssl.html")
	srcEnvoy      = src(ScopeEnvoy, "https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/transport_sockets/tls/v3/common.proto")
	srcOpenSSL    = src(ScopeOpenSSL, "https://raw.githubusercontent.com/openssl/openssl/openssl-3.5/doc/man3/SSL_CTX_set1_curves.pod")
	srcHybrid     = src(ScopeHybrid, "https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/")
	srcLegacy     = src(ScopeLegacy, "https://www.rfc-editor.org/rfc/rfc8996.html")

	srcALB      = src13(ScopeALBPolicies, "https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html")
	srcNLB      = src13(ScopeNLBPolicies, "https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html")
	srcTFLB     = src13(ScopeTFLBListener, "https://raw.githubusercontent.com/hashicorp/terraform-provider-aws/main/website/docs/r/lb_listener.html.markdown")
	srcCF       = src13(ScopeCloudFront, "https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html")
	srcGCP      = src13(ScopeGCPSSLPolicy, "https://docs.cloud.google.com/load-balancing/docs/ssl-policies-concepts")
	srcTFGCP    = src13(ScopeTFGCPSSLPolicy, "https://raw.githubusercontent.com/hashicorp/terraform-provider-google/main/website/docs/r/compute_ssl_policy.html.markdown")
	srcAzure    = src13(ScopeAzureAppGW, "https://learn.microsoft.com/en-us/azure/application-gateway/application-gateway-ssl-policy-overview")
	srcTFAzure  = src13(ScopeTFAzureAppGW, "https://raw.githubusercontent.com/hashicorp/terraform-provider-azurerm/main/website/docs/r/application_gateway.html.markdown")
	srcKMS      = src13(ScopeKMSKeySpec, "https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html")
	srcTFKMS    = src13(ScopeTFKMSKey, "https://raw.githubusercontent.com/hashicorp/terraform-provider-aws/main/website/docs/r/kms_key.html.markdown")
	srcACM      = src13(ScopeACM, "https://docs.aws.amazon.com/acm/latest/APIReference/API_RequestCertificate.html")
	srcTLSKey   = src13(ScopeTLSPrivateKey, "https://raw.githubusercontent.com/hashicorp/terraform-provider-tls/main/docs/resources/private_key.md")
	srcIngCM    = src13(ScopeIngressNginxCM, "https://kubernetes.github.io/ingress-nginx/user-guide/nginx-configuration/configmap/")
	srcIngAnn   = src13(ScopeIngressNginxAnn, "https://kubernetes.github.io/ingress-nginx/user-guide/nginx-configuration/annotations/")
	srcLBCIng   = src13(ScopeLBCIngress, "https://kubernetes-sigs.github.io/aws-load-balancer-controller/latest/guide/ingress/annotations/")
	srcLBCSvc   = src13(ScopeLBCService, "https://kubernetes-sigs.github.io/aws-load-balancer-controller/latest/guide/service/annotations/")
	srcCertMgr  = src13(ScopeCertManager, "https://cert-manager.io/docs/reference/api-docs/")
	policyDocs  = []Source{srcALB, srcNLB, srcTFLB, srcLBCIng, srcLBCSvc}
	protocolIaC = []Source{srcAzure, srcTFAzure, srcIngCM, srcIngAnn}
)

var rules = []Rule{
	{
		ID: RuleTLS13Disabled, Severity: SevHigh, VerifiedBy: "vendor",
		Title:   "TLS 1.3 disabled: the hybrid ML-KEM groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) are defined for TLS 1.3, so hybrid post-quantum key exchange cannot be negotiated",
		Sources: concat([]Source{srcNginxSSL, srcNginxProxy, srcApache, srcEnvoy, srcHybrid}, policyDocs, protocolIaC),
	},
	{
		ID: RuleLegacy, Severity: SevLow, VerifiedBy: "vendor",
		Title:   "legacy protocol enabled (SSLv2, SSLv3, TLS 1.0 or TLS 1.1): a classical weakness, not a post-quantum one",
		Sources: concat([]Source{srcNginxSSL, srcNginxProxy, srcApache, srcLegacy, srcCF, srcGCP, srcTFGCP}, policyDocs, protocolIaC),
	},
	{
		ID: RuleGroupsNoHyb, Severity: SevMedium, VerifiedBy: "vendor",
		Title:   "key-exchange groups without a hybrid ML-KEM group: a pinned list overrides the default (OpenSSL 3.5 and later select X25519MLKEM768 by default), or a managed policy does not offer hybrid groups",
		Sources: concat([]Source{srcNginxSSL, srcNginxProxy, srcApache, srcEnvoy, srcOpenSSL, srcGCP, srcTFGCP}, policyDocs, protocolIaC),
	},
	{
		ID: RuleCertRef, Severity: SevInfo, VerifiedBy: "vendor",
		Title:   "certificate file referenced by the configuration",
		Sources: []Source{srcNginxSSL, srcNginxProxy, srcApache, srcEnvoy},
	},
	{
		ID: RulePolicyUnknown, Severity: SevInfo, VerifiedBy: "vendor",
		Title:   "unrecognised ELB security policy, not assessed",
		Sources: policyDocs,
	},
	{
		ID: RuleClassicalKey, Severity: SevInfo, VerifiedBy: "vendor",
		Title:   "quantum-vulnerable key algorithm (broken by Shor's algorithm on a cryptographically relevant quantum computer); a post-quantum alternative is named only where the vendor documents one",
		Sources: []Source{srcKMS, srcTFKMS, srcACM, srcTLSKey, srcCertMgr},
	},
}

func concat(parts ...[]Source) []Source {
	var out []Source
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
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
