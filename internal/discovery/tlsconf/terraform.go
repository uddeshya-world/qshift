package tlsconf

import (
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// tfAttr is a Terraform attribute read as a static literal.
type tfAttr struct {
	present bool   // the attribute is written in the block
	ok      bool   // ... and its value is a known literal
	s       string // literal value (strings, and numbers in plain decimal)
	line    int
}

type tfBlock struct {
	body *hclsyntax.Body
	data []byte
	an   *Analysis
}

// lit reads attribute name as a string or number literal. A reference,
// function call, interpolation or any expression that needs evaluation
// context is dynamic: it is counted and yields no value.
func (t tfBlock) lit(name string) tfAttr {
	a, ok := t.body.Attributes[name]
	if !ok {
		return tfAttr{}
	}
	out := tfAttr{present: true, line: a.NameRange.Start.Line}
	v, diags := a.Expr.Value(nil)
	if diags.HasErrors() || !v.IsWhollyKnown() || v.IsNull() {
		t.an.Dynamic++
		return out
	}
	switch {
	case v.Type() == cty.String:
		out.s, out.ok = v.AsString(), true
	case v.Type() == cty.Number:
		out.s, out.ok = v.AsBigFloat().Text('f', -1), true
	default:
		t.an.Dynamic++
	}
	return out
}

// strs reads a list-of-strings literal.
func (t tfBlock) strs(name string) (vals []string, present, ok bool) {
	a, has := t.body.Attributes[name]
	if !has {
		return nil, false, false
	}
	v, diags := a.Expr.Value(nil)
	if diags.HasErrors() || !v.IsWhollyKnown() || v.IsNull() || !(v.Type().IsTupleType() || v.Type().IsListType() || v.Type().IsSetType()) {
		t.an.Dynamic++
		return nil, true, false
	}
	for it := v.ElementIterator(); it.Next(); {
		_, e := it.Element()
		if e.IsNull() || e.Type() != cty.String {
			t.an.Dynamic++
			return nil, true, false
		}
		vals = append(vals, e.AsString())
	}
	return vals, true, true
}

func (t tfBlock) blocks(typ string) []tfBlock {
	var out []tfBlock
	for _, b := range t.body.Blocks {
		if b.Type == typ {
			out = append(out, tfBlock{b.Body, t.data, t.an})
		}
	}
	return out
}

// AnalyzeTerraform analyses Terraform HCL (*.tf, not .tf.json). Only static
// literals are evaluated; documented provider defaults apply only where the
// attribute is absent.
func AnalyzeTerraform(path string, data []byte) Analysis {
	var an Analysis
	f, diags := hclsyntax.ParseConfig(data, path, hcl.InitialPos)
	if diags.HasErrors() || f == nil {
		an.Unparsed = true
		return an
	}
	body, ok := f.Body.(*hclsyntax.Body)
	if !ok {
		an.Unparsed = true
		return an
	}
	for _, b := range body.Blocks {
		if b.Type != "resource" || len(b.Labels) != 2 {
			continue
		}
		typ, name := b.Labels[0], b.Labels[1]
		t := tfBlock{b.Body, data, &an}
		ctx := resourceCtx(typ, name)
		line := b.TypeRange.Start.Line
		switch typ {
		case "aws_lb_listener", "aws_alb_listener":
			an.Results = append(an.Results, tfListener(t, ctx, line)...)
		case "aws_cloudfront_distribution":
			an.Results = append(an.Results, tfCloudFront(t, ctx)...)
		case "google_compute_ssl_policy":
			an.Results = append(an.Results, tfGCP(t, ctx, line)...)
		case "azurerm_application_gateway":
			an.Results = append(an.Results, tfAzure(t, ctx)...)
		case "aws_kms_key":
			an.Results = append(an.Results, tfKMS(t, ctx)...)
		case "aws_acm_certificate":
			if h, ok := tfACMHosts(t, ctx, line); ok {
				an.Hosts = append(an.Hosts, h)
			}
			an.Results = append(an.Results, tfACM(t, ctx, line)...)
		case "tls_private_key":
			an.Results = append(an.Results, tfTLSKey(t, ctx)...)
		}
	}
	return an
}

func tfListener(t tfBlock, ctx string, line int) []Result {
	proto := t.lit("protocol")
	if !proto.ok || (proto.s != "HTTPS" && proto.s != "TLS") {
		return nil
	}
	elb := ScopeALBPolicies
	if proto.s == "TLS" {
		elb = ScopeNLBPolicies
	}
	pol := t.lit("ssl_policy")
	switch {
	case pol.ok:
		return classifyELB(pol.s, Terraform, "ssl_policy", ctx, CtxServer, pol.line, []string{elb})
	case pol.present:
		return nil // dynamic
	}
	return classifyELB(TerraformELBDefault, Terraform, "ssl_policy", ctx, CtxServer, line, []string{elb, ScopeTFLBListener},
		"ssl_policy unset; Terraform default "+TerraformELBDefault)
}

func tfCloudFront(t tfBlock, ctx string) []Result {
	var out []Result
	for _, vc := range t.blocks("viewer_certificate") {
		m := vc.lit("minimum_protocol_version")
		if !m.ok {
			continue // unset is skipped: the provider default depends on cloudfront_default_certificate
		}
		switch m.s {
		case "SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016":
			out = append(out, iacResult(RuleLegacy, Terraform, "viewer_certificate.minimum_protocol_version", m.s, ctx, CtxServer, m.line,
				[]string{ScopeCloudFront}, "policy permits TLS 1.0 or older (SSLv3) viewers; every CloudFront viewer policy supports TLS 1.3 and hybrid post-quantum key exchange, so this is a classical weakness only"))
		}
	}
	return out
}

func tfGCP(t tfBlock, ctx string, line int) []Result {
	scopes := []string{ScopeGCPSSLPolicy, ScopeTFGCPSSLPolicy}
	var out []Result
	m := t.lit("min_tls_version")
	switch {
	case m.ok && (m.s == "TLS_1_0" || m.s == "TLS_1_1"):
		out = append(out, iacResult(RuleLegacy, Terraform, "min_tls_version", m.s, ctx, CtxServer, m.line, scopes,
			"a minimum below TLS 1.3 does not disable TLS 1.3"))
	case !m.present:
		out = append(out, iacResult(RuleLegacy, Terraform, "min_tls_version", "TLS_1_0", ctx, CtxServer, line, scopes,
			"min_tls_version unset; default TLS_1_0 (does not disable TLS 1.3)"))
	}
	if pq := t.lit("post_quantum_key_exchange"); pq.ok && pq.s == "DEFERRED" {
		out = append(out, iacResult(RuleGroupsNoHyb, Terraform, "post_quantum_key_exchange", pq.s, ctx, CtxServer, pq.line, scopes,
			"DEFERRED disallows X25519MLKEM768 until October 2027; DEFAULT and ENABLED allow it"))
	}
	return out
}

func tfAzure(t tfBlock, ctx string) []Result {
	var out []Result
	policies := t.blocks("ssl_policy")
	for _, prof := range t.blocks("ssl_profile") {
		policies = append(policies, prof.blocks("ssl_policy")...)
	}
	scopes := []string{ScopeAzureAppGW, ScopeTFAzureAppGW}
	for _, p := range policies {
		if n := p.lit("policy_name"); n.ok {
			out = append(out, classifyAzure(n.s, "ssl_policy.policy_name", ctx, n.line)...)
		}
		if vals, present, ok := p.strs("disabled_protocols"); present && ok {
			for _, v := range vals {
				if v == "TLSv1_3" {
					out = append(out, iacResult(RuleTLS13Disabled, Terraform, "ssl_policy.disabled_protocols", strings.Join(vals, ","), ctx, CtxServer,
						p.body.Attributes["disabled_protocols"].NameRange.Start.Line, scopes, "TLSv1_3 is in disabled_protocols"))
					break
				}
			}
		}
		if m := p.lit("min_protocol_version"); m.ok && (m.s == "TLSv1_0" || m.s == "TLSv1_1") {
			out = append(out, iacResult(RuleLegacy, Terraform, "ssl_policy.min_protocol_version", m.s, ctx, CtxServer, m.line, scopes,
				"minimum protocol version below TLS 1.2"))
		}
	}
	return out
}

var kmsClassical = map[string]bool{
	"RSA_2048": true, "RSA_3072": true, "RSA_4096": true,
	"ECC_NIST_P256": true, "ECC_NIST_P384": true, "ECC_NIST_P521": true,
	"ECC_NIST_EDWARDS25519": true, "ECC_SECG_P256K1": true, "SM2": true,
}

func tfKMS(t tfBlock, ctx string) []Result {
	spec := t.lit("customer_master_key_spec")
	if !spec.ok || !kmsClassical[spec.s] {
		return nil
	}
	alt := "ML-DSA (ML_DSA_44/65/87) for SIGN_VERIFY keys, ML-KEM (ML_KEM_512/768/1024) for ENCRYPT_DECRYPT or KEY_AGREEMENT keys"
	u := t.lit("key_usage")
	usage := "ENCRYPT_DECRYPT" // documented default when key_usage is unset
	switch {
	case u.ok:
		usage = u.s
	case u.present:
		usage = "dynamic"
	}
	if u.ok {
		switch u.s {
		case "SIGN_VERIFY":
			alt = "AWS KMS offers ML-DSA (ML_DSA_44, ML_DSA_65, ML_DSA_87) for sign/verify"
		case "ENCRYPT_DECRYPT", "KEY_AGREEMENT":
			alt = "AWS KMS offers ML-KEM (ML_KEM_512, ML_KEM_768, ML_KEM_1024)"
		}
	}
	res := iacResult(RuleClassicalKey, Terraform, "customer_master_key_spec", spec.s, ctx, "", spec.line,
		[]string{ScopeKMSKeySpec, ScopeTFKMSKey}, "classical asymmetric KMS key; PQ alternative: "+alt)
	res.Info.Usage = usage
	return []Result{res}
}

var acmAlgorithms = map[string]bool{
	"RSA_1024": true, "RSA_2048": true, "RSA_3072": true, "RSA_4096": true,
	"EC_prime256v1": true, "EC_secp384r1": true, "EC_secp521r1": true,
}

func tfACM(t tfBlock, ctx string, line int) []Result {
	k := t.lit("key_algorithm")
	switch {
	case k.ok && acmAlgorithms[k.s]:
		return []Result{iacResult(RuleClassicalKey, Terraform, "key_algorithm", k.s, ctx, "", k.line, []string{ScopeACM},
			"no PQ option documented by ACM")}
	case k.present:
		return nil
	}
	// Unset: ACM's documented default applies to requested certificates only.
	_, hasDomain := t.body.Attributes["domain_name"]
	_, imported := t.body.Attributes["certificate_body"]
	if !hasDomain || imported {
		return nil
	}
	return []Result{iacResult(RuleClassicalKey, Terraform, "key_algorithm", "RSA_2048", ctx, "", line, []string{ScopeACM},
		"key_algorithm unset; ACM default RSA_2048", "no PQ option documented by ACM")}
}

func tfTLSKey(t tfBlock, ctx string) []Result {
	alg := t.lit("algorithm")
	if !alg.ok {
		return nil
	}
	value := ""
	switch alg.s {
	case "RSA":
		bits := t.lit("rsa_bits")
		switch {
		case bits.ok:
			value = "RSA-" + bits.s
		case bits.present:
			value = "RSA (rsa_bits dynamic)"
		default:
			value = "RSA-2048"
		}
	case "ECDSA":
		c := t.lit("ecdsa_curve")
		switch {
		case c.ok:
			value = "ECDSA-" + c.s
		case c.present:
			value = "ECDSA (curve dynamic)"
		default:
			value = "ECDSA-P224"
		}
	case "ED25519":
		value = "ED25519"
	default:
		return nil
	}
	return []Result{iacResult(RuleClassicalKey, Terraform, "algorithm", value, ctx, "", alg.line, []string{ScopeTLSPrivateKey},
		"classical key; the tls provider stores the private key unencrypted in Terraform state (per the provider docs)")}
}

// tfACMHosts reads domain_name and subject_alternative_names literals.
func tfACMHosts(t tfBlock, ctx string, line int) (HostResult, bool) {
	var names []string
	if d := t.lit("domain_name"); d.ok {
		if v, ok := NormalizeHost(d.s); ok {
			names = append(names, v)
		}
	}
	if vals, _, ok := t.strs("subject_alternative_names"); ok {
		for _, s := range vals {
			if v, ok := NormalizeHost(s); ok {
				names = append(names, v)
			}
		}
	}
	if len(names) == 0 {
		return HostResult{}, false
	}
	return HostResult{Binding: HostBinding{Software: Terraform, Source: HostsACM, Context: ctx, Names: uniqSorted(names)}, Line: line}, true
}
