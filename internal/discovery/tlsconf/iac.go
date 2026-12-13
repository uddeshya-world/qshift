package tlsconf

import (
	"fmt"
	"strings"
)

// Software names for IaC sources.
const (
	Terraform  = "terraform"
	Kubernetes = "kubernetes"
)

// SecretCert is a certificate embedded in a Kubernetes TLS Secret. Only the
// tls.crt entry is ever extracted; no other Secret key is read.
type SecretCert struct {
	Namespace, Name string
	Line            int
	PEM             []byte
}

// Analysis is the outcome of analysing one IaC file.
type Analysis struct {
	Results []Result
	Secrets []SecretCert
	// Dynamic counts settings whose value is not a static literal; they yield
	// no rule finding.
	Dynamic int
	// Unparsed is set when the file could not be parsed (Helm templates,
	// syntax errors); it is counted, never an error.
	Unparsed bool
	// Hosts are the hostnames the file declares (nginx server_name, Apache
	// ServerName/ServerAlias, Ingress hosts, ACM domains).
	Hosts []HostResult
}

// iacResult builds a finding for an IaC setting. scopes[0] is the primary
// source; further scopes are listed in Info.Sources.
func iacResult(ruleID, software, directive, value, context, side string, line int, scopes []string, notes ...string) Result {
	r := ruleByID(ruleID)
	var urls []string
	for _, s := range scopes {
		if u := r.SourceURL(s); u != "" {
			urls = append(urls, u)
		}
	}
	res := Result{
		Line: line,
		Info: Info{
			RuleID: r.ID, Severity: r.Severity, Software: software, Directive: Sanitize(directive), Value: Sanitize(value),
			Context: Sanitize(context), Side: side, Title: r.Title, VerifiedBy: r.VerifiedBy,
		},
		Notes: append(notes, StaticNote),
	}
	if len(urls) > 0 {
		res.Info.Source = urls[0]
	}
	if len(urls) > 1 {
		res.Info.Sources = urls
	}
	return res
}

// elbPolicy classifies an AWS ELB security policy name, from the AWS ALB and
// NLB "security policies" documentation.
type elbPolicy struct {
	tls13, legacy, pq bool
	pqVariant         string // name of the -PQ- twin, only where the table has one
}

var elbPolicies = map[string]elbPolicy{
	"ELBSecurityPolicy-TLS13-1-3-2021-06":         {true, false, false, "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"},
	"ELBSecurityPolicy-TLS13-1-3-PQ-2025-09":      {true, false, true, ""},
	"ELBSecurityPolicy-TLS13-1-2-2021-06":         {true, false, false, "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"},
	"ELBSecurityPolicy-TLS13-1-2-PQ-2025-09":      {true, false, true, ""},
	"ELBSecurityPolicy-TLS13-1-2-Res-2021-06":     {true, false, false, "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"},
	"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09":  {true, false, true, ""},
	"ELBSecurityPolicy-TLS13-1-2-Ext2-2021-06":    {true, false, false, "ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09"},
	"ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09": {true, false, true, ""},
	"ELBSecurityPolicy-TLS13-1-2-Ext1-2021-06":    {true, false, false, "ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09"},
	"ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09": {true, false, true, ""},
	"ELBSecurityPolicy-TLS13-1-1-2021-06":         {true, true, false, ""},
	"ELBSecurityPolicy-TLS13-1-0-2021-06":         {true, true, false, "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09"},
	"ELBSecurityPolicy-TLS13-1-0-PQ-2025-09":      {true, true, true, ""},
	"ELBSecurityPolicy-TLS-1-2-Ext-2018-06":       {false, false, false, ""},
	"ELBSecurityPolicy-TLS-1-2-2017-01":           {false, false, false, ""},
	"ELBSecurityPolicy-TLS-1-1-2017-01":           {false, true, false, ""},
	"ELBSecurityPolicy-2016-08":                   {false, true, false, ""},
	"ELBSecurityPolicy-2015-05":                   {false, true, false, ""},
}

// TerraformELBDefault is the aws_lb_listener ssl_policy default for HTTPS and
// TLS listeners, and the AWS Load Balancer Controller default.
const TerraformELBDefault = "ELBSecurityPolicy-2016-08"

// classifyELB turns a policy name into findings. Names outside the table are
// assessed only when they contain "-PQ-" (the AWS docs state that such
// policies offer hybrid post-quantum key exchange); otherwise one info finding
// says the policy was not assessed.
func classifyELB(name, software, directive, context, side string, line int, scopes []string, notes ...string) []Result {
	mk := func(rule string, extra ...string) Result {
		return iacResult(rule, software, directive, name, context, side, line, scopes, append(append([]string(nil), notes...), extra...)...)
	}
	p, ok := elbPolicies[name]
	if !ok {
		if strings.Contains(name, "-PQ-") {
			return nil
		}
		return []Result{mk(RulePolicyUnknown, "policy name is not in the table of verified policies; not assessed")}
	}
	var out []Result
	if !p.tls13 {
		out = append(out, mk(RuleTLS13Disabled, "policy does not offer TLS 1.3; AWS: hybrid post-quantum key exchange is available on TLS 1.3 connections only"))
	}
	if p.tls13 && !p.pq {
		extra := "policy has no hybrid post-quantum key exchange"
		if p.pqVariant != "" {
			extra += "; a -PQ- variant of this policy exists: " + p.pqVariant
		}
		out = append(out, mk(RuleGroupsNoHyb, extra))
	}
	if p.legacy {
		out = append(out, mk(RuleLegacy, "policy allows TLS 1.0 or TLS 1.1"))
	}
	return out
}

// azurePolicy is the predefined Application Gateway policy table.
type azurePolicy struct {
	minTLS string // "1.0", "1.1" or "1.2"
	tls13  bool
}

var azurePolicies = map[string]azurePolicy{
	"AppGwSslPolicy20150501":  {"1.0", false},
	"AppGwSslPolicy20170401":  {"1.1", false},
	"AppGwSslPolicy20170401S": {"1.2", false},
	"AppGwSslPolicy20220101":  {"1.2", true},
	"AppGwSslPolicy20220101S": {"1.2", true},
}

func classifyAzure(name, directive, context string, line int) []Result {
	p, ok := azurePolicies[name]
	if !ok {
		return nil
	}
	scopes := []string{ScopeAzureAppGW, ScopeTFAzureAppGW}
	var out []Result
	if !p.tls13 {
		out = append(out, iacResult(RuleTLS13Disabled, Terraform, directive, name, context, CtxServer, line, scopes,
			"predefined policy does not support TLS 1.3 (minimum TLS "+p.minTLS+")"))
	}
	if p.minTLS == "1.0" || p.minTLS == "1.1" {
		out = append(out, iacResult(RuleLegacy, Terraform, directive, name, context, CtxServer, line, scopes,
			"predefined policy minimum protocol is TLS "+p.minTLS))
	}
	return out
}

func resourceCtx(typ, name string) string { return fmt.Sprintf("resource.%s.%s", typ, name) }

// PQVariant returns the "-PQ-" twin of an ELB security policy where the AWS
// documentation table lists one, else "".
func PQVariant(policy string) string { return elbPolicies[policy].pqVariant }
