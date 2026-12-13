package tlsconf

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func sig(rs []Result) []string {
	var out []string
	for _, r := range rs {
		out = append(out, fmt.Sprintf("%s@%d:%s=%s", strings.TrimPrefix(strings.TrimPrefix(r.Info.RuleID, "TLSCONF-"), "IAC-"), r.Line, r.Info.Directive, r.Info.Value))
	}
	return out
}

func notes(r Result) string { return strings.Join(r.Notes, " | ") }

func TestTerraform(t *testing.T) {
	const (
		tls13 = "TLS13-DISABLED"
		leg   = "LEGACY-PROTOCOL"
		grp   = "GROUPS-NO-HYBRID"
	)
	tests := []struct {
		name    string
		src     string
		want    []string
		dynamic int
	}{
		{"listener hybrid policy", "resource \"aws_lb_listener\" \"a\" {\n  protocol = \"HTTPS\"\n  ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-PQ-2025-09\"\n}", nil, 0},
		{"alb listener alias type, tls13 no pq", "resource \"aws_alb_listener\" \"a\" {\n  protocol = \"HTTPS\"\n  ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-2021-06\"\n}",
			[]string{grp + "@3:ssl_policy=ELBSecurityPolicy-TLS13-1-2-2021-06"}, 0},
		{"listener default policy", "resource \"aws_lb_listener\" \"a\" {\n  protocol = \"HTTPS\"\n}",
			[]string{tls13 + "@1:ssl_policy=ELBSecurityPolicy-2016-08", leg + "@1:ssl_policy=ELBSecurityPolicy-2016-08"}, 0},
		{"nlb listener legacy and no pq", "resource \"aws_lb_listener\" \"n\" {\n  protocol = \"TLS\"\n  ssl_policy = \"ELBSecurityPolicy-TLS13-1-0-2021-06\"\n}",
			[]string{grp + "@3:ssl_policy=ELBSecurityPolicy-TLS13-1-0-2021-06", leg + "@3:ssl_policy=ELBSecurityPolicy-TLS13-1-0-2021-06"}, 0},
		{"tls13 policy without variant", "resource \"aws_lb_listener\" \"a\" {\n  protocol = \"HTTPS\"\n  ssl_policy = \"ELBSecurityPolicy-TLS13-1-1-2021-06\"\n}",
			[]string{grp + "@3:ssl_policy=ELBSecurityPolicy-TLS13-1-1-2021-06", leg + "@3:ssl_policy=ELBSecurityPolicy-TLS13-1-1-2021-06"}, 0},
		{"http listener has no tls policy", "resource \"aws_lb_listener\" \"a\" {\n  protocol = \"HTTP\"\n}", nil, 0},
		{"no protocol", "resource \"aws_lb_listener\" \"a\" {\n  port = 80\n}", nil, 0},
		{"dynamic policy", "resource \"aws_lb_listener\" \"a\" {\n  protocol = \"HTTPS\"\n  ssl_policy = var.policy\n}", nil, 1},
		{"dynamic protocol", "resource \"aws_lb_listener\" \"a\" {\n  protocol = var.proto\n}", nil, 1},
		{"interpolated policy", "resource \"aws_lb_listener\" \"a\" {\n  protocol = \"HTTPS\"\n  ssl_policy = \"ELBSecurityPolicy-${var.x}\"\n}", nil, 1},
		{"unrecognised policy", "resource \"aws_lb_listener\" \"a\" {\n  protocol = \"HTTPS\"\n  ssl_policy = \"ELBSecurityPolicy-FS-1-2-Res-2020-10\"\n}",
			[]string{"POLICY-UNRECOGNISED@3:ssl_policy=ELBSecurityPolicy-FS-1-2-Res-2020-10"}, 0},
		{"unknown PQ-named policy treated as hybrid", "resource \"aws_lb_listener\" \"a\" {\n  protocol = \"HTTPS\"\n  ssl_policy = \"ELBSecurityPolicy-Future-PQ-2030\"\n}", nil, 0},

		{"cloudfront modern", "resource \"aws_cloudfront_distribution\" \"d\" {\n  viewer_certificate {\n    minimum_protocol_version = \"TLSv1.2_2021\"\n  }\n}", nil, 0},
		{"cloudfront tls1.2_2018 not flagged", "resource \"aws_cloudfront_distribution\" \"d\" {\n  viewer_certificate {\n    minimum_protocol_version = \"TLSv1.2_2018\"\n  }\n}", nil, 0},
		{"cloudfront legacy values", "resource \"aws_cloudfront_distribution\" \"d\" {\n  viewer_certificate {\n    minimum_protocol_version = \"TLSv1_2016\"\n  }\n}\nresource \"aws_cloudfront_distribution\" \"e\" {\n  viewer_certificate {\n    minimum_protocol_version = \"SSLv3\"\n  }\n}",
			[]string{leg + "@3:viewer_certificate.minimum_protocol_version=TLSv1_2016", leg + "@8:viewer_certificate.minimum_protocol_version=SSLv3"}, 0},
		{"cloudfront unset skipped", "resource \"aws_cloudfront_distribution\" \"d\" {\n  viewer_certificate {\n    cloudfront_default_certificate = true\n  }\n}", nil, 0},

		{"gcp fine", "resource \"google_compute_ssl_policy\" \"p\" {\n  min_tls_version = \"TLS_1_2\"\n  post_quantum_key_exchange = \"ENABLED\"\n}", nil, 0},
		{"gcp tls 1.0", "resource \"google_compute_ssl_policy\" \"p\" {\n  min_tls_version = \"TLS_1_0\"\n}", []string{leg + "@2:min_tls_version=TLS_1_0"}, 0},
		{"gcp unset min", "resource \"google_compute_ssl_policy\" \"p\" {\n  name = \"x\"\n}", []string{leg + "@1:min_tls_version=TLS_1_0"}, 0},
		{"gcp deferred", "resource \"google_compute_ssl_policy\" \"p\" {\n  min_tls_version = \"TLS_1_2\"\n  post_quantum_key_exchange = \"DEFERRED\"\n}", []string{grp + "@3:post_quantum_key_exchange=DEFERRED"}, 0},
		{"gcp dynamic min skipped", "resource \"google_compute_ssl_policy\" \"p\" {\n  min_tls_version = var.v\n}", nil, 1},

		{"azure 2022 policy", "resource \"azurerm_application_gateway\" \"g\" {\n  ssl_policy {\n    policy_name = \"AppGwSslPolicy20220101\"\n  }\n}", nil, 0},
		{"azure 2017S no tls13", "resource \"azurerm_application_gateway\" \"g\" {\n  ssl_policy {\n    policy_name = \"AppGwSslPolicy20170401S\"\n  }\n}", []string{tls13 + "@3:ssl_policy.policy_name=AppGwSslPolicy20170401S"}, 0},
		{"azure 2015 legacy and no tls13", "resource \"azurerm_application_gateway\" \"g\" {\n  ssl_policy {\n    policy_name = \"AppGwSslPolicy20150501\"\n  }\n}",
			[]string{tls13 + "@3:ssl_policy.policy_name=AppGwSslPolicy20150501", leg + "@3:ssl_policy.policy_name=AppGwSslPolicy20150501"}, 0},
		{"azure disabled tls1.3", "resource \"azurerm_application_gateway\" \"g\" {\n  ssl_policy {\n    policy_type = \"Custom\"\n    disabled_protocols = [\"TLSv1_2\", \"TLSv1_3\"]\n  }\n}", []string{tls13 + "@4:ssl_policy.disabled_protocols=TLSv1_2,TLSv1_3"}, 0},
		{"azure min protocol", "resource \"azurerm_application_gateway\" \"g\" {\n  ssl_profile {\n    ssl_policy {\n      min_protocol_version = \"TLSv1_1\"\n    }\n  }\n  ssl_policy {\n    min_protocol_version = \"TLSv1_2\"\n  }\n}", []string{"LEGACY-PROTOCOL@4:ssl_policy.min_protocol_version=TLSv1_1"}, 0},
		{"azure no ssl_policy", "resource \"azurerm_application_gateway\" \"g\" {\n  name = \"x\"\n}", nil, 0},

		{"kms rsa sign", "resource \"aws_kms_key\" \"k\" {\n  customer_master_key_spec = \"RSA_2048\"\n  key_usage = \"SIGN_VERIFY\"\n}", []string{"CLASSICAL-KEY@2:customer_master_key_spec=RSA_2048"}, 0},
		{"kms ecc", "resource \"aws_kms_key\" \"k\" {\n  customer_master_key_spec = \"ECC_NIST_P256\"\n}", []string{"CLASSICAL-KEY@2:customer_master_key_spec=ECC_NIST_P256"}, 0},
		{"kms symmetric and pq", "resource \"aws_kms_key\" \"k\" {\n  customer_master_key_spec = \"SYMMETRIC_DEFAULT\"\n}\nresource \"aws_kms_key\" \"m\" {\n  customer_master_key_spec = \"ML_DSA_65\"\n}", nil, 0},
		{"kms dynamic", "resource \"aws_kms_key\" \"k\" {\n  customer_master_key_spec = var.spec\n}", nil, 1},
		{"acm explicit", "resource \"aws_acm_certificate\" \"c\" {\n  domain_name = \"x.example\"\n  key_algorithm = \"EC_prime256v1\"\n}", []string{"CLASSICAL-KEY@3:key_algorithm=EC_prime256v1"}, 0}, // gitleaks:allow (algorithm name, not a secret)
		{"acm default", "resource \"aws_acm_certificate\" \"c\" {\n  domain_name = \"x.example\"\n}", []string{"CLASSICAL-KEY@1:key_algorithm=RSA_2048"}, 0},
		{"acm imported unset", "resource \"aws_acm_certificate\" \"c\" {\n  certificate_body = file(\"x\")\n}", nil, 0},
		{"tls rsa default", "resource \"tls_private_key\" \"k\" {\n  algorithm = \"RSA\"\n}", []string{"CLASSICAL-KEY@2:algorithm=RSA-2048"}, 0},
		{"tls rsa bits", "resource \"tls_private_key\" \"k\" {\n  algorithm = \"RSA\"\n  rsa_bits = 4096\n}", []string{"CLASSICAL-KEY@2:algorithm=RSA-4096"}, 0},
		{"tls ecdsa default curve", "resource \"tls_private_key\" \"k\" {\n  algorithm = \"ECDSA\"\n}", []string{"CLASSICAL-KEY@2:algorithm=ECDSA-P224"}, 0},
		{"tls ecdsa p384", "resource \"tls_private_key\" \"k\" {\n  algorithm = \"ECDSA\"\n  ecdsa_curve = \"P384\"\n}", []string{"CLASSICAL-KEY@2:algorithm=ECDSA-P384"}, 0},
		{"tls ed25519", "resource \"tls_private_key\" \"k\" {\n  algorithm = \"ED25519\"\n}", []string{"CLASSICAL-KEY@2:algorithm=ED25519"}, 0},
		{"tls dynamic algorithm", "resource \"tls_private_key\" \"k\" {\n  algorithm = var.a\n}", nil, 1},

		{"data and module blocks ignored", "data \"aws_lb\" \"x\" {}\nmodule \"m\" {\n  source = \"./m\"\n  ssl_policy = \"ELBSecurityPolicy-2016-08\"\n}", nil, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			an := AnalyzeTerraform("main.tf", []byte(tc.src))
			if an.Unparsed {
				t.Fatal("unparsed")
			}
			if got := sig(an.Results); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got  %v\nwant %v", got, tc.want)
			}
			if an.Dynamic != tc.dynamic {
				t.Errorf("dynamic = %d, want %d", an.Dynamic, tc.dynamic)
			}
			for _, r := range an.Results {
				if r.Info.Source == "" || r.Info.VerifiedBy != "vendor" || !strings.HasPrefix(r.Info.Context, "resource.") || r.Info.Software != Terraform {
					t.Errorf("bad provenance %+v", r.Info)
				}
			}
		})
	}
}

func TestTerraformNotesAndSources(t *testing.T) {
	an := AnalyzeTerraform("a.tf", []byte("resource \"aws_lb_listener\" \"l\" {\n  protocol = \"HTTPS\"\n}\nresource \"aws_lb_listener\" \"m\" {\n  protocol = \"HTTPS\"\n  ssl_policy = \"ELBSecurityPolicy-TLS13-1-3-2021-06\"\n}\nresource \"google_compute_ssl_policy\" \"g\" {\n  min_tls_version = \"TLS_1_1\"\n}"))
	if len(an.Results) != 4 {
		t.Fatalf("%v", sig(an.Results))
	}
	if !strings.Contains(notes(an.Results[0]), "ssl_policy unset; Terraform default ELBSecurityPolicy-2016-08") {
		t.Errorf("default note: %s", notes(an.Results[0]))
	}
	if an.Results[0].Info.Source != "https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html" || len(an.Results[0].Info.Sources) != 2 {
		t.Errorf("sources = %s %v", an.Results[0].Info.Source, an.Results[0].Info.Sources)
	}
	if !strings.Contains(notes(an.Results[2]), "a -PQ- variant of this policy exists: ELBSecurityPolicy-TLS13-1-3-PQ-2025-09") {
		t.Errorf("variant note: %s", notes(an.Results[2]))
	}
	if !strings.Contains(notes(an.Results[3]), "does not disable TLS 1.3") {
		t.Errorf("gcp note: %s", notes(an.Results[3]))
	}
	k := AnalyzeTerraform("k.tf", []byte("resource \"aws_kms_key\" \"a\" {\n customer_master_key_spec = \"RSA_3072\"\n key_usage = \"SIGN_VERIFY\"\n}\nresource \"aws_kms_key\" \"b\" {\n customer_master_key_spec = \"ECC_NIST_P384\"\n key_usage = \"KEY_AGREEMENT\"\n}"))
	if len(k.Results) != 2 || !strings.Contains(notes(k.Results[0]), "ML-DSA") || !strings.Contains(notes(k.Results[1]), "ML-KEM") {
		t.Errorf("kms notes: %v", k.Results)
	}
	if !strings.Contains(notes(AnalyzeTerraform("t.tf", []byte("resource \"tls_private_key\" \"k\" {\n algorithm = \"ED25519\"\n}")).Results[0]), "unencrypted in Terraform state") {
		t.Error("state warning missing")
	}
}

func TestTerraformUnparsedAndHostile(t *testing.T) {
	for _, in := range []string{"resource \"aws_lb_listener\" {", "{{{", "resource \"x\" \"y\" { a = ", "\x00\xff\xfe", strings.Repeat("a = [", 500)} {
		an := AnalyzeTerraform("bad.tf", []byte(in))
		if !an.Unparsed || len(an.Results) != 0 {
			t.Errorf("%q: unparsed=%v results=%d", in, an.Unparsed, len(an.Results))
		}
	}
}

const envoyYAML = `static_resources:
  listeners:
  - filter_chains:
    - transport_socket:
        typed_config:
          common_tls_context:
            tls_params:
              tls_maximum_protocol_version: TLSv1_2
              ecdh_curves: [X25519, P-256]
            tls_certificates:
            - certificate_chain: {filename: /etc/envoy/cert.pem}
  clusters:
  - transport_socket:
      typed_config:
        commonTlsContext:
          tlsParams:
            tlsMaximumProtocolVersion: TLSv1_3
            ecdhCurves: [X25519MLKEM768, X25519]
`

func TestYAMLEnvoyMatchesJSON(t *testing.T) {
	y := AnalyzeYAML([]byte(envoyYAML))
	if y.Unparsed {
		t.Fatal("unparsed")
	}
	want := []string{
		"TLS13-DISABLED@8:tls_maximum_protocol_version=TLSv1_2",
		"GROUPS-NO-HYBRID@9:ecdh_curves=X25519,P-256",
		"CERT-REF@11:certificate_chain.filename=/etc/envoy/cert.pem",
	}
	if got := sig(y.Results); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	// The JSON walker yields the same findings (same rules, directives and values) for the same content.
	json := `{"static_resources":{"listeners":[{"filter_chains":[{"transport_socket":{"typed_config":{"common_tls_context":{
	"tls_params":{"tls_maximum_protocol_version":"TLSv1_2","ecdh_curves":["X25519","P-256"]},
	"tls_certificates":[{"certificate_chain":{"filename":"/etc/envoy/cert.pem"}}]}}}}]}]}}`
	j := AnalyzeEnvoy([]byte(json))
	strip := func(rs []Result) []string {
		var out []string
		for _, r := range rs {
			out = append(out, r.Info.RuleID+":"+r.Info.Directive+"="+r.Info.Value)
		}
		return out
	}
	if !reflect.DeepEqual(strip(j), strip(y.Results)) {
		t.Errorf("json %v != yaml %v", strip(j), strip(y.Results))
	}
	if y.Results[2].RefRaw != "/etc/envoy/cert.pem" {
		t.Errorf("ref = %q", y.Results[2].RefRaw)
	}
}

func TestYAMLEnvoyDetectionByType(t *testing.T) {
	doc := "resources:\n- \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext\n  common_tls_context:\n    tls_params:\n      tls_maximum_protocol_version: TLSv1_1\n"
	if got := sig(AnalyzeYAML([]byte(doc)).Results); len(got) != 1 || !strings.HasPrefix(got[0], "TLS13-DISABLED@5") {
		t.Errorf("got %v", got)
	}
	if got := AnalyzeYAML([]byte("tls_params:\n  tls_maximum_protocol_version: TLSv1_1\nenvoy.extensions: x\n")).Results; len(got) != 0 {
		t.Errorf("plain doc without envoy markers must be ignored: %v", got)
	}
}

func TestYAMLKubernetes(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want []string
	}{
		{"configmap tls1.2 only", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ingress-nginx-controller\n  namespace: ingress-nginx\ndata:\n  ssl-protocols: \"TLSv1.2\"\n",
			[]string{"TLS13-DISABLED@7:ssl-protocols=TLSv1.2"}},
		{"configmap fine", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  ssl-protocols: TLSv1.2 TLSv1.3\n  ssl-ecdh-curve: auto\n", nil},
		{"configmap legacy and pinned curves", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  ssl-protocols: TLSv1 TLSv1.2 TLSv1.3\n  ssl-ecdh-curve: \"X25519:prime256v1\"\n",
			[]string{"LEGACY-PROTOCOL@6:ssl-protocols=TLSv1 TLSv1.2 TLSv1.3", "GROUPS-NO-HYBRID@7:ssl-ecdh-curve=X25519:prime256v1"}},
		{"configmap hybrid curve", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  ssl-ecdh-curve: X25519MLKEM768:X25519\n", nil},
		{"configmap unrelated", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  other: TLSv1\n", nil},
		{"ingress proxy ssl protocols", "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: i\n  annotations:\n    nginx.ingress.kubernetes.io/proxy-ssl-protocols: \"TLSv1.1 TLSv1.2\"\n",
			[]string{"TLS13-DISABLED@6:nginx.ingress.kubernetes.io/proxy-ssl-protocols=TLSv1.1 TLSv1.2", "LEGACY-PROTOCOL@6:nginx.ingress.kubernetes.io/proxy-ssl-protocols=TLSv1.1 TLSv1.2"}},
		{"ingress alb pq policy", "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: i\n  annotations:\n    alb.ingress.kubernetes.io/ssl-policy: ELBSecurityPolicy-TLS13-1-2-PQ-2025-09\n    alb.ingress.kubernetes.io/certificate-arn: arn:aws:acm:x\n", nil},
		{"ingress alb classical policy", "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: i\n  annotations:\n    alb.ingress.kubernetes.io/ssl-policy: ELBSecurityPolicy-TLS13-1-2-Res-2021-06\n",
			[]string{"GROUPS-NO-HYBRID@6:alb.ingress.kubernetes.io/ssl-policy=ELBSecurityPolicy-TLS13-1-2-Res-2021-06"}},
		{"ingress alb default with certificate", "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: i\n  annotations:\n    alb.ingress.kubernetes.io/certificate-arn: arn:aws:acm:x\n",
			[]string{"TLS13-DISABLED@6:alb.ingress.kubernetes.io/ssl-policy=ELBSecurityPolicy-2016-08", "LEGACY-PROTOCOL@6:alb.ingress.kubernetes.io/ssl-policy=ELBSecurityPolicy-2016-08"}},
		{"ingress alb no certificate no policy", "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: i\n  annotations:\n    alb.ingress.kubernetes.io/scheme: internet-facing\n", nil},
		{"service default with cert", "apiVersion: v1\nkind: Service\nmetadata:\n  name: s\n  annotations:\n    service.beta.kubernetes.io/aws-load-balancer-ssl-cert: arn:aws:acm:x\n",
			[]string{"TLS13-DISABLED@6:service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy=ELBSecurityPolicy-2016-08", "LEGACY-PROTOCOL@6:service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy=ELBSecurityPolicy-2016-08"}},
		{"service explicit policy", "apiVersion: v1\nkind: Service\nmetadata:\n  name: s\n  annotations:\n    service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy: ELBSecurityPolicy-TLS13-1-2-2021-06\n",
			[]string{"GROUPS-NO-HYBRID@6:service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy=ELBSecurityPolicy-TLS13-1-2-2021-06"}},
		{"service without tls", "apiVersion: v1\nkind: Service\nmetadata:\n  name: s\n", nil},
		{"cert-manager ecdsa 384", "apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: c\nspec:\n  privateKey:\n    algorithm: ECDSA\n    size: 384\n",
			[]string{"CLASSICAL-KEY@7:spec.privateKey.algorithm=ECDSA-384"}},
		{"cert-manager rsa default size", "apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: c\nspec:\n  privateKey:\n    algorithm: RSA\n",
			[]string{"CLASSICAL-KEY@7:spec.privateKey.algorithm=RSA-2048"}},
		{"cert-manager ed25519", "apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: c\nspec:\n  privateKey:\n    algorithm: Ed25519\n",
			[]string{"CLASSICAL-KEY@7:spec.privateKey.algorithm=Ed25519"}},
		{"cert-manager algorithm unset", "apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: c\nspec:\n  secretName: s\n",
			[]string{"CLASSICAL-KEY@5:spec.privateKey.algorithm=unknown"}},
		{"certificate of another group", "apiVersion: example.com/v1\nkind: Certificate\nmetadata:\n  name: c\nspec: {}\n", nil},
		{"multi-document", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\ndata:\n  ssl-protocols: TLSv1.2\n---\n# comment only\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: b\ndata:\n  ssl-protocols: TLSv1.3\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  ssl-protocols: TLSv1.2\n",
			[]string{"TLS13-DISABLED@6:ssl-protocols=TLSv1.2", "TLS13-DISABLED@22:ssl-protocols=TLSv1.2"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			an := AnalyzeYAML([]byte(tc.src))
			if an.Unparsed {
				t.Fatal("unparsed")
			}
			if got := sig(an.Results); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got  %v\nwant %v", got, tc.want)
			}
			for _, r := range an.Results {
				if r.Info.Source == "" || r.Info.VerifiedBy != "vendor" || r.Info.Software != Kubernetes || !strings.Contains(r.Info.Context, "/") {
					t.Errorf("bad provenance %+v", r.Info)
				}
			}
		})
	}
}

func TestYAMLKubernetesContextAndSide(t *testing.T) {
	an := AnalyzeYAML([]byte("apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\n  namespace: prod\n  annotations:\n    nginx.ingress.kubernetes.io/proxy-ssl-protocols: TLSv1.2\n"))
	if len(an.Results) != 1 || an.Results[0].Info.Context != "Ingress/prod/web" || an.Results[0].Info.Side != CtxProxy {
		t.Fatalf("%+v", an.Results)
	}
	if an.Results[0].Info.Source != "https://kubernetes.github.io/ingress-nginx/user-guide/nginx-configuration/annotations/" {
		t.Errorf("source = %s", an.Results[0].Info.Source)
	}
}

func TestYAMLSkipsAndLimits(t *testing.T) {
	var bomb strings.Builder
	bomb.WriteString("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x}\ndata:\n  a: &a x\n")
	for i := 0; i < 150; i++ {
		fmt.Fprintf(&bomb, "  k%d: *a\n", i)
	}
	tests := []struct {
		name     string
		src      string
		unparsed bool
	}{
		{"helm template", "{{- if .Values.enabled }}\napiVersion: v1\nkind: ConfigMap\ndata:\n  ssl-protocols: TLSv1\n{{- end }}\n", true},
		{"syntax error with k8s marker", "apiVersion: v1\nkind: ConfigMap\ndata: [unclosed\n", true},
		{"alias bomb", bomb.String(), true},
		{"depth bomb", "apiVersion: v1\nkind: ConfigMap\nx: " + strings.Repeat("[", 100) + strings.Repeat("]", 100) + "\n", true},
		{"unrelated yaml with braces", "name: ci\non: push\nrun: echo {{ matrix.os }}\n", false},
		{"unrelated yaml", "key: value\nlist: [1, 2]\n", false},
		{"empty", "", false},
		{"scalar document", "apiVersion\n", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			an := AnalyzeYAML([]byte(tc.src))
			if an.Unparsed != tc.unparsed || len(an.Results) != 0 {
				t.Errorf("unparsed=%v results=%v", an.Unparsed, sig(an.Results))
			}
		})
	}
	// A few aliases are fine and not followed.
	if an := AnalyzeYAML([]byte("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x}\ndata:\n  a: &a TLSv1\n  ssl-protocols: *a\n")); an.Unparsed || len(an.Results) != 0 {
		t.Errorf("alias value must not be followed: %+v", an)
	}
}

func TestYAMLSecretExtractsOnlyCert(t *testing.T) {
	// "Y2VydA==" is base64("cert"); the tls.key value is a canary that must never be read.
	const canary = "TOP-SECRET-KEY-CANARY"
	tests := []struct {
		name     string
		src      string
		wantPEM  string
		wantLine int
	}{
		{"data", "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\nmetadata:\n  name: t\n  namespace: prod\ndata:\n  tls.crt: Y2VydA==\n  tls.key: " + canary + "\n", "cert", 8},
		{"stringData", "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\nmetadata:\n  name: t\nstringData:\n  tls.key: " + canary + "\n  tls.crt: |\n    -----BEGIN CERTIFICATE-----\n    x\n", "-----BEGIN CERTIFICATE-----\nx\n", 8},
		{"opaque secret ignored", "apiVersion: v1\nkind: Secret\ntype: Opaque\nmetadata:\n  name: t\ndata:\n  tls.crt: Y2VydA==\n", "", 0},
		{"no tls.crt", "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\nmetadata:\n  name: t\ndata:\n  tls.key: " + canary + "\n", "", 0},
		{"bad base64", "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\nmetadata:\n  name: t\ndata:\n  tls.crt: '!!!'\n", "", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			an := AnalyzeYAML([]byte(tc.src))
			if tc.wantPEM == "" {
				if len(an.Secrets) != 0 {
					t.Fatalf("secrets = %+v", an.Secrets)
				}
				return
			}
			if len(an.Secrets) != 1 || string(an.Secrets[0].PEM) != tc.wantPEM || an.Secrets[0].Line != tc.wantLine || an.Secrets[0].Name != "t" {
				t.Fatalf("secrets = %+v", an.Secrets)
			}
			if strings.Contains(fmt.Sprintf("%+v %+v", an.Secrets, an.Results), canary) {
				t.Error("tls.key value escaped into the analysis")
			}
		})
	}
}

func TestRuleTableCoversIaCSources(t *testing.T) {
	ids := map[string]bool{}
	for _, r := range Rules() {
		ids[r.ID] = true
		for _, s := range r.Sources {
			if len(s.Checked) != 10 || (s.Checked != Checked && s.Checked != Checked13) {
				t.Errorf("%s: source %s date %q", r.ID, s.Scope, s.Checked)
			}
		}
	}
	for _, id := range []string{RuleClassicalKey, RulePolicyUnknown, RuleTLS13Disabled, RuleLegacy, RuleGroupsNoHyb, RuleCertRef} {
		if !ids[id] {
			t.Errorf("rule %s missing", id)
		}
	}
	// Every ELB policy table row in the AWS docs is classified; spot-check the table shape.
	if len(elbPolicies) != 18 {
		t.Errorf("elb table has %d rows, want 18", len(elbPolicies))
	}
	for name, p := range elbPolicies {
		if p.pqVariant != "" {
			v, ok := elbPolicies[p.pqVariant]
			if !ok || !v.pq || !v.tls13 || p.pq {
				t.Errorf("%s: bad variant %s", name, p.pqVariant)
			}
		}
		if strings.Contains(name, "-PQ-") != p.pq {
			t.Errorf("%s: pq flag disagrees with name", name)
		}
	}
}

func FuzzAnalyzeYAML(f *testing.F) {
	for _, s := range []string{"", "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\ndata: {tls.crt: eA==}", envoyYAML, "apiVersion: &a x\nkind: *a", "{{apiVersion", "a: [", "---\n---\napiVersion: v1\nkind: ConfigMap\n"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		an := AnalyzeYAML(data)
		for _, r := range an.Results {
			if r.Info.RuleID == "" || strings.ContainsAny(r.Info.Value+r.Info.Directive+r.Info.Context, "\x1b\x00\n") {
				t.Fatalf("bad result %+v", r.Info)
			}
		}
	})
}

func FuzzAnalyzeTerraform(f *testing.F) {
	for _, s := range []string{"", "resource \"aws_lb_listener\" \"a\" {\n protocol = \"HTTPS\"\n}", "resource \"tls_private_key\" \"k\" {\n algorithm = var.x\n}", "a = [", "resource \"x\" \"y\" {\n z {\n}", "\x1b[31m"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		an := AnalyzeTerraform("f.tf", data)
		for _, r := range an.Results {
			if strings.ContainsAny(r.Info.Value+r.Info.Directive+r.Info.Context, "\x1b\x00\n") {
				t.Fatalf("unsanitized result %+v", r.Info)
			}
		}
	})
}

// A template that still parses is analysed: literal values count, template
// expressions are dynamic, and other objects in the same file (here an Ingress
// next to a PrometheusRule with "{{ $labels }}" text) are not lost.
func TestYAMLParseableTemplates(t *testing.T) {
	src := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}\ndata:\n  ssl-protocols: TLSv1.2\n  ssl-ecdh-curve: {{ .Values.curve | quote }}\n" +
		"---\napiVersion: monitoring.coreos.com/v1\nkind: PrometheusRule\nspec:\n  summary: \"{{ $labels.instance }} down\"\n" +
		"---\napiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\n  annotations:\n    alb.ingress.kubernetes.io/ssl-policy: \"{{ .Values.policy }}\"\n" +
		"---\napiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: api\n  annotations:\n    alb.ingress.kubernetes.io/ssl-policy: ELBSecurityPolicy-2016-08\n"
	an := AnalyzeYAML([]byte(src))
	if an.Unparsed {
		t.Fatal("a parseable template must not be flagged unparsed")
	}
	if an.Dynamic != 2 {
		t.Errorf("dynamic = %d, want 2 (curve flow mapping, templated ssl-policy)", an.Dynamic)
	}
	got := map[string]int{}
	for _, r := range an.Results {
		got[r.Info.RuleID+" "+r.Info.Context]++
	}
	want := map[string]int{
		RuleTLS13Disabled + " ConfigMap/-/":  1,
		RuleTLS13Disabled + " Ingress/-/api": 1,
		RuleLegacy + " Ingress/-/api":        1,
	}
	if len(got) != len(want) {
		t.Fatalf("results = %v, want %v", got, want)
	}
	for k, n := range want {
		if got[k] != n {
			t.Errorf("results = %v, want %v", got, want)
		}
	}
}
