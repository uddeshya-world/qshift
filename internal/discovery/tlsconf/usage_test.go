package tlsconf

import "testing"

func TestKMSUsageIsRecorded(t *testing.T) {
	for _, tt := range []struct{ attrs, want string }{
		{"", "ENCRYPT_DECRYPT"}, // documented default when key_usage is unset
		{`key_usage = "SIGN_VERIFY"`, "SIGN_VERIFY"},
		{`key_usage = "KEY_AGREEMENT"`, "KEY_AGREEMENT"},
		{"key_usage = var.usage", "dynamic"},
	} {
		src := "resource \"aws_kms_key\" \"k\" {\n  customer_master_key_spec = \"RSA_2048\"\n  " + tt.attrs + "\n}\n"
		res := AnalyzeTerraform("main.tf", []byte(src)).Results
		if len(res) != 1 || res[0].Info.RuleID != RuleClassicalKey || res[0].Info.Usage != tt.want {
			t.Errorf("%q: %+v, want usage %q", tt.attrs, res, tt.want)
		}
	}
	if PQVariant("ELBSecurityPolicy-TLS13-1-2-2021-06") != "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09" || PQVariant("ELBSecurityPolicy-2016-08") != "" {
		t.Error("PQVariant")
	}
}
