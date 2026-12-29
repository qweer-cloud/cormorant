package report

import (
	"strings"
	"testing"

	"cormorant/internal/engine"
)

func TestMaskValueByRule(t *testing.T) {
	cases := []struct{ rule, in, want string }{
		{"email", "demo.user@example.com", "d****@example.com"},
		{"cn_mobile", "13800138000", "138****8000"},
		{"cn_idcard", "110101199001011234", "1101****1234"},
		{"bankcard", "6222021234567890123", "6222****0123"},
		{"private_ip", "192.168.10.24", "192.168.*.*"},
		{"hardcoded_cred", "RiverStone2026!", "Ri****6!"},
		{"api_token", "sk-8f3e7a9c2d4f6e8b", "sk-****6e8b"},
		{"authorization", "Bearer fake-token-7f3a9c", "Bearer fa****9c"},
		{"db_dsn", "mysql://root:S3cretPass@10.0.0.5:3306/app", "mysql://root:****@10.0.0.5:3306/app"},
		{"private_key", "-----BEGIN RSA PRIVATE KEY-----\nMIIabc", "-----BEGIN RSA PRIVATE KEY-----（已打码）"},
		{"internal_domain", "oa.internal.example.edu", "oa.internal.example.edu"},
		{"js_api_endpoint", "/api/v1/users?token=abcdef123456", "/api/v1/users?token=****"},
		{"hardcoded_cred", "abc", "****"},
		{"hardcoded_cred", "", ""},
	}
	for _, c := range cases {
		if got := MaskValue(c.rule, c.in); got != c.want {
			t.Errorf("MaskValue(%s,%q)=%q want %q", c.rule, c.in, got, c.want)
		}
	}
}

func TestMaskedReportCopyAndContext(t *testing.T) {
	rep := &Report{Findings: []*engine.Finding{{
		RuleID: "hardcoded_cred", Type: "硬编码凭据", Value: "RiverStone2026!",
		Locations: []engine.Location{{
			Source: "app.js", Line: 4,
			Context: `password = "RiverStone2026!" // Bearer abcdef1234567890`,
			ReqURL:  "https://x.example/api?token=abcdef123456",
		}},
	}}}
	out := Masked(rep)
	f := out.Findings[0]
	if f.Value != "Ri****6!" {
		t.Fatalf("值未打码: %q", f.Value)
	}
	if strings.Contains(f.Locations[0].Context, "RiverStone2026!") ||
		strings.Contains(f.Locations[0].Context, "abcdef1234567890") {
		t.Fatalf("上下文秘密未打码: %q", f.Locations[0].Context)
	}
	if strings.Contains(f.Locations[0].ReqURL, "abcdef123456") {
		t.Fatalf("请求 URL 未打码: %q", f.Locations[0].ReqURL)
	}
	if rep.Findings[0].Value != "RiverStone2026!" {
		t.Fatal("Masked 不得修改原报告（落库/去重用原始值）")
	}
}

func TestMaskShortSecretFullyMasked(t *testing.T) {
	for _, v := range []string{"dogpwd", "Ab12345", "Ab123456", " + a.token + "} {
		if got := MaskValue("hardcoded_cred", v); got != "****" && len([]rune(v)) <= 8 {
			t.Errorf("短值 %q 打码=%q，期望全遮", v, got)
		}
	}
	if got := MaskValue("hardcoded_cred", "RiverStone2026!"); got != "Ri****6!" {
		t.Errorf("长值打码退化: %q", got)
	}
}
