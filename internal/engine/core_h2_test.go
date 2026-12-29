package engine_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"cormorant/internal/engine"
)

func coreH2Findings(text string) []*engine.Finding {
	return scanText(text)
}

func coreH2FindByRaw(fs []*engine.Finding, raw string) *engine.Finding {
	for _, f := range fs {
		if f.Value == raw {
			return f
		}
	}
	return nil
}

// TestCoreH2CredentialExtractionPositivesAndBoundaries 覆盖 CORE-H2 全部正/负/边界/混合样本：
// 引号密码特殊字符、JS 模板字符串去引号与归一化去重、Authorization Bearer/Basic、
// GitHub/GitLab/OpenAI/Stripe 独立令牌、Cookie SESSION、普通文本不误报。
func TestCoreH2CredentialExtractionPositivesAndBoundaries(t *testing.T) {
	// 1) 成对引号密码：$ % & ; , 不再丢弃，也不截断为错误前缀。
	quotedCases := []struct {
		in, want string
	}{
		{`password="R$iver2026x"`, "R$iver2026x"},
		{`password="R%iver2026x"`, "R%iver2026x"},
		{`password="RiverStone&2026xyz"`, "RiverStone&2026xyz"},
		{`password="River;Stone2026x"`, "River;Stone2026x"},
		{`password="River,Stone2026x"`, "River,Stone2026x"},
		{`password='Qz%amp&9;ok'`, "Qz%amp&9;ok"},
		{"password: Kj8#mN2$vB\n", "Kj8#mN2$vB"},
	}
	for _, tc := range quotedCases {
		fs := coreH2Findings(tc.in)
		f := coreH2FindByRaw(fs, tc.want)
		if f == nil || f.RuleID != "hardcoded_cred" {
			t.Errorf("凭据未按完整值提取: in=%q wantRaw=%q got=%+v", tc.in, tc.want, fs)
			continue
		}
		if f.Value != tc.want {
			t.Errorf("Raw-First 默认展示应为原始值: in=%q value=%q want=%q", tc.in, f.Value, tc.want)
		}
	}

	// 2) JS 模板字符串：剥离反引号，与单/双引号同值归一化合并。
	tpl := "var a={password: `DupSecret9911`}; var b={password: \"DupSecret9911\"}; var c={password: 'DupSecret9911'};"
	fs := coreH2Findings(tpl)
	var cred *engine.Finding
	for _, f := range fs {
		if strings.Contains(f.Value, "DupSecret9911") {
			if cred != nil {
				t.Errorf("同值相邻引号写法应归一化去重为单条 Finding，实际多条: %+v / %+v", cred, f)
			}
			cred = f
		}
	}
	if cred == nil {
		t.Fatalf("模板字符串密码未命中: %+v", fs)
	}
	if cred.Value != "DupSecret9911" {
		t.Errorf("模板字符串应剥离反引号，RawValue 不应包含反引号: %q", cred.Value)
	}
	if cred.Normalized != "DupSecret9911" {
		t.Errorf("相邻引号写法 Normalized 应归一化为 DupSecret9911，实际 %q", cred.Normalized)
	}
	if cred.Count != 3 || len(cred.Locations) != 3 {
		t.Errorf("同值三种引号写法应合并 Count=3 Locations=3，实际 count=%d locs=%d", cred.Count, len(cred.Locations))
	}

	// 3) Authorization Bearer/Basic（不依赖 JWT 规则）。
	bearerTok := "opq_" + "q99QKJPCABsN9Uas82cxkYrFwvo5nb7XLs"
	fs = coreH2Findings("Authorization: Bearer " + bearerTok)
	if f := coreH2FindByRaw(fs, bearerTok); f == nil {
		t.Errorf("Authorization Bearer 不透明令牌未识别: %+v", fs)
	} else if f.RuleID != "authorization" || f.Meta["key"] != "authorization" || f.Value != bearerTok {
		t.Errorf("Bearer Finding 字段异常: %+v", f)
	}
	basicRaw := base64.StdEncoding.EncodeToString([]byte("admin:Str0ngPass99x"))
	fs = coreH2Findings("Authorization: Basic " + basicRaw)
	if f := coreH2FindByRaw(fs, basicRaw); f == nil {
		t.Errorf("Authorization Basic 凭据未识别: %+v", fs)
	} else if f.RuleID != "authorization" || f.Meta["key"] != "authorization" || f.Meta["scheme"] != "basic" || f.Value != basicRaw {
		t.Errorf("Basic Finding 字段异常: %+v", f)
	}

	// 4) 独立出现的已知前缀 token（GitHub/GitLab/OpenAI/Stripe）。
	ghp := "ghp_" + strings.Repeat("A1b2C3d4E5", 3) + "F6g7H8i9J0" // 36 chars
	gho := "gho_" + strings.Repeat("Z9y8X7w6V5", 3) + "U4t3S2r1Q0"
	ghs := "ghs_" + strings.Repeat("M1n2B3v4C5", 3) + "X6z7L8k9J0"
	glpat := "glpat-" + strings.Repeat("a1b2c3d4e5", 2)             // 20 chars
	openai := "sk-" + strings.Repeat("sCYjw2Pucm9vS0h1", 3)         // 48 chars
	stripe := "sk_live_" + strings.Repeat("qe04lsbk15", 2) + "fyy2" // 24 chars
	for _, tc := range []struct{ tok, prefix string }{
		{ghp, "ghp_"}, {gho, "gho_"}, {ghs, "ghs_"}, {glpat, "glpat-"}, {openai, "sk-"}, {stripe, "sk_live_"},
	} {
		in := "standalone token value " + tc.tok + " end"
		fs := coreH2Findings(in)
		f := coreH2FindByRaw(fs, tc.tok)
		if f == nil {
			t.Errorf("独立 token 未识别 prefix=%s token=%s got=%+v", tc.prefix, tc.tok, fs)
			continue
		}
		if f.RuleID != "api_token" || f.Meta["prefix"] != tc.prefix {
			t.Errorf("token 元数据异常: %+v", f)
		}
		if f.Value != tc.tok {
			t.Errorf("token Raw-First 默认展示应为原始值: %q", f.Value)
		}
	}

	// 5) 通用 Cookie SESSION。
	sessionVal := "r7ngyjimat1vtg1advrtjojp"
	fs = coreH2Findings("Cookie: SESSION=" + sessionVal + "; Path=/")
	if f := coreH2FindByRaw(fs, sessionVal); f == nil || f.RuleID != "session_cookie" {
		t.Errorf("Cookie SESSION 未识别: %+v", fs)
	}

	// 6) HTML 实体包裹 JSON 凭据。
	fs = coreH2Findings(`&quot;password&quot;:&quot;RiverStone2026x&quot;`)
	if f := coreH2FindByRaw(fs, "RiverStone2026x"); f == nil || f.RuleID != "hardcoded_cred_html" {
		t.Errorf("HTML 实体 JSON 凭据未识别: %+v", fs)
	}

	// 7) 负样本：不得误报/不得把模板占位符、弱短令牌、普通字符串当凭据。
	negatives := []string{
		`password="abc12"`,
		`{"password":"null"}`,
		`token: "${TOKEN}"`,
		`password = "***"`,
		`Authorization: Bearer abcdef123456`, // 短弱示例（<16）不视为高置信凭据
		`Authorization: Basic notbase64!!!`,
		`Authorization: Basic YWJj`, // base64 "abc" 无冒号分隔
		`sk-learn tutorial for beginners`,
		`task-1234567890abcdef1234567890abcdef`,
		`glpat-short`,
		`sk_live_short`,
		`ghp_12345`,
		`normal text with password field and token value`,
		`version=1.2.3 build=synthetic`,
	}
	for _, in := range negatives {
		fs := coreH2Findings(in)
		for _, f := range fs {
			if f.RuleID == "hardcoded_cred" && !f.Placeholder && f.Confidence >= 60 {
				t.Errorf("负样本被高置信误报: in=%q finding=%+v", in, f)
			}
		}
	}

	// 8) 混合样本：同一文本中多种凭据均被准确识别。
	mixed := `{"password":"R$iver2026x","api_key":"` + openai + `"} Authorization: Basic ` + basicRaw + `; Cookie: SESSION=` + sessionVal
	fs = coreH2Findings(mixed)
	for _, want := range []string{"R$iver2026x", openai, basicRaw, sessionVal} {
		if coreH2FindByRaw(fs, want) == nil {
			t.Errorf("混合样本漏检 raw=%q findings=%+v", want, fs)
		}
	}
}
