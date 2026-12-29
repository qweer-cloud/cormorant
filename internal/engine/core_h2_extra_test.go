package engine_test

import (
	"strings"
	"testing"

	"cormorant/internal/engine"
)

func h2xFindRawRule(fs []*engine.Finding, ruleID, raw string) *engine.Finding {
	for _, f := range fs {
		if f.Value == raw && (ruleID == "" || f.RuleID == ruleID) {
			return f
		}
	}
	return nil
}

// TestCoreH21UnquotedPasswordContextAndNoTruncationMerge 覆盖 CORE-H2-1：
// 无引号密码在普通配置/JS 赋值中完整保留 $ % & ; , 等字符；URL Query 中 & 作为
// 参数分隔符；后续合法键值（&next=1 / ,other:）才截断；不同密码不得截断合并为同一 Finding。
func TestCoreH21UnquotedPasswordContextAndNoTruncationMerge(t *testing.T) {
	fullCases := []struct{ in, want string }{
		{"password=RiverStone&2026xyz", "RiverStone&2026xyz"},
		{"password=RiverStone&2026xyzlonger", "RiverStone&2026xyzlonger"},
		{"password=Kj9mnP;l,opqR2", "Kj9mnP;l,opqR2"},
		{"password=Ab7&xyz123456", "Ab7&xyz123456"},
		{"password=Ab7;xyz123456", "Ab7;xyz123456"},
		{"password=Ab7,xyz123456", "Ab7,xyz123456"},
		{`let s = "password: super$secret%val;1,2";`, "super$secret%val;1,2"},
		{"password=$Tr0ng%Passw0rd", "$Tr0ng%Passw0rd"},
	}
	for _, tc := range fullCases {
		fs := scanText(tc.in)
		f := h2xFindRawRule(fs, "hardcoded_cred", tc.want)
		if f == nil {
			t.Errorf("无引号密码未按完整值提取: in=%q wantRaw=%q findings=%+v", tc.in, tc.want, fs)
			continue
		}
		if f.Value != tc.want {
			t.Errorf("Raw-First 默认展示应为完整原始值: in=%q value=%q want=%q", tc.in, f.Value, tc.want)
		}
	}
	// URL Query：& 是参数分隔符（编码 %26 仍作为值内容）。
	fs := scanText("https://example.com/login?password=Sun%26Shine%252026&next=/home")
	if f := h2xFindRawRule(fs, "hardcoded_cred", "Sun%26Shine%252026"); f == nil {
		t.Errorf("URL Query 密码值提取异常: %+v", fs)
	}
	fs = scanText("https://example.com/login?password=RiverStone&2026xyz")
	if f := h2xFindRawRule(fs, "hardcoded_cred", "RiverStone"); f == nil {
		t.Errorf("URL Query 中 & 应作为参数分隔符截断: %+v", fs)
	} else if strings.Contains(f.Value, "2026xyz") {
		t.Errorf("URL Query 值不应跨越 & 分隔符: raw=%q", f.Value)
	}
	// 下一合法键值赋值：&next=1 / ; next=1 / ,other: 才截断。
	for _, tc := range []struct{ in, want string }{
		{"password=RiverStone&next=1", "RiverStone"},
		{"password=RiverStone&next=1&foo=bar", "RiverStone"},
		{"password=RiverStone;next=1", "RiverStone"},
		{"password=RiverStone,other:1", "RiverStone"},
		{"export DB_PASSWORD=RiverStone;echo done", "RiverStone"},
	} {
		fs := scanText(tc.in)
		if f := h2xFindRawRule(fs, "hardcoded_cred", tc.want); f == nil {
			t.Errorf("应截断到 %q: in=%q findings=%+v", tc.want, tc.in, fs)
		}
	}
	// 不同密码不得截断合并为同一前缀 Finding。
	fs = scanText("password=RiverStone&11111111\npassword=RiverStone&99999999")
	if f1 := h2xFindRawRule(fs, "hardcoded_cred", "RiverStone&11111111"); f1 == nil {
		t.Errorf("第一个含 & 密码被截断: %+v", fs)
	}
	if f2 := h2xFindRawRule(fs, "hardcoded_cred", "RiverStone&99999999"); f2 == nil {
		t.Errorf("第二个含 & 密码被截断: %+v", fs)
	}
	var creds []*engine.Finding
	for _, f := range fs {
		if f.RuleID == "hardcoded_cred" {
			creds = append(creds, f)
		}
	}
	if len(creds) != 2 {
		t.Errorf("两个不同密码应为两条不同 Finding，实际 %d: %+v", len(creds), creds)
	}
	for _, f := range creds {
		if f.Value == "RiverStone" || f.Count != 1 {
			t.Errorf("不同密码不应合并为相同前缀 Finding: %+v", f)
		}
	}
}

// TestCoreH22CredentialKeyBoundaries 覆盖 CORE-H2-2：明确凭据键名（含大小写/下划线/
// 点分层级）正常识别；passwordLabel/tokenName/tokenType/apiKeyField 等普通字段名不按
// 凭据误报。
func TestCoreH22CredentialKeyBoundaries(t *testing.T) {
	positives := []struct{ in, raw string }{
		{`password="Abcd1234Xz"`, "Abcd1234Xz"},
		{`PASSWORD="Abcd1234Xz"`, "Abcd1234Xz"},
		{`passwd='Abcd1234Xz'`, "Abcd1234Xz"},
		{`api_key="Abcd1234Xz"`, "Abcd1234Xz"},
		{`API_KEY="Abcd1234Xz"`, "Abcd1234Xz"},
		{`apiKey="Abcd1234Xz"`, "Abcd1234Xz"},
		{`api-key: Abcd1234Xz`, "Abcd1234Xz"},
		{`access_token="Abcd1234Xz"`, "Abcd1234Xz"},
		{`Access_Token="Abcd1234Xz"`, "Abcd1234Xz"},
		{`refresh_token="Abcd1234$Xz"`, "Abcd1234$Xz"},
		{`client_secret="Abcd1234Xz"`, "Abcd1234Xz"},
		{`Client_Secret="Abcd1234Xz"`, "Abcd1234Xz"},
		{`secret="Abcd1234Xz"`, "Abcd1234Xz"},
		{`token="Abcd1234Xz"`, "Abcd1234Xz"},
		{`db.password=Abcd1234Xz`, "Abcd1234Xz"},
		{`config.auth.token=Abcd1234Xz`, "Abcd1234Xz"},
	}
	for _, tc := range positives {
		fs := scanText(tc.in)
		found := false
		for _, f := range fs {
			if f.Value == tc.raw && !f.Placeholder {
				found = true
			}
		}
		if !found {
			t.Errorf("明确凭据键未识别: in=%q raw=%q findings=%+v", tc.in, tc.raw, fs)
		}
	}
	negatives := []string{
		`const passwordLabel = "请输入登录密码";`,
		`const tokenName = "refresh_token";`,
		`const tokenType = "accessTokenValue99";`,
		`const apiKeyField = "user_api_key_2026";`,
		`const passwordField = "password_input";`,
		`const secretName = "secret_value_2026";`,
		`const accessTokenValue = "somevalue2026x";`,
	}
	for _, in := range negatives {
		fs := scanText(in)
		for _, f := range fs {
			if f.RuleID == "hardcoded_cred" || f.RuleID == "hardcoded_cred_html" {
				t.Errorf("普通字段名被凭据规则误报: in=%q finding=%+v", in, f)
			}
		}
	}
}

// TestCoreH23KnownAPITokenUnifiedToAPIToken 覆盖 CORE-H2-3：已知前缀格式 Token 在裸字符串、
// token 赋值、api_key 赋值、Authorization、Cookie、HTML 实体等场景统一归 api_token，
// 普通凭据规则不重复占用同一秘密区间；同文件多位置合并为单条 Finding（Count/Locations 一致）。
func TestCoreH23KnownAPITokenUnifiedToAPIToken(t *testing.T) {
	tok := "ghp_" + strings.Repeat("A1b2C3d4E5", 3) + "F6g7H8i9J0"
	inputs := []string{
		"standalone value " + tok + " end",
		`token = "` + tok + `"`,
		`export const leaked = "` + tok + `";`,
		`api_key = "` + tok + `"`,
		`access_token = "` + tok + `"`,
		`Authorization: Bearer ` + tok,
		`Cookie: SESSION=` + tok + `; Path=/`,
		`{&quot;token&quot;:&quot;` + tok + `&quot;}`,
	}
	for _, in := range inputs {
		fs := scanText(in)
		apiFound := false
		for _, f := range fs {
			if f.Value != tok {
				continue
			}
			if f.RuleID == "api_token" {
				apiFound = true
			}
			if f.RuleID == "hardcoded_cred" || f.RuleID == "hardcoded_cred_html" || f.RuleID == "authorization" || f.RuleID == "session_cookie" {
				t.Errorf("已知格式 Token 不应被普通凭据规则重复识别: in=%q rule=%s raw=%q", in, f.RuleID, f.Value)
			}
		}
		if !apiFound {
			t.Errorf("已知格式 Token 未归入 api_token: in=%q findings=%+v", in, fs)
		}
		for _, f := range fs {
			if f.Value == tok && f.RuleID == "api_token" {
				if f.Value != tok {
					t.Errorf("api_token Raw-First 默认展示应为原始 token: %q", f.Value)
				}
				if f.Normalized != tok || f.Meta["prefix"] != "ghp_" {
					t.Errorf("api_token 归一化/元数据异常: norm=%q meta=%v", f.Normalized, f.Meta)
				}
			}
		}
	}
	// 同文件多位置同值合并：Count=2、Locations=2、仍只有一条 api_token Finding。
	combined := `token = "` + tok + `"` + "\nexport const leaked = \"" + tok + "\";\n"
	fs := scanText(combined)
	var apiFindings []*engine.Finding
	for _, f := range fs {
		if f.RuleID == "api_token" {
			apiFindings = append(apiFindings, f)
		}
		if f.RuleID == "hardcoded_cred" && f.Value == tok {
			t.Errorf("token 赋值不应重复生成 hardcoded_cred: %+v", f)
		}
	}
	if len(apiFindings) != 1 {
		t.Fatalf("同一已知 Token 多位置应合并为一条 api_token Finding，实际 %d: %+v", len(apiFindings), apiFindings)
	}
	f := apiFindings[0]
	if f.Value != tok || f.Normalized != tok || f.Count != 2 || len(f.Locations) != 2 {
		t.Errorf("合并后 Count/Locations 不一致: raw=%q norm=%q count=%d locs=%d", f.Value, f.Normalized, f.Count, len(f.Locations))
	}
}
