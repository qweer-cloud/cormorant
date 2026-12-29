package rule

import (
	"strings"
	"testing"
)

// collectRuleMatches 走与引擎一致的入口（优先 ValidateAll）并检查预筛保守性。
func collectRuleMatches(r *Rule, text string) []*Match {
	pf := PrefilterFor(r)
	if pf != nil && !pf.Match(text) {
		return nil
	}
	allIdx := r.Pattern.FindAllStringSubmatchIndex(text, -1)
	if r.ValidateAll != nil {
		return r.ValidateAll(text, allIdx)
	}
	var out []*Match
	for _, idx := range allIdx {
		if m := r.Validate(text, idx); m != nil {
			out = append(out, m)
		}
	}
	return out
}

func findMatchRaw(r *Rule, text, want string) *Match {
	for _, m := range collectRuleMatches(r, text) {
		if text[m.Start:m.End] == want || m.Normalized == want {
			return m
		}
	}
	return nil
}

// TestCoreA2CredentialKeyMatrix 驼峰与变体凭据键名全部命中，且词分段拒绝普通词负例。
func TestCoreA2CredentialKeyMatrix(t *testing.T) {
	const val = "Kx9mP2vL8qR4wZ7nB3!x"
	positives := []string{
		// 必测 8 个驼峰（修复前 apiSecret/refreshToken/dbPassword/authorizationToken 漏检）
		"apiKey", "apiSecret", "accessToken", "refreshToken",
		"clientSecret", "dbPassword", "privateKey", "authorizationToken",
		// 变体
		"api_key", "access_token", "client_secret", "refresh_token", "db_password",
		"private_key", "authorization_token", "api-key", "access-token", "API_KEY",
		"ApiKey", "apikey", "AccessToken", "secretKey", "authToken",
	}
	for _, key := range positives {
		for _, text := range []string{
			key + ` = "` + val + `"`,
			`{"` + key + `":"` + val + `"}`,
		} {
			m := findMatchRaw(ruleCred, text, val)
			if m == nil {
				t.Errorf("hardcoded_cred 漏检键名 %q: text=%q", key, text)
				continue
			}
			if m.Confidence < 70 || m.Meta["placeholder"] == "1" {
				t.Errorf("凭据键置信度异常: key=%q conf=%d meta=%v", key, m.Confidence, m.Meta)
			}
			if m.Start < 0 || m.End > len(text) || text[m.Start:m.End] != val {
				t.Errorf("凭据 Match 区间不完整: key=%q raw=%q", key, text[m.Start:m.End])
			}
		}
		// HTML 实体形式同样受益
		html := `&quot;` + key + `&quot;:&quot;` + val + `&quot;`
		if m := findMatchRaw(ruleCredHTML, html, val); m == nil {
			t.Errorf("hardcoded_cred_html 漏检驼峰/变体键名 %q", key)
		}
	}

	negatives := []struct{ key, val string }{
		{"monkey", "NoSecretVal001Abc"},   // 主线程黑盒精确 FP 样本
		{"keyboard", "NoSecretVal002Abc"}, // 主线程黑盒精确 FP 样本
		{"monkey", val}, {"keyboard", val}, {"donkey", val},
		{"tokenType", val}, {"tokenCount", val}, {"keyLength", val},
		{"passwordLength", val}, {"authorship", val}, {"monkey_patch", val},
		{"apiKeyVersion", "v2"}, {"apiKeyVersion", val}, {"secretLength", val},
		{"keyName", val}, {"passwordLabel", val}, {"tokenName", val}, {"apiKeyField", val},
	}
	for _, nc := range negatives {
		for _, text := range []string{nc.key + ` = "` + nc.val + `"`, `{"` + nc.key + `":"` + nc.val + `"}`} {
			for _, m := range collectRuleMatches(ruleCred, text) {
				if m.Meta["placeholder"] != "1" {
					t.Errorf("负例键名被 hardcoded_cred 误报: text=%q raw=%q", text, text[m.Start:m.End])
				}
			}
		}
		html := `&quot;` + nc.key + `&quot;:&quot;` + nc.val + `&quot;`
		for _, m := range collectRuleMatches(ruleCredHTML, html) {
			t.Errorf("负例键名被 hardcoded_cred_html 误报: html=%q raw=%q", html, html[m.Start:m.End])
		}
	}

	// 外层普通赋值/协议头不能吞掉内嵌的真实凭据赋值
	if m := findMatchRaw(ruleCred, `let s = "password: super$secret%val;1,2";`, "super$secret%val;1,2"); m == nil {
		t.Error("外层普通变量赋值吞掉了内层 password 凭据")
	}
	if m := findMatchRaw(ruleCred, `https://example.com/login?password=Sun%26Shine%252026&next=/home`, "Sun%26Shine%252026"); m == nil {
		t.Error("URL scheme 粗匹配吞掉了 URL query 中的 password 凭据")
	}

	// privateKey 语义：普通字符串赋值归 hardcoded_cred，PEM 块归 private_key。
	if m := findMatchRaw(ruleCred, `privateKey = "`+val+`"`, val); m == nil {
		t.Error("privateKey 普通凭据字符串未归 hardcoded_cred")
	}
	pem := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn\n-----END RSA PRIVATE KEY-----"
	if m := collectRuleMatches(rulePrivateKey, pem); len(m) != 1 {
		t.Errorf("PEM 私钥块未归 private_key: %v", m)
	}
}

// TestCoreBRuleValueCompleteness 凭据特殊字符、DSN、Cookie 与 API Token 提取完整且不互相推让。
func TestCoreBRuleValueCompleteness(t *testing.T) {
	credCases := []struct{ in, wantRaw, wantNorm string }{
		{`password="Kx9!Pass#word$2026&More*"`, "Kx9!Pass#word$2026&More*", "Kx9!Pass#word$2026&More*"},
		{"password=`pa$$w0rd-With_Under.Slash/Plus+Eq=`", "pa$$w0rd-With_Under.Slash/Plus+Eq=", "pa$$w0rd-With_Under.Slash/Plus+Eq="},
		{`password='Pass"word'`, `Pass"word`, `Pass"word`},
		{`password="Pass\"word"`, `Pass\"word`, `Pass"word`},
		{`password=Kx9!Pass#word$2026`, "Kx9!Pass#word$2026", "Kx9!Pass#word$2026"},
		{`apiSecret="Kx9!Pass#word$2026&More*"`, "Kx9!Pass#word$2026&More*", "Kx9!Pass#word$2026&More*"},
	}
	for _, tc := range credCases {
		ms := collectRuleMatches(ruleCred, tc.in)
		if len(ms) != 1 {
			t.Errorf("凭据应恰好 1 次提取: in=%q got=%d", tc.in, len(ms))
			continue
		}
		m := ms[0]
		if tc.in[m.Start:m.End] != tc.wantRaw || m.Normalized != tc.wantNorm {
			t.Errorf("凭据提取不完整: in=%q raw=%q norm=%q wantRaw=%q wantNorm=%q", tc.in, tc.in[m.Start:m.End], m.Normalized, tc.wantRaw, tc.wantNorm)
		}
	}

	// DSN：规则承诺 Value/Normalized 为整条连接串，密码中的 ! # @ % 等不截断。
	for _, dsn := range []string{
		"mysql://user:DSN_Pass!2026#tag@10.0.0.1:3306/mydb",
		"postgres://u:p%40ss:word@host/db",
		"postgres://u:pa$$w0rd-_.~/+@host:5432/db",
	} {
		ms := collectRuleMatches(ruleDSN, dsn)
		if len(ms) != 1 || ms[0].Normalized != dsn || dsn[ms[0].Start:ms[0].End] != dsn {
			t.Errorf("DSN 未完整提取: in=%q matches=%+v", dsn, ms)
			continue
		}
		if ms[0].Confidence < 95 {
			t.Errorf("含密码 DSN 置信度应 >=95: %d", ms[0].Confidence)
		}
	}

	// Cookie 推让黑洞与去重：同时检查 session_cookie 与 hardcoded_cred，完整值必须恰好由一条规则产出。
	cookieCases := []struct{ in, want, wantRule string }{
		{`Cookie: refresh_token="Abcd1234$Xz987"`, "Abcd1234$Xz987", "hardcoded_cred"},
		{`Cookie: SESSION="Abcd1234$Xz987"`, "Abcd1234$Xz987", "session_cookie"},
		{`Cookie: session_id="Abcd1234$Xz987"`, "Abcd1234$Xz987", "session_cookie"},
		{`Cookie: PHPSESSID="Abcd1234$Xz987"; Path=/`, "Abcd1234$Xz987", "session_cookie"},
		{"Cookie: PHPSESSID=Abcd1234$Xz987#tag; Path=/", "Abcd1234$Xz987#tag", "session_cookie"},
		{"Set-Cookie: JSESSIONID=Abcd1234-_Xz987; Path=/; HttpOnly", "Abcd1234-_Xz987", "session_cookie"},
	}
	for _, tc := range cookieCases {
		var hits []*Match
		for _, r := range []*Rule{ruleCookie, ruleCred} {
			for _, m := range collectRuleMatches(r, tc.in) {
				if m.Normalized == tc.want || tc.in[m.Start:m.End] == tc.want {
					hits = append(hits, m)
				}
			}
		}
		if len(hits) != 1 {
			t.Errorf("Cookie 值应由唯一规则完整提取（不得推让丢失或重复）: in=%q want=%q hits=%d", tc.in, tc.want, len(hits))
			continue
		}
		if tc.in[hits[0].Start:hits[0].End] != tc.want {
			t.Errorf("Cookie 提取值被截断: in=%q got=%q want=%q", tc.in, tc.in[hits[0].Start:hits[0].End], tc.want)
		}
	}

	// 已知 API Token 分流到 api_token：session_cookie 与普通凭据不再重复占用。
	ghp := "ghp_" + strings.Repeat("A1b2C3d4E5", 3) + "F6g7H8i9J0"
	inTok := `Cookie: PHPSESSID="` + ghp + `"`
	for _, m := range collectRuleMatches(ruleCookie, inTok) {
		t.Errorf("已知 API Token 不应被 session_cookie 占用: %q", inTok[m.Start:m.End])
	}
	if m := findMatchRaw(ruleTokenPrefix, inTok, ghp); m == nil {
		t.Error("Cookie 中已知 API Token 应由 api_token 完整识别")
	}
	// 未闭合引号不得截断输出 session_cookie
	for _, m := range collectRuleMatches(ruleCookie, `Cookie: PHPSESSID="abcdef1234;tail2026"`) {
		t.Errorf("未闭合引号不应输出截断 session_cookie: %q", "Cookie:"+m.Normalized)
	}
}

// TestCoreBCredentialAdjacentZeroSeparator 相邻零分隔凭据闭合引号不被前一项吞掉，同时未闭合不误报。
func TestCoreBCredentialAdjacentZeroSeparator(t *testing.T) {
	for _, tc := range []struct{ in, v1, v2 string }{
		{`password="abcdefgh"token="12345678"`, "abcdefgh", "12345678"},
		{`password="abcdefgh""password":"12345678"`, "abcdefgh", "12345678"},
		{`apiSecret='abcdefgh$1'accessToken='12345678!x'`, "abcdefgh$1", "12345678!x"},
		{"password=`abcdefgh$1`token=`12345678!x`", "abcdefgh$1", "12345678!x"},
	} {
		ms := collectRuleMatches(ruleCred, tc.in)
		var found1, found2 bool
		for _, m := range ms {
			raw := tc.in[m.Start:m.End]
			if raw == tc.v1 {
				found1 = true
			}
			if raw == tc.v2 {
				found2 = true
			}
		}
		if len(ms) != 2 || !found1 || !found2 {
			t.Errorf("零分隔相邻凭据应恰好完整命中两个值: in=%q matches=%d found=(%v,%v)", tc.in, len(ms), found1, found2)
		}
	}

	// 未闭合反例不得误报
	for _, in := range []string{`password="abcdefgh`, `password="abcdefgh `, `password='abcdefgh`, `&quot;password&quot;:&quot;abcdefgh`} {
		r := ruleCred
		if strings.Contains(in, "&quot;") {
			r = ruleCredHTML
		}
		if ms := collectRuleMatches(r, in); len(ms) != 0 {
			t.Errorf("未闭合凭据不应误报: in=%q matches=%d", in, len(ms))
		}
	}

	// HTML 实体相邻零分隔两个值均完整提取
	htmlAdj := `&quot;password&quot;:&quot;abcdefgh&quot;&quot;token&quot;:&quot;12345678&quot;`
	msHTML := collectRuleMatches(ruleCredHTML, htmlAdj)
	if len(msHTML) != 2 || findMatchRaw(ruleCredHTML, htmlAdj, "abcdefgh") == nil || findMatchRaw(ruleCredHTML, htmlAdj, "12345678") == nil {
		t.Errorf("HTML 实体相邻零分隔提取异常: matches=%d", len(msHTML))
	}
}
