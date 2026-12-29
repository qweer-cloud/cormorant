package rule

import (
	"regexp"
	"strings"
	"testing"
)

func hardenedOne(t *testing.T, r *Rule, in string) *Match {
	t.Helper()
	ms := collectRuleMatches(r, in)
	if len(ms) == 0 {
		return nil
	}
	return ms[0]
}

// A-M1: 分组 20 位不得截断成 19 位误报；中文上下文（无空格）须识别卡号/订单。
func TestHardenedBankCardGroupingAndChineseContext(t *testing.T) {
	if m := hardenedOne(t, ruleBankCard, "6222 0212 3456 7890 1234"); m != nil {
		t.Errorf("20 位分组数字不应截断命中: %+v norm=%q", m, m.Normalized)
	}
	if m := hardenedOne(t, ruleBankCard, "62220212345678901234"); m != nil && m.Confidence > 60 {
		t.Errorf("20 位连续数字不应高置信命中: conf=%d norm=%q", m.Confidence, m.Normalized)
	}
	m := hardenedOne(t, ruleBankCard, "我的银行卡号：4111111111111111请查收")
	if m == nil || m.Confidence < 90 {
		t.Errorf("中文卡号上下文应高置信命中: %+v", m)
	}
	if m := hardenedOne(t, ruleBankCard, "我的订单号是4111111111111111请查收"); m != nil {
		t.Errorf("中文订单上下文应排除: conf=%d", m.Confidence)
	}
	// 字母相邻不命中。
	if m := hardenedOne(t, ruleBankCard, "x4111111111111111"); m != nil {
		t.Errorf("前置字母不应命中银行卡: %+v", m)
	}
	if m := hardenedOne(t, ruleBankCard, "4111111111111111x"); m != nil {
		t.Errorf("后置字母不应命中银行卡: %+v", m)
	}
}

// A-M2: 身份证/手机号/内网 IP 边界与校验。
func TestHardenedIdentityBoundaries(t *testing.T) {
	if m := hardenedOne(t, ruleIDCard, "a11010519491231002X"); m != nil {
		t.Errorf("前置字母身份证不应命中: %+v", m)
	}
	if m := hardenedOne(t, ruleIDCard, "11010519491231002Xa"); m != nil {
		t.Errorf("后置字母身份证不应命中: %+v", m)
	}
	// 地区码 999999 不存在（校验位按算法构造：99999919900101123? 需校验位正确才测地区段）
	// 用已知合法号改地区段并重算校验位在实现中验证；此处用 000000 地区段样本：
	if m := hardenedOne(t, ruleIDCard, "999999199001011238"); m != nil && m.Confidence >= 90 {
		t.Errorf("非法地区码不应高置信: %+v", m)
	}
	if m := hardenedOne(t, ruleIDCard, "110105209901010020"); m != nil {
		t.Errorf("未来出生日期身份证不应命中: %+v", m)
	}
	if m := hardenedOne(t, ruleMobile, "a13800138000"); m != nil {
		t.Errorf("前置字母手机号不应命中: %+v", m)
	}
	if m := hardenedOne(t, ruleMobile, "13800138000a"); m != nil {
		t.Errorf("后置字母手机号不应命中: %+v", m)
	}
	if m := hardenedOne(t, ruleMobile, "电话13800138000。"); m == nil || m.Confidence < 88 {
		t.Errorf("中文相邻手机号应命中: %+v", m)
	}
	if m := hardenedOne(t, rulePrivateIP, "a10.1.2.3"); m != nil {
		t.Errorf("前置字母内网 IP 不应命中: %+v", m)
	}
	if m := hardenedOne(t, rulePrivateIP, "10.1.2.3a"); m != nil {
		t.Errorf("后置字母内网 IP 不应命中: %+v", m)
	}
	// 版本号形态且窗口内只有 script/description 的 ip 子串不得提权。
	m := hardenedOne(t, rulePrivateIP, "script description version 10.1.2.3 released")
	if m != nil && m.Confidence >= 80 {
		t.Errorf("script 中的 ip 子串不应提权内网 IP: conf=%d meta=%v", m.Confidence, m.Meta)
	}
	m = hardenedOne(t, rulePrivateIP, "server ip 10.1.2.3")
	if m == nil || m.Confidence < 80 {
		t.Errorf("明确 ip 关键词应提权: %+v", m)
	}
}

// A-M3: USCC 小写命中并归一化大写；地区段字母不命中。
func TestHardenedUSCC(t *testing.T) {
	m := hardenedOne(t, ruleUSCC, "信用代码 91350100m000100y43")
	if m == nil {
		t.Fatal("小写 USCC 应命中")
	}
	if m.Normalized != "91350100M000100Y43" {
		t.Errorf("USCC 应归一化大写: %q", m.Normalized)
	}
	if m := hardenedOne(t, ruleUSCC, "91ABCDEF000100Y4E"); m != nil {
		t.Errorf("地区段为字母的 USCC 不应命中: %+v", m)
	}
}

// A-M4: JWT 形态放宽（header 带空格、payload 非对象）、alg=none 带签名降级、
// 签名过短降级、四段式不截取、exp 超大不溢出。
func TestHardenedJWT(t *testing.T) {
	if m := hardenedOne(t, ruleJWT, "eyAiYWxnIjoiSFMyNTYifQ.eyJzdWIiOiIxIn0.abc123signature"); m == nil {
		t.Error("header JSON 带空格的 JWT 应命中")
	}
	if m := hardenedOne(t, ruleJWT, "eyJhbGciOiJIUzI1NiJ9.WzEsMiwzXQ.abc123signature"); m == nil {
		t.Error("payload 为数组的 JWT 应命中")
	}
	m := hardenedOne(t, ruleJWT, "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.abc123")
	if m != nil && m.Confidence >= 90 {
		t.Errorf("alg=none 带签名段不应高置信: conf=%d", m.Confidence)
	}
	m = hardenedOne(t, ruleJWT, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.a")
	if m != nil && m.Confidence >= 90 {
		t.Errorf("签名段过短不应高置信: conf=%d", m.Confidence)
	}
	if m := hardenedOne(t, ruleJWT, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123signature.extra"); m != nil {
		t.Errorf("四段式不应截取前三段命中: %+v", m)
	}
	m = hardenedOne(t, ruleJWT, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIiwiZXhwIjo5OTk5OTk5OTk5OTk5OTk5OTk5OX0.abc123signature")
	if m == nil {
		t.Fatal("exp 超大的 JWT 本身应命中")
	}
	if strings.Contains(m.Meta["exp"], "19") && len(m.Meta["exp"]) > 20 {
		t.Errorf("exp 元数据异常: %q", m.Meta["exp"])
	}
}

// A-M5: 私钥正文校验、END 类型配对、完整哈希、上下文无关指纹。
func TestHardenedPrivateKey(t *testing.T) {
	good := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF5x5\n-----END RSA PRIVATE KEY-----"
	m := hardenedOne(t, rulePrivateKey, good)
	if m == nil || m.Confidence < 98 || m.Meta["complete"] != "1" {
		t.Fatalf("完整私钥应高置信 complete=1: %+v", m)
	}
	if len(m.Normalized) < 20 {
		t.Errorf("私钥归一化哈希不应只取 8 字节: %q", m.Normalized)
	}
	badBody := "-----BEGIN RSA PRIVATE KEY-----\n!!!not-base64!!!\n-----END RSA PRIVATE KEY-----"
	m = hardenedOne(t, rulePrivateKey, badBody)
	if m != nil && m.Confidence >= 90 {
		t.Errorf("正文非 base64 的私钥不应高置信: conf=%d", m.Confidence)
	}
	mismatch := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF5x5\n-----END EC PRIVATE KEY-----"
	m = hardenedOne(t, rulePrivateKey, mismatch)
	if m != nil && m.Meta["complete"] == "1" {
		t.Errorf("END 类型错配不应 complete=1: %+v", m)
	}
	// 不完整私钥（只有 BEGIN+正文）指纹不应随其后无关上下文变化。
	inc1 := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF5x5\n"
	m1 := hardenedOne(t, rulePrivateKey, inc1+"无关文本 AAAA")
	m2 := hardenedOne(t, rulePrivateKey, inc1+"完全不同的后续内容 BBBB CCCC")
	if m1 == nil || m2 == nil {
		t.Fatal("不完整私钥应至少低置信命中")
	}
	if m1.Normalized != m2.Normalized {
		t.Errorf("不完整私钥指纹随上下文变化: %q vs %q", m1.Normalized, m2.Normalized)
	}
	// 只有 BEGIN 头、无正文：不得 TierA 高置信。
	m = hardenedOne(t, rulePrivateKey, "-----BEGIN RSA PRIVATE KEY-----")
	if m != nil && m.Confidence >= 80 {
		t.Errorf("仅 BEGIN 头不应高置信: conf=%d", m.Confidence)
	}
}

// A-M6: DSN 无密码降级、主机校验、fragment 不并入 authority、超长不静默截断、
// 密码尾部合法字符不削。
func TestHardenedDSN(t *testing.T) {
	if m := hardenedOne(t, ruleDSN, "mysql://aaa"); m != nil && m.Confidence >= 70 {
		t.Errorf("mysql://aaa 不应高置信: conf=%d", m.Confidence)
	}
	if m := hardenedOne(t, ruleDSN, "mysql://user@host"); m != nil && m.Confidence >= 85 {
		t.Errorf("无密码 DSN 不应接近含密码置信: conf=%d", m.Confidence)
	}
	m := hardenedOne(t, ruleDSN, "mysql://root:S3cretPass@db.example.com:3306/app")
	if m == nil || m.Confidence < 90 {
		t.Errorf("含密码合法 DSN 应高置信: %+v", m)
	}
	if m := hardenedOne(t, ruleDSN, "mysql://root:pass@!!!bad-host!!!/app"); m != nil && m.Confidence >= 90 {
		t.Errorf("主机非法 DSN 不应高置信: conf=%d meta=%v", m.Confidence, m.Meta)
	}
	long := "mysql://root:" + strings.Repeat("P", 400) + "@db.example.com/app"
	m = hardenedOne(t, ruleDSN, long)
	if m != nil && m.Meta["truncated"] != "1" && !strings.Contains(m.Normalized, strings.Repeat("P", 400)) {
		t.Errorf("超长 DSN 静默截断且无标记: normLen=%d meta=%v", len(m.Normalized), m.Meta)
	}
	m = hardenedOne(t, ruleDSN, "mysql://root:pa$$)word@db.example.com/app")
	if m == nil || !strings.Contains(m.Normalized, "pa$$)word") {
		t.Errorf("密码中部 ) 不应被削: %+v", m)
	}
}

// A-M7 残余: 值长截断（引号超 120 不全漏、无引号超长标记）、转义解码。
func TestHardenedCredLongAndEscapes(t *testing.T) {
	longVal := strings.Repeat("Ab1!", 40) // 160
	m := hardenedOne(t, ruleCred, `password = "`+longVal+`"`)
	if m == nil {
		t.Fatal("引号长密码（160）不应全漏")
	}
	if m.Normalized != longVal {
		t.Errorf("引号长密码应完整提取: len=%d", len(m.Normalized))
	}
	m = hardenedOne(t, ruleCred, `password = `+longVal)
	if m == nil {
		t.Fatal("无引号长密码应命中")
	}
	if m.Normalized != longVal && m.Meta["truncated"] != "1" {
		t.Errorf("无引号长密码截断无标记: len=%d meta=%v", len(m.Normalized), m.Meta)
	}
	m = hardenedOne(t, ruleCred, `password = "Abc\nDef\t123456"`)
	if m == nil || m.Normalized != "Abc\nDef\t123456" {
		t.Errorf("\\n\\t 转义应解码: %+v", m)
	}
	m = hardenedOne(t, ruleCred, `password = "AbcA123456"`)
	if m == nil || m.Normalized != "AbcA123456" {
		t.Errorf("\\uXXXX 转义应解码: %+v", m)
	}
}

// A-M8 残余: Bearer 截断、Basic 占位、token 后缀截断、Stripe test 形态、
// 新版 GitHub token、Cookie 泛名降级。
func TestHardenedTokenCookieAuth(t *testing.T) {
	// Bearer 值含 $ 不得截断成半截高置信。
	m := hardenedOne(t, ruleAuthHeader, "Authorization: Bearer abc123def456$XYZ789ghi012")
	if m != nil && !strings.Contains(m.Normalized, "$XYZ789") {
		t.Errorf("Bearer 含 $ 被截断: %q", m.Normalized)
	}
	// Basic user:password 占位降级（base64 of user:password）。
	m = hardenedOne(t, ruleAuthHeader, "Authorization: Basic dXNlcjpwYXNzd29yZA==")
	if m != nil && m.Confidence >= 90 {
		t.Errorf("Basic 占位凭据不应高置信: conf=%d", m.Confidence)
	}
	// ghp_ token 后跟 -suffix 不得截断命中半截。
	gh := "ghp_" + strings.Repeat("a1", 18) + "-suffix"
	if m := hardenedOne(t, ruleTokenPrefix, gh); m != nil && !strings.HasSuffix(m.Normalized, "-suffix") {
		t.Errorf("ghp_ 后跟 -suffix 被截断: %q", m.Normalized)
	}
	// Stripe test key 形态应识别（低置信/占位标记均可，但不得漏）。
	m = hardenedOne(t, ruleTokenPrefix, "sk_test_51HxK9mQ2wZ8pL4vN7rT5yU3")
	if m == nil {
		t.Error("Stripe sk_test_ 形态应命中（可降级）")
	}
	// Cookie 泛名 SESSION + 普通配置值降级；强随机值保持。
	m = hardenedOne(t, ruleCookie, "SESSION=darkmode123; theme=dark")
	if m != nil && m.Confidence >= 80 {
		t.Errorf("泛名 SESSION 普通值不应高置信: conf=%d", m.Confidence)
	}
}

// A-M10: 服务器路径截断/归一化、堆栈归一化区分不同堆栈。
func TestHardenedServerPathAndStack(t *testing.T) {
	if m := hardenedOne(t, ruleServerPath, "cat /etc/passwdx"); m != nil {
		t.Errorf("/etc/passwdx 不应命中 /etc/passwd: %q", m.Normalized)
	}
	m := hardenedOne(t, ruleServerPath, "path /home/deploy/app@prod/config.yml end")
	if m == nil || !strings.Contains(m.Normalized, "app@prod") {
		t.Errorf("Unix 路径含 @ 不应截断: %+v", m)
	}
	m = hardenedOne(t, ruleServerPath, `path C:\Users\admin\config.ini), next`)
	if m != nil && strings.HasSuffix(m.Normalized, ")") {
		t.Errorf("Windows 路径尾部 ), 不应并入: %q", m.Normalized)
	}
	s1 := "java.lang.NullPointerException: boom\n\tat com.a.Foo.bar(Foo.java:10)"
	s2 := "java.lang.NullPointerException: boom\n\tat com.b.Baz.qux(Baz.java:99)"
	m1 := hardenedOne(t, ruleStack, s1)
	m2 := hardenedOne(t, ruleStack, s2)
	if m1 == nil || m2 == nil {
		t.Fatal("堆栈应命中")
	}
	if m1.Normalized == m2.Normalized {
		t.Errorf("不同堆栈同首行不应合并归一化: %q", m1.Normalized)
	}
}

// A-M14: Prefilter 评分方向——Concat 应选条件少/字面量长的必要条件；
// containsFold 用高效检索（行为等价锚点）。
func TestHardenedPrefilterScoring(t *testing.T) {
	// (?:ab|cd|ef|gh) 条件多而短 vs 长字面量：应选长字面量分支。
	r := &Rule{ID: "synthetic", Pattern: regexp.MustCompile(`(?:ab|cd|ef|gh)longliteralhere`)}
	pf := PrefilterFor(r)
	if pf == nil {
		t.Fatal("应生成预筛")
	}
	if len(pf.terms) != 1 || pf.terms[0].s != "longliteralhere" {
		t.Errorf("Prefilter 应选长字面量单条件，实际 terms=%v", pf.terms)
	}
	// 折叠检索行为。
	if !containsFoldASCII("xx AbC yy", "abc") || containsFoldASCII("xx ab yy", "abc") {
		t.Error("containsFoldASCII 行为异常")
	}
	if !containsFoldASCII(strings.Repeat("a", 100000)+"Needle", "needle") {
		t.Error("containsFoldASCII 长文本应命中尾部")
	}
}
