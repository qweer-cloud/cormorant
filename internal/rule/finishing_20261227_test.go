package rule

import "testing"

// 表达式赋值不得当真秘密高置信误报；真实无引号/引号凭据仍须命中。
func TestFinishingExpressionValuesNotCredentials(t *testing.T) {
	exprs := []string{
		`password = process.env.DB_PASS`,
		`password = getPassword()`,
		`apiKey = window.__CONFIG__.key`,
		`password = os.Getenv("DB_PASS")`,
		`secret = config["secret"]`,
	}
	for _, in := range exprs {
		if ms := collectRuleMatches(ruleCred, in); len(ms) != 0 {
			t.Errorf("明确表达式不应报 hardcoded_cred: in=%q matches=%+v", in, ms)
		}
	}
	// 疑似变量引用与字面驼峰密码形态重叠：降为低置信，不高置信误报，也不整条丢弃。
	for _, in := range []string{`token: someVariableName`, `password = userPassword`, `password=RiverStone`} {
		ms := collectRuleMatches(ruleCred, in)
		if len(ms) != 1 {
			t.Fatalf("疑似变量引用应保留一条低置信记录: in=%q got=%d", in, len(ms))
		}
		if ms[0].Confidence >= 60 {
			t.Errorf("疑似变量引用不应高置信: in=%q conf=%d", in, ms[0].Confidence)
		}
	}
	positives := []string{
		`password=Kx9!Pass#word$2026`,
		`password = "process.env.DB_PASS"`, // 引号内是字面字符串，仍按字面值报告
		`token: abc123def456ghi789`,
		`password=correcthorse9`,
		`DB_PASSWORD=abc.def123xyz`,
	}
	for _, in := range positives {
		if ms := collectRuleMatches(ruleCred, in); len(ms) == 0 {
			t.Errorf("真实凭据形态漏检: in=%q", in)
		}
	}
}

// 占位判断双向修复：test123456/examplePass1 降为占位；含 test 子串的真实形态 Bearer 不被整条杀掉。
func TestFinishingPlaceholderBothDirections(t *testing.T) {
	for _, in := range []string{`password="test123456"`, `password="examplePass1"`, `password="sample1234"`, `api_key="changeme123"`} {
		ms := collectRuleMatches(ruleCred, in)
		if len(ms) != 1 {
			t.Fatalf("占位凭据应保留一条低置信记录: in=%q got=%d", in, len(ms))
		}
		if ms[0].Meta["placeholder"] != "1" || ms[0].Confidence >= 60 {
			t.Errorf("占位凭据应标记 placeholder 并降级: in=%q conf=%d meta=%v", in, ms[0].Confidence, ms[0].Meta)
		}
	}
	// 真实形态 Bearer（含 test 子串但非占位结构）必须命中
	in := "Authorization: Bearer abcTest1234567890XYZabc"
	if ms := collectRuleMatches(ruleAuthHeader, in); len(ms) != 1 {
		t.Fatalf("含 test 子串的真实 Bearer 被误杀: %q matches=%d", in, len(ms))
	}
	// 结构化占位 Bearer 仍拒绝
	for _, in := range []string{
		"Authorization: Bearer test1234567890abcdef",
		"Authorization: Bearer example-token-1234567890",
	} {
		if ms := collectRuleMatches(ruleAuthHeader, in); len(ms) != 0 {
			t.Errorf("占位 Bearer 应拒绝: %q", in)
		}
	}
}

// OSS 后缀欺骗：host 必须以云厂商后缀精确结尾。
func TestFinishingOSSSuffixSpoofingRejected(t *testing.T) {
	spoofs := []string{
		"https://bucket.aliyuncs.com.evil.com/x?signature=1",
		"https://bucket.oss-cn-hangzhou.aliyuncs.com.evil.com/x",
		"https://bucket.s3.amazonaws.com.evil.com/x?X-Amz-Signature=abc",
		"https://bucket.aliyuncs.com@evil.com/x?signature=1",
		"https://evilaliyuncs.com/x",
	}
	for _, in := range spoofs {
		if ms := collectRuleMatches(ruleOSSURL, in); len(ms) != 0 {
			t.Errorf("OSS 后缀欺骗不应命中: %q matches=%+v", in, ms)
		}
	}
	legit := []string{
		"https://bucket.oss-cn-hangzhou.aliyuncs.com/x?signature=1",
		"https://bucket.s3.amazonaws.com/x?X-Amz-Signature=abc",
		"https://bucket.cos.ap-guangzhou.myqcloud.com/x?q-sign-algorithm=sha1",
	}
	for _, in := range legit {
		ms := collectRuleMatches(ruleOSSURL, in)
		if len(ms) != 1 {
			t.Errorf("真实 OSS URL 漏检: %q got=%d", in, len(ms))
			continue
		}
		if ms[0].Confidence < 90 {
			t.Errorf("带签名 OSS URL 置信度应高: %q conf=%d", in, ms[0].Confidence)
		}
	}
}
