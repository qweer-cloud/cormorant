package domain_test

import (
	"testing"
	"time"

	"cormorant/internal/domain"
)

// TestCoreH3RawFirstEvidenceURLAndContext 复用原 CORE-H3 URL 测试的全部 URL 用例：
// 改造后 domain 不再做 SanitizeURL / 等长掩码 / Context 重写，所有 URL 与上下文
// 在 NewEvidence、Record、EvidenceFromRecord 中均与原始输入完全一致。
func TestCoreH3RawFirstEvidenceURLAndContext(t *testing.T) {
	f := newFindingForEvidence(t, taskA)
	urls := []string{
		"mysql://root:RealDbPass_2026x@10.3.4.5:3306/prod",
		"https://example.com/api/orders/1001/detail?page=2",
		"https://example.com/api/users?token=SECRET123&page=2",
		"https://example.com/static/app.js?v=1",
		"https://example.com/api/invoices/1001/detail?page=2",
		"https://example.com/api/customers/42?limit=20&sort=desc",
		"https://example.com/v1/HIDDENPATHVALUE/users",
		"https://example.com/users/13800138000/profile",
		"https://example.com/api/users?password=P%40ssWORD&api_key=AK123&debug=false#FRAGSECRET",
		"https://api.example.cn/api/v1/export/7f3a9c1e8b2d4f60718293a4b5c6d7e8/status",
		"https://api.example.cn/api/files/mnbvcxzlkjhgfdsaqwertyuiopas",
		"https://api.example.cn/api/callback?code=Ab9xK2m7&sign=Qz7wE4rT&state=ok",
		"https://api.example.cn/api/v1/orders/100293/detail?page=2&pageSize=20",
		"https://api.example.cn/api/v1/list?password=Pw%26Secret99&access_token=AT1234567890&token=T0k9nXYZ&page=2",
		"https://api.example.cn/api/v1/items?ticket=Tk9xLm2p&nonce=Nc8wQz3r&verification_code=123456&size=50&limit=10&sort=asc",
		"https://api.example.cn/api/v1/codes?code=123456",
		"https://api.example.cn/assets/deadbeef01234567.js",
		"https://api.example.cn/api/deadbeef01234567/status",
		"https://api.final-audit.cn/api/cb?code=8f3a2b1c&page=1",
		"https://api.final-audit.cn/api/cb?code=deadbeef&page=1",
	}
	parts := []domain.EvidencePart{domain.PartReqURL, domain.PartRespBody, domain.PartText}
	for _, rawURL := range urls {
		for _, part := range parts {
			ctx := `{"mobile":"13800138000","Authorization":"Bearer AbcDefToken1234567890","url":"` + rawURL + `","business":"订单创建成功"}`
			ev, err := domain.NewEvidence(f, domain.EvidenceOption{
				ReqMethod: "GET",
				ReqURL:    rawURL,
				Part:      part,
				Context:   ctx,
				FoundAt:   time.Now(),
			})
			if err != nil {
				t.Fatal(err)
			}
			r := ev.Record()
			if r.ReqURL != rawURL {
				t.Errorf("NewEvidence 改写 ReqURL: got %q want %q", r.ReqURL, rawURL)
			}
			if r.Context != ctx {
				t.Errorf("NewEvidence 改写 Context: got %q want %q", r.Context, ctx)
			}
			back, err := domain.EvidenceFromRecord(r)
			if err != nil {
				t.Fatal(err)
			}
			br := back.Record()
			if br.ReqURL != rawURL || br.Context != ctx {
				t.Errorf("EvidenceFromRecord 二次脱敏: got url=%q ctx=%q", br.ReqURL, br.Context)
			}
		}
	}
}

// TestCoreH3RawFirstFindingValueVariants 覆盖原始内容完整性矩阵在领域层原样透传。
func TestCoreH3RawFirstFindingValueVariants(t *testing.T) {
	vals := []string{
		"ghp_16C9abcXYZ0123456789abcdefghijklmn",               // API Token
		"rt-refresh-9f8e7d6c5b4a3210",                          // Refresh Token
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.sig12345678", // Access Token / JWT
		"SESSION=af8d9e7c6b5a4d3c2b1a; Path=/; HttpOnly",       // Cookie
		"13800138000",                                // 手机号
		"security.team+audit@corp-mail.cn",           // 邮箱
		"AKIAIOSFODNN7EXAMPLE",                       // 密钥格式字符串
		"my_custom_credential=NonStdSecret%40Value!", // 非标准凭据字段
		"9012345678901234",                           // 数字型敏感值
		`p@ss"w'=<>|&;%#$@{}[]\`,                     // 特殊字符字符串
	}
	for _, v := range vals {
		o := findingOpt(taskA)
		o.Value = v
		o.Meta = map[string]string{"source_url": "https://example.com/?token=" + v, "note": v}
		f, err := domain.NewFinding(o)
		if err != nil {
			t.Fatalf("NewFinding(%q): %v", v, err)
		}
		if got := f.Record().Value; got != v {
			t.Errorf("NewFinding Value 不一致: got %q want %q", got, v)
		}
		if got := f.Record().Meta["note"]; got != v {
			t.Errorf("Meta 值被改写: got %q want %q", got, v)
		}
		back, err := domain.FindingFromRecord(f.Record())
		if err != nil {
			t.Fatal(err)
		}
		if got := back.Record().Value; got != v {
			t.Errorf("FindingFromRecord Value 被二次掩码: got %q want %q", got, v)
		}
	}
}

// TestCoreH3RawFirstStoredMaskedRowsVerbatim 验证旧库已掩码记录读取原值返回：
// 既不二次掩码，也不伪造恢复成虚构明文。
func TestCoreH3RawFirstStoredMaskedRowsVerbatim(t *testing.T) {
	now := time.Now().UTC()
	rec := domain.FindingRecord{
		ID:               "F01J0000000000000000000000",
		TaskID:           taskA,
		FingerprintID:    "a1b2c3d4e5f60718293a4b5c6d7e8f90",
		RuleID:           "hardcoded_cred",
		Tier:             domain.TierB,
		MatchConfidence:  80,
		Severity:         domain.SeverityHigh,
		ValidationStatus: domain.ValidationUnverified,
		Status:           domain.FindingOpen,
		Value:            "S3c***rd",
		Meta:             map[string]string{"url": "https://example.com/?token=***"},
		FoundAt:          now,
		CreatedAt:        now,
	}
	f, err := domain.FindingFromRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Record().Value; got != "S3c***rd" {
		t.Errorf("历史掩码值必须原样返回: got %q", got)
	}
	if f.Record().Meta["url"] != "https://example.com/?token=***" {
		t.Errorf("历史 Meta 不得二次处理: %+v", f.Record())
	}

	ev, err := domain.EvidenceFromRecord(domain.EvidenceRecord{
		ID:        "E01J0000000000000000000000",
		FindingID: f.ID(),
		TaskID:    taskA,
		ReqURL:    "https://example.com/?token=***",
		Part:      domain.PartRespBody,
		Context:   "Authorization: Bearer ***",
		FoundAt:   now,
	})
	if err != nil {
		t.Fatal(err)
	}
	er := ev.Record()
	if er.Context != "Authorization: Bearer ***" || er.ReqURL != "https://example.com/?token=***" {
		t.Errorf("历史 Evidence 掩码行必须原样返回: %+v", er)
	}
}
