package report_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"

	"cormorant/internal/engine"
	"cormorant/internal/report"
)

const rawJWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

func rawFirstReport() *report.Report {
	entry := 0
	offset := int64(42)
	return &report.Report{
		Version: "test", GeneratedAt: "2026-01-02T03:04:05Z",
		Warnings: []string{"解析告警 13800138000"},
		Stats:    report.Stats{Sources: 1, Chunks: 1, RawHits: 9, EffectiveHits: 9, Findings: 9, VisibleEffectiveHits: 9},
		Findings: []*engine.Finding{
			{
				Fingerprint: "fp-id", RuleID: "cn_idcard", Type: "身份证号", Tier: "A", Confidence: 95, Count: 1,
				Value:     "11010519491231002X",
				Locations: []engine.Location{{Source: "a.txt", Line: 1, Column: 1, Context: "证件 11010519491231002X 结束", ByteOffset: &offset}},
				Meta:      map[string]string{"key": "value"},
			},
			{
				Fingerprint: "fp-phone", RuleID: "cn_mobile", Type: "手机号", Tier: "A", Confidence: 90, Count: 1,
				Value:     "13800138000",
				Locations: []engine.Location{{Source: "a.txt", Line: 2, Column: 1, Context: "联系 13800138000 结束", EntryIndex: &entry}},
			},
			{
				Fingerprint: "fp-email", RuleID: "email", Type: "邮箱", Tier: "A", Confidence: 91, Count: 1,
				Value:     "zhangsan@demo-bank.cn",
				Locations: []engine.Location{{Source: "a.txt", Line: 3, Column: 1, Context: "邮箱 zhangsan@demo-bank.cn 结束"}},
			},
			{
				Fingerprint: "fp-token", RuleID: "jwt", Type: "JWT", Tier: "A", Confidence: 95, Count: 1,
				Value:     rawJWT,
				Locations: []engine.Location{{Source: "a.txt", Line: 4, Column: 1, Context: "Bearer " + rawJWT}},
			},
			{
				Fingerprint: "fp-pass", RuleID: "hardcoded_cred", Type: "硬编码凭据", Tier: "B", Confidence: 80, Count: 1,
				Value:     "Adm1n@2026!",
				Locations: []engine.Location{{Source: "a.txt", Line: 5, Column: 1, Context: `{"password":"Adm1n@2026!"}`}},
			},
			{
				Fingerprint: "fp-auth", RuleID: "authorization", Type: "Authorization", Tier: "B", Confidence: 90, Count: 1,
				Value:     "Bearer ZQ9AUTHTOKEN",
				Locations: []engine.Location{{Source: "a.txt", Line: 6, Column: 1, Context: "Authorization: Bearer ZQ9AUTHTOKEN", ReqURL: "https://api.example.com/auth?token=ZQ9AUTHTOKEN"}},
			},
			{
				Fingerprint: "fp-dsn", RuleID: "db_dsn", Type: "数据库连接串", Tier: "A", Confidence: 92, Count: 1,
				Value:     "jdbc:mysql://root:R00tPass@10.20.30.40:3306/demo?useSSL=false&password=P@ss",
				Locations: []engine.Location{{Source: "a.txt", Line: 7, Column: 1, Context: "dsn jdbc:mysql://root:R00tPass@10.20.30.40:3306/demo?useSSL=false&password=P@ss"}},
			},
			{
				Fingerprint: "fp-url", RuleID: "oss_url", Type: "对象存储 URL", Tier: "A", Confidence: 78, Count: 1,
				Value:     "https://static.example.com/a.png?token=URLTOKSECRET&sig=URLSIGSECRET",
				Locations: []engine.Location{{Source: "a.txt", Line: 8, Column: 1, Context: "url https://static.example.com/a.png?token=URLTOKSECRET&sig=URLSIGSECRET"}},
			},
			{
				Fingerprint: "fp-other", RuleID: "custom_unknown", Type: "其他敏感信息", Tier: "B", Confidence: 70, Count: 1,
				Value:     "OTHERRAWSECRET",
				Locations: []engine.Location{{Source: "a.txt", Line: 9, Column: 1, Context: "备注 OTHERRAWSECRET 结束"}},
			},
		},
	}
}

// renderAllRaw 直接调用普通 Render* 出口（没有任何配置参数）。
func renderAllRaw(t *testing.T, rep *report.Report) map[string]string {
	t.Helper()
	var js, csvOut, htmlOut, md, txt, table bytes.Buffer
	if err := report.RenderJSON(&js, rep); err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	if err := report.RenderCSV(&csvOut, rep); err != nil {
		t.Fatalf("RenderCSV: %v", err)
	}
	if err := report.RenderHTML(&htmlOut, rep); err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	if err := report.RenderMarkdown(&md, rep); err != nil {
		t.Fatalf("RenderMarkdown: %v", err)
	}
	report.RenderText(&txt, rep)
	report.RenderTable(&table, rep)
	return map[string]string{
		"json": js.String(), "csv": csvOut.String(), "html": htmlOut.String(),
		"md": md.String(), "text": txt.String(), "table": table.String(),
	}
}

func unmarshalReport(t *testing.T, s string) report.Report {
	t.Helper()
	var rep report.Report
	if err := json.Unmarshal([]byte(s), &rep); err != nil {
		t.Fatalf("JSON 输出不合法: %v", err)
	}
	return rep
}

func TestReportRawFirstAllFormatsOutputRawValues(t *testing.T) {
	rep := rawFirstReport()
	before, _ := json.Marshal(rep)
	outs := renderAllRaw(t, rep)
	after, _ := json.Marshal(rep)
	if !bytes.Equal(before, after) {
		t.Fatal("Render* 不得修改传入的原始 Report")
	}
	raws := []string{"11010519491231002X", "13800138000", "zhangsan@demo-bank.cn", "Adm1n@2026!", "ZQ9AUTHTOKEN", "root:R00tPass", "URLTOKSECRET", "URLSIGSECRET", "OTHERRAWSECRET"}
	for format, out := range outs {
		if format == "table" {
			for _, f := range rep.Findings {
				pre := f.Value
				if len(pre) > 20 {
					pre = pre[:20]
				}
				if !strings.Contains(out, pre) {
					t.Errorf("table 缺少原始值列前缀 %q", pre)
				}
			}
			continue
		}
		checkOut := out
		if format == "md" {
			checkOut = strings.ReplaceAll(out, "\\", "")
		}
		for _, raw := range raws {
			if !strings.Contains(checkOut, raw) {
				t.Errorf("%s 输出缺少原始值 %q", format, raw)
			}
		}
	}
	// JSON 精确反序列化校验：值、上下文、ReqURL、Meta、Warnings 与输入逐字节一致。
	dec := unmarshalReport(t, outs["json"])
	for i, f := range dec.Findings {
		if f.Value != rep.Findings[i].Value {
			t.Errorf("Finding[%d] JSON Value 不一致: got %q want %q", i, f.Value, rep.Findings[i].Value)
		}
		if f.Fingerprint != rep.Findings[i].Fingerprint || f.Count != rep.Findings[i].Count || f.RuleID != rep.Findings[i].RuleID {
			t.Errorf("Finding[%d] 指纹/计数/规则关联字段变化", i)
		}
		for j := range f.Locations {
			if f.Locations[j].Context != rep.Findings[i].Locations[j].Context ||
				f.Locations[j].ReqURL != rep.Findings[i].Locations[j].ReqURL ||
				f.Locations[j].Line != rep.Findings[i].Locations[j].Line {
				t.Errorf("Location[%d][%d] 字段变化: %+v", i, j, f.Locations[j])
			}
		}
	}
	if !strings.Contains(outs["html"], `"Content-Security-Policy"`) && !strings.Contains(outs["html"], "Content-Security-Policy") {
		t.Error("HTML 报告必须保留 CSP 安全头")
	}
}

func TestReportRawFirstLegacyMaskedValuesVerbatim(t *testing.T) {
	// 历史已被掩码的数据进入报告：原样输出，不二次掩码、不伪造恢复。
	rep := &report.Report{
		Version: "test", GeneratedAt: "now",
		Stats: report.Stats{Findings: 3, TotalFindings: 3},
		Findings: []*engine.Finding{
			{Fingerprint: "1", RuleID: "cn_idcard", Type: "身份证号", Value: "110***********1234", Count: 1, Locations: []engine.Location{{Context: "id 110***********1234"}}},
			{Fingerprint: "2", RuleID: "cn_mobile", Type: "手机号", Value: "138****5678", Count: 1, Locations: []engine.Location{{Context: "phone 138****5678"}}},
			{Fingerprint: "3", RuleID: "custom_unknown", Type: "其他", Value: "***", Count: 1},
		},
	}
	outs := renderAllRaw(t, rep)
	dec := unmarshalReport(t, outs["json"])
	want := []string{"110***********1234", "138****5678", "***"}
	for i := range want {
		if dec.Findings[i].Value != want[i] {
			t.Errorf("历史值被二次改写: i=%d got=%q want=%q", i, dec.Findings[i].Value, want[i])
		}
		if !strings.Contains(strings.ReplaceAll(outs["text"], "\\", ""), want[i]) {
			t.Errorf("text 输出未保留历史值 %q", want[i])
		}
	}
}

func TestReportRawFirstUnknownAndNonPatternedFieldsPreserved(t *testing.T) {
	const customSecret = "CUSTOMSECRET99X"
	const pathSecret = "CUSTOMPATHSECRET42"
	const nestedSecret = "NESTEDSECRET77Q"
	rep := &report.Report{
		Version: "test", GeneratedAt: "now",
		Stats:    report.Stats{Findings: 1, ByType: map[string]int{"其他敏感信息": 1}},
		Warnings: []string{"解析告警 token=" + customSecret},
		Findings: []*engine.Finding{{
			Fingerprint: "fp-custom", RuleID: "custom_unknown", Type: "其他敏感信息", Tier: "B", Count: 1,
			Value:       customSecret,
			Description: "描述含 " + customSecret,
			Locations: []engine.Location{{
				Source: "audit.har", Line: 9, Column: 1,
				Context: "上下文 " + customSecret + " 与 " + pathSecret,
				ReqURL:  "https://example.com/api/" + pathSecret + "#frag=" + pathSecret,
			}},
			Meta: map[string]string{
				"note":        "元信息 " + customSecret,
				"custom_json": `{"outer":{"api_note":"` + nestedSecret + `"}}`,
			},
		}},
	}
	outs := renderAllRaw(t, rep)
	dec := unmarshalReport(t, outs["json"])
	f := dec.Findings[0]
	if f.Value != customSecret || f.Description != "描述含 "+customSecret {
		t.Errorf("Value/Description 被改写: %q / %q", f.Value, f.Description)
	}
	if f.Meta["note"] != "元信息 "+customSecret || f.Meta["custom_json"] != rep.Findings[0].Meta["custom_json"] {
		t.Errorf("Meta 被改写或嵌套 JSON 结构变化: %v", f.Meta)
	}
	if f.Locations[0].Context != rep.Findings[0].Locations[0].Context || f.Locations[0].ReqURL != rep.Findings[0].Locations[0].ReqURL {
		t.Errorf("Context/ReqURL 被改写: %+v", f.Locations[0])
	}
	if dec.Warnings[0] != "解析告警 token="+customSecret {
		t.Errorf("Warnings 被改写: %q", dec.Warnings[0])
	}
	// Value / Context / ReqURL 中的秘密在渲染对应字段的格式中原样可见。
	for _, name := range []string{"html", "csv", "md", "text"} {
		out := outs[name]
		if name == "md" {
			out = strings.ReplaceAll(out, "\\", "")
		}
		for _, s := range []string{customSecret, pathSecret} {
			if !strings.Contains(out, s) {
				t.Errorf("%s 缺少跨字段原始秘密 %q", name, s)
			}
		}
	}
	// Meta 嵌套 JSON 中的秘密在 JSON 与内嵌 JSON 的 HTML 中原样保留。
	if !strings.Contains(outs["html"], nestedSecret) {
		t.Errorf("html 内嵌 JSON 缺少 Meta 原始秘密 %q", nestedSecret)
	}
}

func TestReportRawFirstForgedPublicJSONAndConcurrent(t *testing.T) {
	const phone = "13800138000"
	var forged report.Report
	if err := json.Unmarshal([]byte(`{"version":"test","warnings":["告警 `+phone+`"],"findings":[{"fingerprint":"fp","rule_id":"cn_mobile","type":"手机号","value":"`+phone+`","count":1,"locations":[{"context":"ctx `+phone+`"}]}]}`), &forged); err != nil {
		t.Fatal(err)
	}
	for format, out := range renderAllRaw(t, &forged) {
		if !strings.Contains(out, phone) {
			t.Errorf("公开 JSON 反序列化构造报告 Render %s 丢失原始值", format)
		}
	}

	// 并发渲染互不污染（race 检测）。
	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r := rawFirstReport()
			r.Findings[0].Value = fmt.Sprintf("secret-token-%d", idx)
			var b bytes.Buffer
			if err := report.RenderJSON(&b, r); err != nil {
				errCh <- err
				return
			}
			if !strings.Contains(b.String(), fmt.Sprintf("secret-token-%d", idx)) {
				errCh <- fmt.Errorf("并发任务 %d 输出错误原始值", idx)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}
