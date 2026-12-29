package report_test

import (
	"bytes"
	"encoding/json"
	"html"
	"regexp"
	"strings"
	"testing"

	"cormorant/internal/engine"
	"cormorant/internal/report"
)

func coreExtractReportData(t *testing.T, page string) string {
	t.Helper()
	i := strings.Index(page, `id="report-data"`)
	if i < 0 {
		t.Fatal("HTML 缺少 report-data 脚本标签")
	}
	start := strings.Index(page[i:], ">")
	if start < 0 {
		t.Fatal("report-data 起始标签未闭合")
	}
	start += i + 1
	end := strings.Index(page[start:], "</script>")
	if end < 0 {
		t.Fatal("report-data 缺少 </script> 结束标签")
	}
	return page[start : start+end]
}

var coreNonceRe = regexp.MustCompile(`script-src 'nonce-([0-9a-f]{32})'`)

func coreCheckCSPNonce(t *testing.T, page string) string {
	t.Helper()
	m := coreNonceRe.FindStringSubmatch(page)
	if m == nil {
		t.Fatal("CSP script-src nonce 格式不正确")
	}
	nonce := m[1]
	if n := strings.Count(page, `nonce="`+nonce+`"`); n != 2 {
		t.Fatalf("nonce 应绑定到 2 个 script 标签，实际 %d 次", n)
	}
	return nonce
}

// TestCoreHTMLPlaceholderTokensInDataNotPolluted 原始 Finding 字段含模板占位符 token 本身时，
// 嵌入 JSON 与页面壳均不得被二次替换或注入错位。
func TestCoreHTMLPlaceholderTokensInDataNotPolluted(t *testing.T) {
	tokens := "__CSP_NONCE__ __DATA__ __TITLE__"
	for _, tok := range []string{"__CSP_NONCE__", "__DATA__", "__TITLE__", tokens} {
		t.Run(tok, func(t *testing.T) {
			val := "raw-value " + tok + " </script><script>alert(1)</script> tail"
			ctx := "context " + tok + " end"
			reqURL := "https://example.test/cb?next=" + tok + "&token=secret"
			rep := &report.Report{
				Version: "1.2.3", GeneratedAt: "2026-12-26T00:00:00Z",
				Warnings: []string{"warn " + tok},
				Stats:    report.Stats{Sources: 1, Chunks: 1, RawHits: 1, EffectiveHits: 1, Findings: 1, TotalFindings: 1, VisibleEffectiveHits: 1},
				Findings: []*engine.Finding{{
					Fingerprint: "fp-token", RuleID: "rule_token", Type: "类型" + tok, Tier: "A",
					Value: val, Confidence: 90, Count: 1,
					Locations: []engine.Location{{Source: "src-" + tok, Path: "p", Context: ctx, ReqURL: reqURL}},
				}},
			}
			var buf bytes.Buffer
			if err := report.RenderHTML(&buf, rep); err != nil {
				t.Fatalf("RenderHTML: %v", err)
			}
			page := buf.String()
			nonce := coreCheckCSPNonce(t, page)
			if strings.Contains(page, "__CSP_NONCE__") {
				// 模板壳自身占位符必须替换；数据区内的 __CSP_NONCE__ 字面量则必须保留。
				innerCheck := strings.Replace(page, coreExtractReportData(t, page), "", 1)
				if strings.Contains(innerCheck, "__CSP_NONCE__") {
					t.Errorf("页面壳残留 __CSP_NONCE__")
				}
			}
			inner := coreExtractReportData(t, page)
			if strings.ContainsAny(inner, "<>&") {
				t.Errorf("内嵌 JSON 含未转义 < > &: %s", inner[:min(200, len(inner))])
			}
			var dec report.Report
			if err := json.Unmarshal([]byte(inner), &dec); err != nil {
				t.Fatalf("report-data 不是合法 JSON（占位符替换错位？）: %v\ninner=%s", err, inner)
			}
			if dec.Version != "1.2.3" {
				t.Errorf("Version 被污染: %q", dec.Version)
			}
			if len(dec.Findings) != 1 {
				t.Fatalf("Finding 数量变化: %d", len(dec.Findings))
			}
			f := dec.Findings[0]
			if f.Value != val || f.Type != "类型"+tok {
				t.Errorf("原始 Value/Type 被占位符替换污染:\n got=%q\nwant=%q", f.Value, val)
			}
			if len(f.Locations) != 1 || f.Locations[0].Context != ctx || f.Locations[0].ReqURL != reqURL || f.Locations[0].Source != "src-"+tok {
				t.Errorf("Location 原始字段被占位符替换污染: %+v", f.Locations)
			}
			if len(dec.Warnings) != 1 || dec.Warnings[0] != "warn "+tok {
				t.Errorf("Warnings 被污染: %v", dec.Warnings)
			}
			if nonce == tok {
				t.Fatal("随机 nonce 不应等于占位符字面量")
			}
		})
	}
}

// TestCoreHTMLTitleVersionPlaceholderCollision Version 含 __DATA__/__CSP_NONCE__/__TITLE__
// 时，title 转义文本与 report-data JSON 数据块都必须完整正确。
func TestCoreHTMLTitleVersionPlaceholderCollision(t *testing.T) {
	for _, ver := range []string{
		"0.3.0-__DATA__",
		"__DATA____CSP_NONCE____TITLE__",
		`<img src=x onerror=alert(1)>__DATA__`,
	} {
		rep := &report.Report{
			Version: ver, GeneratedAt: "now",
			Stats:    report.Stats{Findings: 1, TotalFindings: 1},
			Findings: []*engine.Finding{{RuleID: "r", Type: "t", Value: "secret-value", Count: 1}},
		}
		var buf bytes.Buffer
		if err := report.RenderHTML(&buf, rep); err != nil {
			t.Fatal(err)
		}
		page := buf.String()
		nonce := coreCheckCSPNonce(t, page)
		inner := coreExtractReportData(t, page)
		var dec report.Report
		if err := json.Unmarshal([]byte(inner), &dec); err != nil {
			t.Fatalf("Version=%q 时 report-data JSON 损坏: %v", ver, err)
		}
		if dec.Version != ver || len(dec.Findings) != 1 || dec.Findings[0].Value != "secret-value" {
			t.Errorf("Version=%q 时嵌入报告数据不一致: version=%q", ver, dec.Version)
		}
		wantTitle := "<title>" + html.EscapeString("Cormorant v"+ver+" 扫描报告") + "</title>"
		if !strings.Contains(page, wantTitle) {
			t.Errorf("title 文本不正确（nonce 或数据被错误替换进 title）:\nwant %q\ngot 片段 %q", wantTitle, page[strings.Index(page, "<title>"):min(len(page), strings.Index(page, "<title>")+160)])
		}
		_ = nonce
	}
}

// TestCoreHTMLNoExternalResourcesAndScriptCount 注入载荷下 script 标签数量固定、无外部资源。
func TestCoreHTMLNoExternalResourcesAndScriptCount(t *testing.T) {
	rep := &report.Report{
		Version: "test", GeneratedAt: "now",
		Stats: report.Stats{Findings: 1, TotalFindings: 1},
		Findings: []*engine.Finding{{
			RuleID: "r", Type: `<script src="https://evil.test/x.js"></script>`, Tier: "A",
			Value: "</script><script>alert(1)</script><a href='https://evil.test'>x</a>",
			Count: 1, Locations: []engine.Location{{Context: "<script>alert(2)</script>", ReqURL: "https://user:pass@example.test/?a=1"}},
		}},
	}
	var buf bytes.Buffer
	if err := report.RenderHTML(&buf, rep); err != nil {
		t.Fatal(err)
	}
	page := buf.String()
	inner := coreExtractReportData(t, page)
	shell := strings.Replace(page, inner, "", 1)
	if n := strings.Count(strings.ToLower(shell), "<script"); n != 2 {
		t.Fatalf("页面壳 script 标签数应为 2，实际 %d", n)
	}
	for _, bad := range []string{"src=", "href=", "http://", "https://", "<link", "<img", "<iframe"} {
		if strings.Contains(shell, bad) {
			t.Errorf("页面壳包含外部资源/链接模式 %q", bad)
		}
	}
	coreCheckCSPNonce(t, page)
}
