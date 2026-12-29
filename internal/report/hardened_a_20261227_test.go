package report_test

import (
	"bytes"
	"encoding/csv"
	"errors"
	"strings"
	"testing"

	"cormorant/internal/engine"
	"cormorant/internal/report"
)

type failWriter struct{ n int }

func (w *failWriter) Write(p []byte) (int, error) {
	w.n++
	return 0, errors.New("disk full")
}

func hardenedReport() *report.Report {
	return &report.Report{
		Version: "test", GeneratedAt: "2026-12-27T00:00:00Z",
		Stats: report.Stats{Sources: 1, Chunks: 1, RawHits: 1, EffectiveHits: 1, Findings: 1, TotalFindings: 1, VisibleEffectiveHits: 1, ByType: map[string]int{"硬编码凭据": 1}},
		Findings: []*engine.Finding{{
			Fingerprint: "fp1", RuleID: "hardcoded_cred", Type: "硬编码凭据", Tier: "B", Confidence: 86, Count: 1,
			Value:       "Line1Secret\nLine2Secret & <tag>",
			Description: "描述含 & 符号",
			Meta:        map[string]string{"hint": "meta-value"},
			Locations: []engine.Location{{
				Source: "a.txt", Line: 3, Column: 5,
				Context: "ctx password=Line1Secret &lt;already&gt;",
				ReqURL:  "https://u:p@h.test/x?token=abc",
			}},
		}},
	}
}

// B19: 渲染错误不得吞；Stats.Findings=0 但有明细时不得隐藏明细。
func TestHardenedRenderErrorsAndStatsMismatch(t *testing.T) {
	rep := hardenedReport()
	if err := report.RenderMarkdown(&failWriter{}, rep); err == nil {
		t.Error("Markdown 写失败应返回错误")
	}
	if err := report.RenderText(&failWriter{}, rep); err == nil {
		t.Error("Text 写失败应返回错误")
	}
	if err := report.RenderTable(&failWriter{}, rep); err == nil {
		t.Error("Table 写失败应返回错误")
	}
	rep2 := hardenedReport()
	rep2.Stats.Findings = 0
	for name, render := range map[string]func(*bytes.Buffer) error{
		"md":    func(b *bytes.Buffer) error { return report.RenderMarkdown(b, rep2) },
		"text":  func(b *bytes.Buffer) error { return report.RenderText(b, rep2) },
		"table": func(b *bytes.Buffer) error { return report.RenderTable(b, rep2) },
	} {
		var buf bytes.Buffer
		if err := render(&buf); err != nil {
			t.Fatalf("%s 渲染失败: %v", name, err)
		}
		if strings.Contains(buf.String(), "未发现敏感信息") || !strings.Contains(buf.String(), "Line1Secret") {
			t.Errorf("%s: Stats.Findings=0 隐藏了明细:\n%s", name, buf.String())
		}
	}
}

// B19: sanitizingWriter 跨 bufio 分片的多字节字符不得损坏。
// 构造使中文字符恰好跨 4096 边界的长上下文。
func TestHardenedUTF8SplitAcrossBuffer(t *testing.T) {
	rep := hardenedReport()
	// Text 渲染先写若干行；用超长 Value 填充，使后续中文落在分片边界附近，
	// 多组偏移逐一验证无 U+FFFD。
	for pad := 4000; pad < 4200; pad++ {
		rep.Findings[0].Value = strings.Repeat("a", pad) + "中文秘密值XYZ"
		var buf bytes.Buffer
		if err := report.RenderText(&buf, rep); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), "\uFFFD") || !strings.Contains(buf.String(), "中文秘密值XYZ") {
			t.Fatalf("pad=%d 多字节字符跨分片损坏", pad)
		}
	}
}

// B20: HTML 占位符字面量不被污染（已有单次替换，回归确认）；count=0 不显示 1 处。
func TestHardenedHTMLPlaceholderAndCount(t *testing.T) {
	rep := hardenedReport()
	rep.Findings[0].Value = "__CSP_NONCE__ __DATA__ __TITLE__"
	rep.Findings[0].Count = 0
	var buf bytes.Buffer
	if err := report.RenderHTML(&buf, rep); err != nil {
		t.Fatal(err)
	}
	s := buf.String()
	if !strings.Contains(s, "__CSP_NONCE__ __DATA__ __TITLE__") {
		t.Error("HTML 占位符字面量被污染")
	}
	if strings.Contains(s, "(f.count || 1)") || strings.Contains(s, "f.count || locs.length") {
		t.Error("HTML JS count=0 仍伪造次数")
	}
}

// B21: CSV 含 Context/Description/Meta、保留换行、公式注入含 Unicode 空白/BOM 前缀。
func TestHardenedCSVCompleteness(t *testing.T) {
	rep := hardenedReport()
	var buf bytes.Buffer
	if err := report.RenderCSV(&buf, rep); err != nil {
		t.Fatal(err)
	}
	r := csv.NewReader(strings.NewReader(strings.TrimPrefix(buf.String(), "\ufeff")))
	recs, err := r.ReadAll()
	if err != nil {
		t.Fatalf("CSV 解析失败: %v", err)
	}
	header := recs[0]
	joinedHeader := strings.Join(header, ",")
	for _, want := range []string{"上下文", "描述", "元数据"} {
		if !strings.Contains(joinedHeader, want) {
			t.Errorf("CSV 缺列 %s，表头=%v", want, header)
		}
	}
	row := strings.Join(recs[1], "\x00")
	if !strings.Contains(row, "Line1Secret\nLine2Secret") {
		t.Errorf("CSV 值换行被压平: %q", recs[1])
	}
	if !strings.Contains(row, "ctx password=Line1Secret") {
		t.Errorf("CSV 缺 Context: %q", recs[1])
	}
	if !strings.Contains(row, "描述含") || !strings.Contains(row, "meta-value") {
		t.Errorf("CSV 缺 Description/Meta: %q", recs[1])
	}
	// 公式注入：Unicode 空白 / BOM 前缀后跟 = 应被中和。
	rep2 := hardenedReport()
	rep2.Findings[0].Value = "\u00a0=cmd|' /C calc'!A0"
	buf.Reset()
	if err := report.RenderCSV(&buf, rep2); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "'\u00a0=cmd") && !strings.Contains(buf.String(), "\"'\u00a0=cmd") {
		t.Errorf("CSV Unicode 空白前缀公式未中和:\n%s", buf.String())
	}
}

// B21: Markdown & 必须转义，实体不被解释。
func TestHardenedMarkdownAmpersand(t *testing.T) {
	rep := hardenedReport()
	rep.Findings[0].Value = "a &lt; b & c"
	var buf bytes.Buffer
	if err := report.RenderMarkdown(&buf, rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "&amp;lt;") || !strings.Contains(buf.String(), "&amp; c") {
		t.Errorf("Markdown & 未转义:\n%s", buf.String())
	}
}

// B21: Table 截断必须有可见说明。
func TestHardenedTableTruncationNote(t *testing.T) {
	rep := hardenedReport()
	rep.Findings[0].Value = strings.Repeat("S", 100)
	var buf bytes.Buffer
	if err := report.RenderTable(&buf, rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "截断") {
		t.Errorf("Table 截断无说明:\n%s", buf.String())
	}
}

// B23（report 层纯逻辑）：过滤导出重算统计。
func TestHardenedFilteredReportStats(t *testing.T) {
	base := hardenedReport()
	base.Findings = append(base.Findings, &engine.Finding{
		Fingerprint: "fp2", RuleID: "cn_mobile", Type: "手机号", Tier: "A", Confidence: 90, Count: 3, Value: "13800138000",
	})
	base.Stats.Findings = 2
	base.Stats.TotalFindings = 2
	base.Stats.EffectiveHits = 4
	base.Stats.VisibleEffectiveHits = 4
	base.Stats.ByType = map[string]int{"硬编码凭据": 1, "手机号": 1}
	out := report.FilteredReport(base, base.Findings[:1], "测试过滤")
	if out.Stats.Findings != 1 || len(out.Findings) != 1 {
		t.Fatalf("过滤后 Findings 不一致: %+v", out.Stats)
	}
	if out.Stats.ByType["手机号"] != 0 || out.Stats.ByType["硬编码凭据"] != 1 {
		t.Fatalf("ByType 未重算: %v", out.Stats.ByType)
	}
	if out.Stats.VisibleEffectiveHits != 1 {
		t.Fatalf("VisibleEffectiveHits 未重算: %d", out.Stats.VisibleEffectiveHits)
	}
	if !strings.Contains(strings.Join(out.Warnings, "\n"), "过滤") {
		t.Fatalf("过滤导出应标注: %v", out.Warnings)
	}
	if out.GeneratedAt == base.GeneratedAt && out.GeneratedAt != "" {
		// 允许同秒；仅检查非空由实现保证，此处不硬断言。
	}
}
