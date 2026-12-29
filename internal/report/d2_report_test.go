package report_test

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"cormorant/internal/engine"
	"cormorant/internal/report"
	"cormorant/internal/rule"
)

// TestD2RawFirstReportOutputsShowStoredRawValues 验证：
// 1) 引擎 MinConfidence 过滤仍控制哪些 Finding 进入报告（Finding 数量与规则归属不变）；
// 2) 报告层不再对 Finding.Value 或 Locations.Context 做二次掩码——原样输出传入内容。
func TestD2RawFirstReportOutputsShowStoredRawValues(t *testing.T) {
	text := `password = "S3cr3t!Passw0rd" contact admin@corp-mail.cn`

	base := engine.Options{ContextWidth: 110}
	eng := newTestEngine(rule.All(), base)
	col := newTestCollector(base)
	eng.ScanText(col, "test", text)
	var credConf, mailConf int
	for _, f := range col.Findings() {
		switch f.RuleID {
		case "hardcoded_cred":
			credConf = f.Confidence
		case "email":
			mailConf = f.Confidence
		}
	}
	if credConf == 0 || mailConf == 0 || mailConf <= credConf {
		t.Fatalf("前置条件失败: cred=%d mail=%d", credConf, mailConf)
	}

	opt := engine.Options{ContextWidth: 110, MinConfidence: credConf + 1}
	eng = newTestEngine(rule.All(), opt)
	col = newTestCollector(opt)
	eng.ScanText(col, "test", text)
	fs := col.Findings()
	for _, f := range fs {
		if f.RuleID == "hardcoded_cred" {
			t.Fatal("凭据仍应被 MinConfidence 从 Finding 结果集中过滤")
		}
	}
	if len(fs) == 0 {
		t.Fatal("邮箱应被检出")
	}

	rep := &report.Report{
		Version:  "test",
		Findings: fs,
		Stats:    report.Stats{Sources: 1, Chunks: 1, RawHits: 1, Findings: len(fs)},
	}

	// 所有格式都包含原始邮箱 Value。
	renderers := map[string]func(io.Writer, *report.Report) error{
		"text":  func(w io.Writer, r *report.Report) error { report.RenderText(w, r); return nil },
		"json":  report.RenderJSON,
		"md":    report.RenderMarkdown,
		"table": func(w io.Writer, r *report.Report) error { report.RenderTable(w, r); return nil },
		"html":  report.RenderHTML,
	}
	for name, render := range renderers {
		var buf bytes.Buffer
		if err := render(&buf, rep); err != nil {
			t.Fatalf("%s 渲染失败: %v", name, err)
		}
		if !strings.Contains(buf.String(), "admin@corp-mail.cn") {
			t.Errorf("输出 %s 未包含原始邮箱 Finding 值", name)
		}
	}
	// 渲染上下文的格式（json/md/text/html）原样输出完整原始上下文（含行内原始密码文本）。
	for _, name := range []string{"json", "md", "text", "html"} {
		var buf bytes.Buffer
		if err := renderers[name](&buf, rep); err != nil {
			t.Fatalf("%s 渲染失败: %v", name, err)
		}
		if !strings.Contains(buf.String(), "S3cr3t!Passw0rd") {
			t.Errorf("Raw-First 输出 %s 应包含完整原始上下文", name)
		}
	}
}
