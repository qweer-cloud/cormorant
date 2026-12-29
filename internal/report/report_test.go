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

func buildReport(text string) *report.Report {
	opt := engine.Options{}
	eng := newTestEngine(rule.All(), opt)
	col := newTestCollector(opt)
	eng.ScanText(col, "demo.json", text)
	fs := col.Findings()
	byType := map[string]int{}
	for _, f := range fs {
		byType[f.Type]++
	}
	return &report.Report{
		Version:     "test",
		GeneratedAt: "2026-12-22T00:00:00+08:00",
		Stats: report.Stats{
			Sources:  len(col.SourceList),
			Chunks:   col.Chunks,
			RawHits:  col.RawHits,
			Findings: len(fs),
			ByType:   byType,
		},
		Findings: fs,
	}
}

func TestRenderMarkdown(t *testing.T) {
	rep := buildReport(`{"data":{"user":{"phone":"13912345678","password":"S3cr3t!Passw0rd"}}}`)
	var buf bytes.Buffer
	if err := report.RenderMarkdown(&buf, rep); err != nil {
		t.Fatal(err)
	}
	md := buf.String()
	for _, want := range []string{
		"# Cormorant 敏感信息扫描报告",
		"## 类型汇总",
		"## 明细",
		"## 出处",
		"`cn_mobile`",
		"$.data.user.phone",
		`13912345678`,
	} {
		if !strings.Contains(md, want) {
			t.Errorf("Markdown 缺少 %q\n%s", want, md)
		}
	}
	if strings.Contains(md, "139****5678") || !strings.Contains(md, "S3cr3t!Passw0rd") {
		t.Errorf("Markdown Raw-First 应包含完整原始手机号与密码、不含掩码:\n%s", md)
	}
}

func TestRenderTable(t *testing.T) {
	rep := buildReport(`{"data":{"list":[{"phone":"13912345678"}]}}`)
	var buf bytes.Buffer
	report.RenderTable(&buf, rep)
	out := buf.String()
	for _, want := range []string{"表格视图", "首个出处", "cn_mobile", "13912345678", "$.data.list[0].phone"} {
		if !strings.Contains(out, want) {
			t.Errorf("表格缺少 %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "139****5678") {
		t.Errorf("表格 Raw-First 不应包含掩码:\n%s", out)
	}
	// 一行一条：手机号所在行应同时包含规则与值
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "13912345678") && !strings.Contains(line, "cn_mobile") {
			t.Errorf("手机号行应包含规则 ID: %q", line)
		}
	}
}

func TestRenderTableEmpty(t *testing.T) {
	rep := buildReport("今天天气不错")
	var buf bytes.Buffer
	report.RenderTable(&buf, rep)
	if !strings.Contains(buf.String(), "未发现敏感信息") {
		t.Errorf("空结果应提示未发现:\n%s", buf.String())
	}
}

func TestRenderHTML(t *testing.T) {
	rep := buildReport(`{"data":{"user":{"phone":"13912345678"}}}`)
	var buf bytes.Buffer
	if err := report.RenderHTML(&buf, rep); err != nil {
		t.Fatal(err)
	}
	page := buf.String()
	for _, want := range []string{
		"<!DOCTYPE html>",
		`<meta charset="utf-8">`,
		`id="report-data"`,
		"13912345678",
		"cn_mobile",
		"$.data.user.phone",
		"<title>Cormorant vtest 扫描报告</title>",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("HTML 缺少 %q", want)
		}
	}
	if strings.Contains(page, "139****5678") {
		t.Errorf("HTML Raw-First 不应包含掩码值")
	}
	if strings.Contains(page, "http://") || strings.Contains(page, "https://") {
		t.Errorf("HTML 报告应为纯离线页面，不应引用外部资源")
	}
}

func TestRenderHTMLEscapesScriptBreakout(t *testing.T) {
	// 响应上下文里带 </script> 时不能把内嵌 JSON 提前截断
	rep := &report.Report{
		Version: "test", GeneratedAt: "now",
		Stats: report.Stats{Sources: 1, Chunks: 1, RawHits: 1, Findings: 1},
		Findings: []*engine.Finding{{
			Fingerprint: "abcd1234", RuleID: "cn_mobile", Type: "手机号", Tier: "A",
			Value: "139****5678", Confidence: 90, Count: 1,
			Locations: []engine.Location{{
				Source: "resp.json", Path: "entries[0].response.body",
				Context: `payload </script><script>alert(1)</script> end`,
			}},
		}},
	}
	var buf bytes.Buffer
	if err := report.RenderHTML(&buf, rep); err != nil {
		t.Fatal(err)
	}
	page := buf.String()
	if strings.Contains(page, "</script><script>alert(1)") {
		t.Errorf("内嵌数据未转义，存在脚本逃逸风险")
	}
	if !strings.Contains(page, `\u003c/script`) {
		t.Errorf("期望 < 被转义为 \\u003c")
	}
}

func TestRenderMarkdownEscapesInjection(t *testing.T) {
	// D4 回归：上下文中的 HTML 标签与 Markdown 链接语法不得原样进入报告。
	text := "phone 13912345678 <script>alert(1)</script> [click](http://evil) `code` *bold*"
	var buf bytes.Buffer
	if err := report.RenderMarkdown(&buf, buildReport(text)); err != nil {
		t.Fatal(err)
	}
	md := buf.String()
	for _, bad := range []string{"<script>", "[click](http://evil)", "*bold*"} {
		if strings.Contains(md, bad) {
			t.Errorf("Markdown 不应原样输出 %q:\n%s", bad, md)
		}
	}
	for _, want := range []string{"&lt;script&gt;", `\[click\]`, "\\`code\\`", `\*bold\*`} {
		if !strings.Contains(md, want) {
			t.Errorf("Markdown 应包含转义后的 %q:\n%s", want, md)
		}
	}
}

func TestTerminalOutputSanitizesANSI(t *testing.T) {
	// D5 回归：恶意响应中的 ANSI 转义序列不得原样写入终端。
	text := "phone 13912345678 \x1b]0;PWNED-TITLE\x07 \x1b[31mRED\x1b[0m"
	rep := buildReport(text)
	for name, render := range map[string]func(io.Writer, *report.Report){
		"text":  func(w io.Writer, r *report.Report) { report.RenderText(w, r) },
		"table": func(w io.Writer, r *report.Report) { report.RenderTable(w, r) },
	} {
		var buf bytes.Buffer
		render(&buf, rep)
		out := buf.String()
		if strings.Contains(out, "\x1b") || strings.Contains(out, "\x07") {
			t.Errorf("%s 输出仍含控制字符: %q", name, out)
		}
		if !strings.Contains(out, "13912345678") {
			t.Errorf("%s 输出应保留原始命中: %q", name, out)
		}
	}
}

func TestRenderMarkdownEscapesPipe(t *testing.T) {
	opt := engine.Options{}
	eng := newTestEngine(rule.All(), opt)
	col := newTestCollector(opt)
	eng.ScanText(col, "x.txt", "value a|b 13912345678")
	rep := &report.Report{
		Version: "test", GeneratedAt: "now",
		Stats:    report.Stats{Sources: 1, Chunks: 1, RawHits: col.RawHits, Findings: len(col.Findings())},
		Findings: col.Findings(),
	}
	var buf bytes.Buffer
	if err := report.RenderMarkdown(&buf, rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `a\|b`) {
		t.Errorf("表格中的 | 应转义:\n%s", buf.String())
	}
}
