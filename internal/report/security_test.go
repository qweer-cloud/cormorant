package report_test

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"cormorant/internal/engine"
	"cormorant/internal/report"
)

func secFinding(value, raw string) *engine.Finding {
	return &engine.Finding{
		Fingerprint: "fp_0123456789abcdef",
		RuleID:      "cn_mobile",
		Type:        "手机号",
		Tier:        "B",
		Description: "中国大陆手机号",
		Value:       value,
		Normalized:  "norm_should_never_render",
		Confidence:  85,
		Count:       1,
		Locations: []engine.Location{{
			Source:  "sample.har",
			Path:    "entries[0].response.body",
			Line:    1,
			Column:  7,
			Context: "ctx 139****5678",
		}},
	}
}

func secReport(fs ...*engine.Finding) *report.Report {
	return &report.Report{
		Version:     "0.3.0",
		GeneratedAt: "2026-12-23T00:00:00Z",
		Stats: report.Stats{
			Sources: 1, Chunks: 1, RawHits: len(fs), Findings: len(fs),
			ByType: map[string]int{"手机号": len(fs)},
		},
		Findings: fs,
	}
}

var secUnsafeRunes = []rune{
	0x00, 0x07, 0x1b, 0x7f, 0x85, 0x9b,
	0x00ad, 0x061c,
	0x200b, 0x200c, 0x200d, 0x200e, 0x200f,
	0x2028, 0x2029,
	0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
	0x2060, 0x2066, 0x2067, 0x2068, 0x2069,
	0xfeff,
}

// TestSanitizeBidiAndControl 展示层中和：C0/C1、双向控制符、行/段分隔符与
// 零宽/BOM 字符全部替换为空格；\n 与 \t 保留（SEC-5）。
func TestSanitizeBidiAndControl(t *testing.T) {
	var b strings.Builder
	for _, r := range secUnsafeRunes {
		b.WriteString("a")
		b.WriteRune(r)
		b.WriteString("b")
	}
	in := "line1\n" + b.String() + "\tend"
	out := report.SanitizeDisplay(in)

	for _, r := range out {
		if r == '\n' || r == '\t' {
			continue
		}
		for _, bad := range secUnsafeRunes {
			if r == bad {
				t.Fatalf("输出仍含未中和字符 U+%04X", r)
			}
		}
	}
	if !strings.Contains(out, "line1\n") || !strings.HasSuffix(out, "\tend") {
		t.Fatalf("\\n 与 \\t 应保留: %q", out)
	}
	if strings.Contains(out, "ab") {
		t.Fatalf("每个控制符应替换为空格而不是删除: %q", out)
	}
}

// TestTerminalInjectionNeutralized 终端文本/表格输出不含 ANSI、C0/C1 与双向控制符。
func TestTerminalInjectionNeutralized(t *testing.T) {
	f := secFinding("139****5678", "13912345678")
	f.Type = "手机\u202e\u001b]0;pwn\u0007"
	f.Value = "139****5678\u202e"
	f.Locations[0].Context = "ctx\u202e\u001b[31m<script>alert(1)</script>"
	rep := secReport(f)

	for _, tc := range []struct {
		name string
		run  func(*bytes.Buffer) error
	}{
		{"text", func(b *bytes.Buffer) error { report.RenderText(b, rep); return nil }},
		{"table", func(b *bytes.Buffer) error { report.RenderTable(b, rep); return nil }},
	} {
		var buf bytes.Buffer
		if err := tc.run(&buf); err != nil {
			t.Fatal(err)
		}
		out := buf.String()
		for _, bad := range []string{"\u202e", "\x1b", "\x07", "\u2066", "\u2069"} {
			if strings.Contains(out, bad) {
				t.Errorf("%s 输出含未中和内容 %q: %q", tc.name, bad, out)
			}
		}
		if !strings.Contains(out, "139****5678") {
			t.Errorf("%s 输出丢失正常内容", tc.name)
		}
	}
}

// TestRenderMarkdownNeutralizesInjection 标题字段/规则 ID/生成时间等所有字段
// 统一转义，不因字段特殊性注入 Markdown/HTML（SEC-5/SEC-9）。
func TestRenderMarkdownNeutralizesInjection(t *testing.T) {
	f := secFinding("值\u202e<script>", "raw")
	f.Type = "# 注入\u202e<script>alert(1)</script>"
	f.RuleID = "`bad`rule\u202e"
	f.Tier = "B"
	rep := secReport(f)
	rep.Version = "0.3.0\u202e\x1b"
	rep.GeneratedAt = "2026-12-23\u202e<script>"

	var buf bytes.Buffer
	if err := report.RenderMarkdown(&buf, rep); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, bad := range []string{"\u202e", "\x1b", "<script>", "`bad`", "\n## 注入", "\n# 注入"} {
		if strings.Contains(out, bad) {
			t.Errorf("Markdown 输出含未转义片段 %q:\n%s", bad, out)
		}
	}
	if !strings.Contains(out, "&lt;script&gt;") {
		t.Errorf("标题中的脚本标签应转义为实体:\n%s", out)
	}
}

func secDataScriptInner(t *testing.T, page string) string {
	t.Helper()
	i := strings.Index(page, `id="report-data"`)
	if i < 0 {
		t.Fatal("找不到 report-data 脚本")
	}
	start := strings.Index(page[i:], ">")
	if start < 0 {
		t.Fatal("report-data 标签未闭合")
	}
	start += i + 1
	end := strings.Index(page[start:], "</script>")
	if end < 0 {
		t.Fatal("report-data 缺少结束标签")
	}
	return page[start : start+end]
}

// TestHTMLReportInjectionNeutralized HTML 报告注入载荷全部被 JSON 转义/展示层
// 中和，不出现可执行标签、事件属性、javascript: 链接或未转义的数据区结尾（SEC-5/6）。
func TestHTMLReportInjectionNeutralized(t *testing.T) {
	payloads := []string{
		`</script><script>alert(1)</script>`,
		`</SCRIPT><img src=x onerror=alert(1)>`,
		`"><svg onload=alert(1)>`,
		"javascript:alert(1)",
		"\u202e\u2066bidi\u2069",
		"<!-- comment -->",
	}
	for _, p := range payloads {
		f := secFinding(p, p)
		f.Type = p
		f.RuleID = p
		f.Description = p
		f.Meta = map[string]string{p: p, "hint": p}
		f.Locations[0].Source = p
		f.Locations[0].Path = p
		f.Locations[0].JSONPath = p
		f.Locations[0].Context = p
		rep := secReport(f)

		var buf bytes.Buffer
		if err := report.RenderHTML(&buf, rep); err != nil {
			t.Fatal(err)
		}
		page := buf.String()
		inner := secDataScriptInner(t, page)
		if strings.ContainsAny(inner, "<>&") {
			t.Errorf("数据区含未转义 HTML 字符（载荷 %q）:\n%s", p, inner)
		}
		lower := strings.ToLower(page)
		if strings.Contains(lower, "</script><script") {
			t.Errorf("出现脚本逃逸（载荷 %q）", p)
		}
		if strings.Contains(lower, "<img src=x") || strings.Contains(lower, "<svg onload") {
			t.Errorf("出现未转义标签（载荷 %q）", p)
		}
		for _, sink := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "srcdoc"} {
			if strings.Contains(page, sink) {
				t.Errorf("HTML 报告出现危险 sink %q", sink)
			}
		}
		// 页面壳（不含 JSON 数据区）不含链接/资源属性；载荷只能以 JSON 文本存在，
		// 不能进入可执行脚本或标签属性。
		shell := strings.Replace(page, inner, "", 1)
		if strings.Contains(shell, "href=") || strings.Contains(shell, "src=") {
			t.Errorf("HTML 报告壳不应含 href/src 属性（载荷 %q）", p)
		}
		if strings.Contains(strings.ToLower(shell), "javascript:") {
			t.Errorf("可执行脚本区出现 javascript:（载荷 %q）", p)
		}
		for _, neutral := range []string{"UNSAFE_DISPLAY_RE", "function clean(", "textContent"} {
			if !strings.Contains(page, neutral) {
				t.Errorf("HTML 报告缺少展示层中和标记 %q", neutral)
			}
		}
	}
}

// TestHTMLReportHasCSPAndNoExternalResources 报告带 CSP（default-src 'none'、
// 脚本 nonce）、无外链/外部资源、两次渲染 nonce 不同（SEC-6）。
func TestHTMLReportHasCSPAndNoExternalResources(t *testing.T) {
	rep := secReport(secFinding("139****5678", "13912345678"))
	var b1, b2 bytes.Buffer
	if err := report.RenderHTML(&b1, rep); err != nil {
		t.Fatal(err)
	}
	if err := report.RenderHTML(&b2, rep); err != nil {
		t.Fatal(err)
	}
	page := b1.String()
	for _, want := range []string{
		`http-equiv="Content-Security-Policy"`,
		`default-src 'none'`,
		`script-src 'nonce-`,
		`base-uri 'none'`,
		`form-action 'none'`,
		`object-src 'none'`,
		`Object.create(null)`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("HTML 报告缺少 %q", want)
		}
	}
	if strings.Contains(page, "__CSP_NONCE__") {
		t.Error("nonce 占位符未替换")
	}
	re := regexp.MustCompile(`script-src 'nonce-([0-9a-f]{32})'`)
	m1 := re.FindStringSubmatch(page)
	m2 := re.FindStringSubmatch(b2.String())
	if m1 == nil || m2 == nil {
		t.Fatal("CSP nonce 格式不符")
	}
	if m1[1] == m2[1] {
		t.Error("两次渲染应使用不同 nonce")
	}
	if n := strings.Count(page, `nonce="`+m1[1]+`"`); n < 2 {
		t.Errorf("nonce 应绑定到两个 script 标签，实际出现 %d 次", n)
	}
	for _, bad := range []string{"http://", "https://", "<link", "<img", "<iframe", "@import", "url("} {
		if strings.Contains(page, bad) {
			t.Errorf("HTML 报告不应包含外部资源/链接 %q", bad)
		}
	}
}

// TestReportRawFirstNoNormalized 所有导出格式默认输出原始值；Normalized
// 与旧内部字段名不得出现在文本、Markdown、HTML、JSON 中。
func TestReportRawFirstNoNormalized(t *testing.T) {
	const raw = "13912345678"
	const norm = "norm_should_never_render"
	f := secFinding(raw, raw)
	rep := secReport(f)

	check := func(name, out string) {
		t.Helper()
		if !strings.Contains(out, raw) {
			t.Errorf("%s 输出未包含原始值", name)
		}
		if strings.Contains(out, norm) {
			t.Errorf("%s 输出泄露内部 Normalized 字段内容", name)
		}
		if strings.Contains(out, "normalized") || strings.Contains(out, "raw_value") {
			t.Errorf("%s 输出含内部字段名", name)
		}
	}

	var txt, tbl, md, html, js bytes.Buffer
	report.RenderText(&txt, rep)
	report.RenderTable(&tbl, rep)
	if err := report.RenderMarkdown(&md, rep); err != nil {
		t.Fatal(err)
	}
	if err := report.RenderHTML(&html, rep); err != nil {
		t.Fatal(err)
	}
	if err := report.RenderJSON(&js, rep); err != nil {
		t.Fatal(err)
	}
	check("text", txt.String())
	check("table", tbl.String())
	check("md", md.String())
	check("html", html.String())
	check("json", js.String())
}
