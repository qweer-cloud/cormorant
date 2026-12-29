package report_test

import (
	"bytes"
	"strings"
	"testing"

	"cormorant/internal/engine"
	"cormorant/internal/report"
)

// FuzzRenderHTML 任意不可信字段渲染：不 panic；数据区无未转义 HTML 字符与
// 脚本闭合序列；页面保留 CSP 与展示层中和；无 href/src 属性。
func FuzzRenderHTML(f *testing.F) {
	f.Add("13912345678")
	f.Add(`</script><script>alert(1)</script>`)
	f.Add("\u202e\u2066bidi\x1b[31m")
	f.Add(`"><img src=x onerror=alert(1)>`)
	f.Add("")

	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 1024 {
			s = s[:1024]
		}
		loc := engine.Location{
			Source:   s,
			Path:     s,
			JSONPath: s,
			Line:     1,
			Column:   1,
			Context:  s,
		}
		rep := &report.Report{
			Version:     s,
			GeneratedAt: s,
			Stats: report.Stats{
				Sources: 1, Chunks: 1, RawHits: 1, Findings: 1,
				ByType: map[string]int{s: 1},
			},
			Findings: []*engine.Finding{{
				Fingerprint: s,
				RuleID:      s,
				Type:        s,
				Tier:        s,
				Description: s,
				Value:       s,
				Normalized:  s,
				Confidence:  1,
				Count:       1,
				Locations:   []engine.Location{loc},
				Meta:        map[string]string{s: s},
			}},
		}
		var buf bytes.Buffer
		if err := report.RenderHTML(&buf, rep); err != nil {
			t.Fatalf("RenderHTML: %v", err)
		}
		page := buf.String()
		inner := secDataScriptInner(t, page)
		if strings.ContainsAny(inner, "<>&") {
			t.Fatalf("数据区含未转义 HTML 字符")
		}
		for _, want := range []string{"Content-Security-Policy", "UNSAFE_DISPLAY_RE", "Object.create(null)", "textContent"} {
			if !strings.Contains(page, want) {
				t.Fatalf("报告缺少 %q", want)
			}
		}
		shell := strings.Replace(page, inner, "", 1)
		for _, bad := range []string{`href="`, `src="`, "javascript:", "innerHTML", "srcdoc", "eval(", "<img", "<link", "<iframe", "<script src"} {
			if strings.Contains(shell, bad) {
				t.Fatalf("页面壳出现危险模式 %q", bad)
			}
		}
		if n := strings.Count(strings.ToLower(shell), "<script"); n != 2 {
			t.Fatalf("页面壳应仅有两个内联 script 标签，实际 %d", n)
		}
		// title 内容必须完全转义，不能闭合 title 或注入标签。
		ti := strings.Index(shell, "<title>")
		te := strings.Index(shell, "</title>")
		if ti < 0 || te < ti {
			t.Fatalf("title 标签结构异常")
		}
		if title := shell[ti+len("<title>") : te]; strings.ContainsAny(title, "<>\"'") {
			t.Fatalf("title 含未转义字符: %q", title)
		}
	})
}

// FuzzSanitizeTerminal 任意输入经展示层中和后不含 C0/C1、双向控制符、行/段
// 分隔符与零宽/BOM 字符（\n/\t 除外）。
func FuzzSanitizeTerminal(f *testing.F) {
	f.Add("plain text")
	f.Add("\x1b]0;title\x07\u202e\u2066")
	f.Add("a\u0000b\r\n\tc")
	f.Add("正常中文 13912345678")

	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 4096 {
			s = s[:4096]
		}
		out := report.SanitizeDisplay(s)
		for _, r := range out {
			if r == '\n' || r == '\t' {
				continue
			}
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
				t.Fatalf("输出含控制字符 U+%04X", r)
			}
			switch r {
			case 0x00AD, 0x061C, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F,
				0x2028, 0x2029, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
				0x2060, 0x2066, 0x2067, 0x2068, 0x2069, 0xFEFF:
				t.Fatalf("输出含未中和不可见/双向字符 U+%04X", r)
			}
		}
	})
}
