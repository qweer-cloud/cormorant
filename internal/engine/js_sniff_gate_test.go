package engine

import "testing"

// TestMayLookLikeJS JS 嗅探前置门必须覆盖 looksLikeJSRe 的全部分支标记
// （任一分支命中必然包含对应字面量），普通填充文本则应被挡下，
// 避免整段跑大 alternation 正则。
func TestMayLookLikeJS(t *testing.T) {
	for _, text := range []string{
		`fetch("/api/x")`,
		`FETCH("/api/x")`,
		`axios.get("/api/x")`,
		`new XMLHttpRequest()`,
		`$.ajax({url:"/api/x"})`,
		`jQuery.post("/api/x")`,
		`$("#id").load("/api/x")`,
		`request("/api/x")`,
		`window.open("/x")`,
		`location.assign("/x")`,
		`document.location = "/x"`,
		`window.location.href = "/x"`,
		`axioſ("/api/x")`, // (?i) 下 s 的 ſ 变体，保守放行
		"前缀普通文本 fetch 后缀",
	} {
		if !mayLookLikeJS(text) {
			t.Errorf("JS 标记文本被前置门误挡: %q", text)
		}
	}
	for _, text := range []string{
		"",
		"这是一段没有任何敏感信息的普通日志内容。联系 13912345678 处理",
		"the quick brown fox jumps over the lazy dog and runs through the forest. ",
		"2026-12-28 INFO worker processed job id=abc123 status=ok",
	} {
		if mayLookLikeJS(text) {
			t.Errorf("普通填充文本不应通过 JS 前置门: %q", text)
		}
	}
}
