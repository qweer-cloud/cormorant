package report

import (
	"strings"
	"testing"

	"cormorant/internal/engine"
)

// TestRound6NonRedactionEscapingHelpers 验证保留的非脱敏辅助函数：
// CSV 公式注入缓解、Markdown 转义、控制字符中和——全部保留原始敏感值字符内容。
func TestRound6NonRedactionEscapingHelpers(t *testing.T) {
	const raw = "13800138000"
	const pw = "RawPass7788"
	rawText := "读取 " + raw + " 失败 password=" + pw

	if got := sanitizeTerminal(rawText); got != rawText {
		t.Fatalf("普通原始文本经 sanitizeTerminal 应原样保留: %q", got)
	}
	ansi := "\x1b[31m" + raw + "\u202e\x07"
	clean := SanitizeDisplay(ansi)
	if !strings.Contains(clean, raw) || strings.Contains(clean, "\x1b") || strings.Contains(clean, "\u202e") {
		t.Fatalf("SanitizeDisplay 应只去控制字符并保留敏感值原文: %q", clean)
	}

	// CSV 公式注入防护：以 = + - @ 开头加单引号前缀，其余字符（含秘密本身）不掩码。
	if got := csvCell("=SUM(A1:A2)"); got != "'=SUM(A1:A2)" {
		t.Errorf("csvCell 公式注入缓解异常: %q", got)
	}
	if got := csvCell("+8613800138000"); got != "'+8613800138000" {
		t.Errorf("csvCell + 前缀处理异常: %q", got)
	}
	if got := csvCell("token=" + pw); got != "token="+pw {
		t.Errorf("csvCell 普通凭据文本不应被修改: %q", got)
	}

	// Markdown 转义保留秘密字符串本身（含字母数字部分），转义结构字符。
	md := escapeMD(`password="` + pw + `"|a<b>` + "`tick`")
	if !strings.Contains(md, pw) || strings.Contains(md, "<b>") {
		t.Errorf("escapeMD 未保留原始秘密或漏转义 HTML: %q", md)
	}
	cs := escapeCodeSpan("rule`" + pw)
	if strings.Contains(cs, "`") && strings.Count(cs, "'") != 1 {
		t.Errorf("escapeCodeSpan 反引号处理异常: %q", cs)
	}

	loc := engine.Location{
		Source: "a.txt", Path: "p", Line: 3, Column: 4,
		ReqMethod: "GET", ReqURL: "https://example.com/?token=" + pw,
	}
	lt := reportLocationText(loc)
	if !strings.Contains(lt, pw) || !strings.Contains(lt, "第3行第4列") {
		t.Errorf("reportLocationText 应保留完整原始 URL 与位置: %q", lt)
	}
}
