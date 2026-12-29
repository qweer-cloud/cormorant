package input

import (
	"strings"
	"testing"
)

// D3 复核：字符串内部的转义引号 \"、花括号/方括号/逗号不得干扰顶层元素切分。
func TestD3ReviewEscapedQuotesAndDelimitersInString(t *testing.T) {
	tricky := `{"request":{"method":"GET","url":"https://a.example.com/x"},"response":{"status":200,` +
		`"content":{"text":"say \"hi\" to {braces} and [brackets] , commas \\"}}}`
	data := harWithEntries(
		validEntry("https://before.example.com/"),
		tricky,
		validEntry("https://after.example.com/"),
	)
	chunks, warns, err := ParseHARReaderWarn("traffic.har", strings.NewReader(data))
	if err != nil {
		t.Fatalf("含转义/括号的合法 entry 不应导致解析失败: %v", err)
	}
	if len(warns) != 0 {
		t.Fatalf("全部 entry 合法时不应有警告: %v", warns)
	}
	for _, p := range []string{
		"entries[0].request.url",
		"entries[1].response.body",
		"entries[2].request.url",
	} {
		if !hasPath(chunks, p) {
			t.Errorf("结构丢失 %s", p)
		}
	}
	// 正文必须原样保留（转义解析正确）。
	for _, c := range chunks {
		if c.Path == "entries[1].response.body" {
			if !strings.Contains(c.Text, `say "hi" to {braces} and [brackets] , commas \`) {
				t.Errorf("字符串内容被破坏: %q", c.Text)
			}
		}
	}
}

// D3 复核：Unicode（含 \u 转义与原始 UTF-8）、换行、反斜杠不影响切分与索引。
func TestD3ReviewUnicodeNewlinesBackslashes(t *testing.T) {
	entry := `{"request":{"method":"GET","url":"https://u.example.com/"},"response":{"status":200,` +
		`"content":{"text":"cn=中文\\path\r\nline2 \u4e2d\u6587 end"}}}`
	data := harWithEntries(
		validEntry("https://b.example.com/"),
		entry,
	)
	chunks, warns, err := ParseHARReaderWarn("traffic.har", strings.NewReader(data))
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if len(warns) != 0 {
		t.Fatalf("不应有警告: %v", warns)
	}
	if !hasPath(chunks, "entries[1].response.body") {
		t.Fatal("entries[1] 结构丢失")
	}
}

// D3 复核：多层嵌套对象/数组（含 postData.params、自定义嵌套字段）正确识别为单个元素。
func TestD3ReviewNestedContainers(t *testing.T) {
	entry := `{"request":{"method":"POST","url":"https://n.example.com/","postData":{"text":"{}",` +
		`"params":[{"name":"a","value":"[1,2,3]"},{"name":"b","value":"{x}"}]}},` +
		`"response":{"status":200,"headers":[{"name":"X-M","value":"{\"k\":[1,{\"z\":2}]}"}],` +
		`"content":{"text":"deep"}},"_extra":{"arr":[1,[2,[3,{"q":"}"}]]]}}`
	data := harWithEntries(entry, validEntry("https://z.example.com/"))
	chunks, warns, err := ParseHARReaderWarn("traffic.har", strings.NewReader(data))
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if len(warns) != 0 {
		t.Fatalf("嵌套合法 entry 不应有警告: %v", warns)
	}
	if !hasPath(chunks, "entries[0].request.url") || !hasPath(chunks, "entries[1].request.url") {
		t.Fatalf("嵌套 entry 结构丢失: %+v", chunks)
	}
}

// D3 复核：null 元素是损坏/类型错误条目，必须警告而不是静默消失，
// 且其后有效 entry 的原始索引不受影响。
func TestD3ReviewNullEntryWarned(t *testing.T) {
	data := harWithEntries("null", validEntry("https://ok.example.com/"))
	chunks, warns, err := ParseHARReaderWarn("traffic.har", strings.NewReader(data))
	if err != nil {
		t.Fatalf("null 元素不应导致整体失败: %v", err)
	}
	if !hasPath(chunks, "entries[1].request.url") {
		t.Fatalf("有效 entry 应位于原始索引 entries[1]: %+v", chunks)
	}
	if len(warns) == 0 || !strings.Contains(strings.Join(warns, "\n"), "entries[0]") {
		t.Fatalf("null 元素必须产生警告（不得静默跳过）: %v", warns)
	}
}

// D3 复核：连续逗号/空元素按原位计数，其后索引不移位。
func TestD3ReviewEmptyElementIndexStable(t *testing.T) {
	data := harWithEntries(validEntry("https://e0.example.com/"), ``, validEntry("https://e2.example.com/"))
	chunks, warns, err := ParseHARReaderWarn("traffic.har", strings.NewReader(data))
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if !hasPath(chunks, "entries[0].request.url") || !hasPath(chunks, "entries[2].request.url") {
		t.Fatalf("索引错位: %+v", chunks)
	}
	if len(warns) == 0 {
		t.Fatal("空元素应有警告")
	}
}
