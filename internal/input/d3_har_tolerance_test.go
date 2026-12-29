package input

import (
	"strings"
	"testing"
)

// harWithEntries 把原始 entry 文本拼成 HAR（坏 entry 需要手写字符串，无法 json.Marshal）。
func harWithEntries(entries ...string) string {
	return `{"log":{"version":"1.2","creator":{"name":"test"},"entries":[` + strings.Join(entries, ",") + `]}}`
}

// validEntry 是一条最小合法 entry，响应体里带一个邮箱便于识别。
func validEntry(url string) string {
	return `{"request":{"method":"GET","url":"` + url + `"},"response":{"status":200,` +
		`"content":{"mimeType":"text/html","text":"contact admin@corp-mail.cn"}}}`
}

func hasPath(chunks []Chunk, p string) bool {
	for _, c := range chunks {
		if c.Path == p {
			return true
		}
	}
	return false
}

// D3 复现（审查报告）：entries 中一条 entry 为语法级损坏（裸非法 JSON）时，
// 其余有效 entry 必须保留，且原始索引/来源结构（entries[i]）不得丢失。
func TestD3SyntaxBrokenEntryKeepsOthers(t *testing.T) {
	data := harWithEntries(
		validEntry("https://a.example.com/login"),
		`this is not valid json!!!`,
		validEntry("https://c.example.com/admin"),
	)
	chunks, warns, err := ParseHARReaderWarn("traffic.har", strings.NewReader(data))
	if err != nil {
		t.Fatalf("单条 entry 损坏不应导致整文件解析失败: %v", err)
	}
	if !hasPath(chunks, "entries[0].request.url") {
		t.Fatalf("entries[0] 结构丢失: %+v", chunks)
	}
	if !hasPath(chunks, "entries[2].request.url") {
		t.Fatalf("entries[2] 结构丢失（索引不得因坏 entry 重排）: %+v", chunks)
	}
	if hasPath(chunks, "entries[1].request.url") {
		t.Fatal("坏 entry 不应产生片段")
	}
	if len(warns) == 0 {
		t.Fatal("坏 entry 被跳过必须产生警告，不得静默")
	}
	if !strings.Contains(strings.Join(warns, "\n"), "entries[1]") {
		t.Fatalf("警告应指明被跳过的索引 entries[1]，实际: %v", warns)
	}
}

// D3：类型不匹配的 entry（JSON 合法但字段类型错）跳过，其余保留（回归）。
func TestD3TypeMismatchEntryKeepsOthers(t *testing.T) {
	data := harWithEntries(
		validEntry("https://a.example.com/login"),
		`"not-an-object"`,
		`{"request":42,"response":"x"}`,
		validEntry("https://d.example.com/admin"),
	)
	chunks, warns, err := ParseHARReaderWarn("traffic.har", strings.NewReader(data))
	if err != nil {
		t.Fatalf("类型不匹配 entry 不应导致整文件解析失败: %v", err)
	}
	if !hasPath(chunks, "entries[0].request.url") || !hasPath(chunks, "entries[3].request.url") {
		t.Fatalf("有效 entry 结构丢失: %+v", chunks)
	}
	if len(warns) != 2 {
		t.Fatalf("两条坏 entry 应产生 2 条警告，实际: %v", warns)
	}
}

// D3：语法损坏（裸垃圾标量）+ 类型损坏 + 有效 entry 混合时，只跳过坏的，索引保持原位。
func TestD3MixedCorruptionPreservesIndices(t *testing.T) {
	data := harWithEntries(
		validEntry("https://e0.example.com/"),
		`this is not valid json!!!`,
		validEntry("https://e2.example.com/"),
		`{"request":{"method":"GET","url":123}}`,
		validEntry("https://e4.example.com/"),
	)
	chunks, warns, err := ParseHARReaderWarn("traffic.har", strings.NewReader(data))
	if err != nil {
		t.Fatalf("混合损坏不应导致整文件解析失败: %v", err)
	}
	for _, p := range []string{
		"entries[0].request.url",
		"entries[2].request.url",
		"entries[4].request.url",
	} {
		if !hasPath(chunks, p) {
			t.Errorf("有效 entry 结构丢失 %s", p)
		}
	}
	if hasPath(chunks, "entries[1].request.url") || hasPath(chunks, "entries[3].request.url") {
		t.Fatal("坏 entry 不应产生片段")
	}
	if len(warns) != 2 {
		t.Fatalf("两条坏 entry 应产生 2 条警告，实际: %v", warns)
	}
}

// D3 边界（明确不覆盖）：括号/引号不闭合的损坏会吞掉其后的 entry，
// 但损坏点之前的 entry 必须保留，且整体解析不得报错。
func TestD3UnbalancedCorruptionKeepsPriorEntries(t *testing.T) {
	data := harWithEntries(
		validEntry("https://ok.example.com/"),
		`{"request":{"url":"unbalanced`,
		validEntry("https://after.example.com/"),
	)
	chunks, _, err := ParseHARReaderWarn("traffic.har", strings.NewReader(data))
	if err != nil {
		t.Fatalf("解析不应整体失败: %v", err)
	}
	if !hasPath(chunks, "entries[0].request.url") {
		t.Fatalf("损坏点之前的 entry 必须保留: %+v", chunks)
	}
	if hasPath(chunks, "entries[2].request.url") {
		t.Fatal("边界行为应保持稳定：不闭合损坏吞掉其后 entry（若此断言失败说明恢复能力已增强，请更新本测试与文档边界说明）")
	}
}

// 兼容性：旧接口 ParseHARReader 行为一致（返回片段、不报错）。
func TestD3OldAPICompatible(t *testing.T) {
	data := harWithEntries(
		validEntry("https://a.example.com/login"),
		`this is not valid json!!!`,
		validEntry("https://c.example.com/admin"),
	)
	chunks, err := ParseHARReader("traffic.har", strings.NewReader(data))
	if err != nil {
		t.Fatalf("ParseHARReader 不应报错: %v", err)
	}
	if !hasPath(chunks, "entries[2].request.url") {
		t.Fatal("ParseHARReader 也应保留有效 entry")
	}
}

// D3：经 ParseSource 自动识别的整链路也不降级为纯文本。
func TestD3ParseSourceKeepsHARStructure(t *testing.T) {
	data := harWithEntries(
		validEntry("https://a.example.com/login"),
		`this is not valid json!!!`,
		validEntry("https://c.example.com/admin"),
	)
	chunks, err := ParseSource("traffic.har", []byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if !hasPath(chunks, "entries[2].request.url") {
		t.Fatalf("ParseSource 不应丢失 entries[i] 结构（降级为纯文本）: %+v", chunks)
	}
}
