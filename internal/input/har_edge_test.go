package input

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func chunksByPath(chunks []Chunk) map[string]Chunk {
	out := make(map[string]Chunk, len(chunks))
	for _, c := range chunks {
		out[c.Path] = c
	}
	return out
}

// TestHARStatusStringBadSiblingAndMissingMIME 非标准 status 字符串（数字字符串）
// 应按单条 entry 容错解析；错误类型/非法状态码只跳过坏 entry（警告），不使整个
// HAR 降级为纯文本；缺失 MIME 保持空值不伪造。
func TestHARStatusStringBadSiblingAndMissingMIME(t *testing.T) {
	raw := `{"log":{"version":"1.2","entries":[` +
		`{"request":{"method":"GET","url":"https://a.test/x"},"response":{"status":"201","content":{"text":"phone 13912345678"}}},` +
		`{"request":{"url":123}},` +
		`{"request":{"method":"GET","url":"https://b.test/y"},"response":{"status":"oops","content":{"mimeType":"text/plain","text":"bad"}}},` +
		`{"request":{"method":"POST","url":"https://c.test/z"},"response":{"status":404,"content":{"mimeType":"text/plain","text":"phone 13912345679"}}}` +
		`]}}`
	chunks, warns, err := ParseHARReaderWarnContext(context.Background(), "edge.har", strings.NewReader(raw))
	if err != nil {
		t.Fatalf("有效 entry 存在时不应整体失败: %v", err)
	}
	byPath := chunksByPath(chunks)
	c0, ok := byPath["entries[0].response.body"]
	if !ok || c0.HTTP == nil || c0.HTTP.RespStatus != 201 || c0.HTTP.ReqMethod != "GET" ||
		c0.HTTP.ReqURL != "https://a.test/x" || c0.HTTP.MimeType != "" || c0.HTTP.Part != PartRespBody {
		t.Fatalf("status 字符串解析/缺省 MIME 异常: %+v", c0.HTTP)
	}
	if _, ok := byPath["entries[1].response.body"]; ok {
		t.Error("类型损坏 entry 不应产生 chunk")
	}
	if _, ok := byPath["entries[2].response.body"]; ok {
		t.Error("非法状态码 entry 不应产生 chunk")
	}
	c3, ok := byPath["entries[3].response.body"]
	if !ok || c3.HTTP == nil || c3.HTTP.RespStatus != 404 || c3.HTTP.ReqMethod != "POST" ||
		c3.HTTP.ReqURL != "https://c.test/z" || c3.HTTP.MimeType != "text/plain" {
		t.Fatalf("后续有效 entry 丢失或语义错误: %+v", c3.HTTP)
	}
	joined := strings.Join(warns, "\n")
	if !strings.Contains(joined, "entries[1]") || !strings.Contains(joined, "entries[2]") {
		t.Errorf("坏 entry 应有明确警告: %v", warns)
	}

	// 经 ParseSource 自动识别仍保持 HAR 结构与 HTTP 语义，不降级纯文本。
	chunks2, err := ParseSource("edge.har", []byte(raw))
	if err != nil {
		t.Fatalf("ParseSource: %v", err)
	}
	byPath2 := chunksByPath(chunks2)
	if c := byPath2["entries[0].response.body"]; c.HTTP == nil || c.HTTP.Part != PartRespBody {
		t.Fatalf("ParseSource 降级为纯文本或丢失 HTTP 语义: %+v", chunks2)
	}
}

// TestHARBOMAndLargePreambleDetected UTF-8 BOM 与超过 4KiB 的前置字段
// 不得导致 HAR 被误判为普通文本而丢失 HTTP 语义。
func TestHARBOMAndLargePreambleDetected(t *testing.T) {
	large := strings.Repeat("A", 8192)
	raw := `{"log":{"version":"1.2","comment":"` + large + `","entries":[` +
		`{"request":{"method":"PUT","url":"https://bom.test/u?token=BOMSECRET"},"response":{"status":202,"content":{"mimeType":"application/json","text":"{\"phone\":\"13912345678\"}"}}}` +
		`]}}`
	data := append([]byte{0xEF, 0xBB, 0xBF}, []byte(raw)...)
	chunks, err := ParseSource("bom-preamble.har", data)
	if err != nil {
		t.Fatalf("ParseSource: %v", err)
	}
	byPath := chunksByPath(chunks)
	c, ok := byPath["entries[0].response.body"]
	if !ok || c.HTTP == nil || c.HTTP.Part != PartRespBody || c.HTTP.RespStatus != 202 ||
		c.HTTP.ReqMethod != "PUT" || c.HTTP.ReqURL != "https://bom.test/u?token=BOMSECRET" ||
		c.HTTP.MimeType != "application/json" {
		t.Fatalf("BOM+大前置字段 HAR 语义丢失: %+v chunks=%v", c.HTTP, chunks)
	}

	// 文件加载路径同样必须识别（流式检测窗口覆盖大前置字段）。
	dir := t.TempDir()
	fp := filepath.Join(dir, "bom-preamble.har")
	if err := os.WriteFile(fp, data, 0o600); err != nil {
		t.Fatal(err)
	}
	srcs, err := LoadPathSourcesBudget(context.Background(), fp, nil)
	if err != nil || len(srcs) != 1 || len(srcs[0].Chunks) == 0 {
		t.Fatalf("LoadPathSourcesBudget: srcs=%v err=%v", srcs, err)
	}
	foundHAR := false
	for _, ch := range srcs[0].Chunks {
		if ch.Path == "entries[0].response.body" && ch.HTTP != nil && ch.HTTP.Part == PartRespBody {
			foundHAR = true
		}
	}
	if !foundHAR {
		t.Fatalf("文件加载路径丢失 HAR HTTP 语义: %+v", srcs[0].Chunks)
	}
}

// TestHARAllEntriesCorruptExplicitError 所有 entry 为空/损坏时不得静默退化为
// 纯文本扫描：必须返回可解释的 HAR 解析错误。
func TestHARAllEntriesCorruptExplicitError(t *testing.T) {
	data := []byte(`{"log":{"entries":[123,null,{"request":{"url":123}}]}}`)
	if chunks, err := ParseSource("all-bad.har", data); err == nil || len(chunks) != 0 {
		t.Fatalf("应明确返回解析错误且不产生纯文本 chunk: chunks=%d err=%v", len(chunks), err)
	} else if !strings.Contains(err.Error(), "HAR") {
		t.Fatalf("错误信息应可解释为 HAR 解析失败: %v", err)
	}
	if chunks, err := ParseSourceBudget(context.Background(), "all-bad.har", data, nil); err == nil || len(chunks) != 0 {
		t.Fatalf("ParseSourceBudget 应明确失败: chunks=%d err=%v", len(chunks), err)
	}
	path := filepath.Join(t.TempDir(), "all-bad.har")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if srcs, err := LoadPathSourcesBudget(context.Background(), path, nil); err == nil || len(srcs) != 0 {
		t.Fatalf("文件加载应明确失败而非纯文本降级: srcs=%v err=%v", srcs, err)
	} else if !strings.Contains(err.Error(), "HAR") {
		t.Fatalf("文件加载错误不可解释: %v", err)
	}
}

// TestHARPartialCorruptSyntaxKeepsGoodEntries 语法/类型损坏的兄弟 entry 不影响有效条目。
func TestHARPartialCorruptSyntaxKeepsGoodEntries(t *testing.T) {
	raw := `{"log":{"entries":[` +
		`{"request":{"method":"GET","url":"https://ok.test/a"},"response":{"status":200,"content":{"mimeType":"text/plain","text":"ok"}}},` +
		`"not-an-object",` +
		`{"request":{"method":"GET","url":"https://ok.test/b"},"response":{"status":500,"content":{"mimeType":"text/plain","text":"err"}}}` +
		`]}}`
	chunks, err := ParseSource("partial.har", []byte(raw))
	if err != nil {
		t.Fatalf("ParseSource: %v", err)
	}
	byPath := chunksByPath(chunks)
	if c := byPath["entries[0].request.url"]; c.HTTP == nil || c.HTTP.ReqURL != "https://ok.test/a" {
		t.Errorf("entry0 语义错误: %+v", c.HTTP)
	}
	if c := byPath["entries[2].request.url"]; c.HTTP == nil || c.HTTP.ReqURL != "https://ok.test/b" {
		t.Errorf("entry2 索引/语义错误: %+v", c.HTTP)
	}
	if _, ok := byPath["entries[1].request.url"]; ok {
		t.Error("坏 entry1 不应产生 chunk")
	}
}
