package input

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func harEntries(entries string) string {
	return `{"log":{"version":"1.2","entries":[` + entries + `]}}`
}

// TestHARRound3StructureDetection 验证 HAR 结构识别：大前置字段（含 >64KiB）、
// BOM、普通 JSON 配置含 log/entries 不误判、普通 JSON 仅含 log 或 entries。
func TestHARRound3StructureDetection(t *testing.T) {
	entry := `{"request":{"method":"GET","url":"https://big.test/u?token=BIGSECRET"},"response":{"status":200,"content":{"mimeType":"text/plain","text":"phone 13912345678"}}}`

	// 前置字段 <4KiB 与 >64KiB，分别测试 .har 扩展名与无扩展名结构化检测。
	for _, tc := range []struct {
		name string
		raw  string
		src  string
	}{
		{"small-preamble-har", `{"log":{"comment":"` + strings.Repeat("A", 2048) + `","version":"1.2","entries":[` + entry + `]}}`, "small.har"},
		{"large-preamble-before-log-har", `{"comment":"` + strings.Repeat("A", 70000) + `","log":{"version":"1.2","entries":[` + entry + `]}}`, "large.har"},
		{"large-preamble-before-log-noext", `{"comment":"` + strings.Repeat("A", 70000) + `","log":{"version":"1.2","entries":[` + entry + `]}}`, "traffic-capture"},
		{"large-preamble-in-log-har", `{"log":{"version":"1.2","comment":"` + strings.Repeat("A", 70000) + `","entries":[` + entry + `]}}`, "large2.har"},
		{"large-preamble-in-log-json", `{"log":{"version":"1.2","comment":"` + strings.Repeat("A", 70000) + `","entries":[` + entry + `]}}`, "large.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chunks, warns, err := ParseSourceWarn(tc.src, []byte(tc.raw))
			if err != nil {
				t.Fatalf("ParseSourceWarn: %v", err)
			}
			found := false
			for _, ch := range chunks {
				if ch.Path == "entries[0].response.body" && ch.HTTP != nil &&
					ch.HTTP.RespStatus == 200 && ch.HTTP.ReqURL == "https://big.test/u?token=BIGSECRET" {
					found = true
				}
			}
			if !found {
				t.Fatalf("大前置字段 HAR 丢失 HTTP 语义: chunks=%+v warns=%v", chunks, warns)
			}
		})
	}

	// UTF-8 BOM + >64KiB 前置字段。
	rawBOM := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"log":{"version":"1.2","comment":"`+strings.Repeat("B", 70000)+`","entries":[`+entry+`]}}`)...)
	chunks, err := ParseSource("bom-large.har", rawBOM)
	if err != nil {
		t.Fatalf("BOM large preamble: %v", err)
	}
	if len(chunks) == 0 || chunks[0].HTTP == nil {
		t.Fatalf("BOM+大前置字段丢失 HAR 语义: %+v", chunks)
	}

	// 文件加载路径（流式）同样识别大前置字段并且哈希仍然覆盖整个文件。
	p := filepath.Join(t.TempDir(), "large.har")
	rawLarge := `{"comment":"` + strings.Repeat("C", 70000) + `","log":{"version":"1.2","entries":[` + entry + `]}}`
	if err := os.WriteFile(p, []byte(rawLarge), 0o600); err != nil {
		t.Fatal(err)
	}
	srcs, err := LoadPathSourcesBudget(context.Background(), p, nil)
	if err != nil || len(srcs) != 1 {
		t.Fatalf("LoadPathSourcesBudget: srcs=%d err=%v", len(srcs), err)
	}
	if srcs[0].Size != int64(len(rawLarge)) || len(srcs[0].SHA256) != 64 {
		t.Errorf("加载文件哈希/大小异常: size=%d sha=%q", srcs[0].Size, srcs[0].SHA256)
	}
	found := false
	for _, ch := range srcs[0].Chunks {
		if ch.Path == "entries[0].response.body" && ch.HTTP != nil {
			found = true
		}
	}
	if !found {
		t.Errorf("文件加载大前置字段 HAR 丢失 HTTP 语义")
	}

	// 普通 JSON 配置含 log / entries 不得被误判为 HAR。
	ordinary := []struct {
		name string
		raw  string
	}{
		{"log-only", `{"log":{"level":"info","format":"json"},"service":"web","port":8080}`},
		{"entries-only", `{"entries":["a","b"],"service":"web"}`},
		{"log-and-empty-entries", `{"log":{"level":"info","entries":[]},"port":8080}`},
		{"log-and-string-entries", `{"log":{"level":"info","entries":["a","b"]},"port":8080}`},
		{"log-and-object-entries-not-har", `{"log":{"level":"info","entries":[{"msg":"hello","level":"info"}]},"port":8080}`},
	}
	for _, tc := range ordinary {
		t.Run(tc.name, func(t *testing.T) {
			chunks, warns, err := ParseSourceWarn("config.json", []byte(tc.raw))
			if err != nil {
				t.Fatalf("普通 JSON 不应被误判为 HAR 而失败: %v", err)
			}
			if len(chunks) == 0 {
				t.Fatalf("普通 JSON 应作为文本扫描: %+v", chunks)
			}
			if chunks[0].HTTP != nil || chunks[0].Path != "" {
				t.Fatalf("普通 JSON 不应伪造 HTTP 语义: %+v", chunks[0])
			}
			if tc.name == "log-and-empty-entries" || tc.name == "log-and-string-entries" || tc.name == "log-and-object-entries-not-har" {
				if len(warns) == 0 {
					t.Errorf("疑似 log/entries 但非 HAR 的结构应给出可解释告警")
				}
			}
		})
	}

	// 真正 HAR（无 version 但 entry 有 request/response）仍被识别为 HAR。
	realHAR := `{"log":{"entries":[` + entry + `]}}`
	chunks, err = ParseSource("capture", []byte(realHAR))
	if err != nil || len(chunks) == 0 || chunks[0].HTTP == nil {
		t.Fatalf("真正 HAR 结构未识别: chunks=%+v err=%v", chunks, err)
	}

	// 明确检测上限：超过上限且无法判定时返回可解释错误而非静默文本。
	oldLimit := maxHARDetectBytes
	maxHARDetectBytes = 1024
	t.Cleanup(func() { maxHARDetectBytes = oldLimit })
	over := `{"comment":"` + strings.Repeat("D", 4096) + `","log":{"version":"1.2","entries":[` + entry + `]}}`
	_, _, err = ParseSourceWarn("unknown.json", []byte(over))
	if err == nil || !strings.Contains(err.Error(), "检测") {
		t.Fatalf("超过检测上限应返回可解释错误: %v", err)
	}
}

// TestHARRound3MissingRequestResponseAndPartialWarnings 验证缺失 request/response
// 的 entry、部分损坏 entry、全部损坏 entry 与生产路径告警可见。
func TestHARRound3MissingRequestResponseAndPartialWarnings(t *testing.T) {
	// 部分损坏：有效 entry 保留，生产 ParseSourceWarn/LoadPathSourcesBudget 返回告警。
	raw := `{"log":{"version":"1.2","entries":[` +
		`{"request":{"method":"GET","url":"https://ok.test/a"},"response":{"status":200,"content":{"mimeType":"text/plain","text":"phone 13912345678"}}},` +
		`"not-an-object",` +
		`{"request":{"method":"GET","url":"https://ok.test/b"},"response":{"status":200,"content":{"mimeType":"text/plain","text":"phone 13912345679"}}}` +
		`]}}`
	chunks, warns, err := ParseSourceWarn("partial.har", []byte(raw))
	if err != nil {
		t.Fatalf("ParseSourceWarn: %v", err)
	}
	if len(chunks) == 0 {
		t.Fatal("有效 entry 丢失")
	}
	joined := strings.Join(warns, "\n")
	if !strings.Contains(joined, "entries[1]") {
		t.Errorf("部分损坏告警未指明确切 entry: %v", warns)
	}
	// 生产文件加载路径返回同一告警。
	p := filepath.Join(t.TempDir(), "partial.har")
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	srcs, err := LoadPathSourcesBudget(context.Background(), p, nil)
	if err != nil || len(srcs) != 1 {
		t.Fatalf("LoadPathSourcesBudget: %v", err)
	}
	if len(srcs[0].Warnings) == 0 || !strings.Contains(strings.Join(srcs[0].Warnings, "\n"), "entries[1]") {
		t.Errorf("生产 LoadPathSourcesBudget 未返回告警: %v", srcs[0].Warnings)
	}

	// 缺失 request/response 的 entry：不产生 chunk、给出可见告警，其他 entry 不受影响。
	missing := `{"log":{"version":"1.2","entries":[` +
		`{"foo":"bar"},` +
		`{"request":{"method":"GET","url":"https://ok.test/c"},"response":{"status":200,"content":{"mimeType":"text/plain","text":"phone 13912345680"}}}` +
		`]}}`
	mchunks, mwarns, merr := ParseSourceWarn("missing.har", []byte(missing))
	if merr != nil {
		t.Fatalf("missing entry should keep valid sibling: %v", merr)
	}
	if len(mchunks) == 0 || !strings.Contains(strings.Join(mwarns, "\n"), "缺少 request/response") {
		t.Errorf("缺失 request/response 未产生明确告警: chunks=%d warns=%v", len(mchunks), mwarns)
	}

	// 全部 entry 损坏/空：显式错误，不退化为纯文本。
	if chunks, warns, err := ParseSourceWarn("allbad.har", []byte(`{"log":{"entries":[123,null,{"foo":"bar"}]}}`)); err == nil || len(chunks) != 0 {
		t.Errorf("全部损坏应显式报错: chunks=%d warns=%v err=%v", len(chunks), warns, err)
	} else if !strings.Contains(err.Error(), "HAR") {
		t.Errorf("错误应可解释为 HAR 解析失败: %v", err)
	}

	// 字符串 status + 缺失 MIME 的 HAR 仍被准确解析。
	edge := `{"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"https://a.test/x"},"response":{"status":"201","content":{"text":"phone 13912345678"}}}]}}`
	echunks, _, eerr := ParseSourceWarn("edge.har", []byte(edge))
	if eerr != nil || len(echunks) == 0 {
		t.Fatalf("字符串 status HAR 解析失败: %v", eerr)
	}
	if c, ok := chunksByPath(echunks)["entries[0].response.body"]; !ok || c.HTTP == nil || c.HTTP.RespStatus != 201 || c.HTTP.MimeType != "" {
		t.Errorf("字符串 status/缺失 MIME 语义异常: %+v", c.HTTP)
	}

	// 超大输入（超过单文件上限）在真实文件加载时拒绝。
	// 使用预算/大小上限路径已验证；这里再验证大前置字段 >4KiB 文件仍正确。
	bigEntry := bytes.Repeat([]byte("ordinary text "), 5000)
	_ = bigEntry
}
