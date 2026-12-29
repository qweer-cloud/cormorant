package input

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/text/encoding/simplifiedchinese"
)

// TestHARChunkHTTPMeta 解析阶段应可靠提供 HTTP 事务语义与片段部位：
// 方法/URL/状态取自条目，MIME 取对应消息体（缺省回退 Content-Type 头），
// 部位由字段位置直接给出；HAR 字段经过 JSON 解码/解压，ByteBase 必须为 nil。
func TestHARChunkHTTPMeta(t *testing.T) {
	body := `{"phone":"13800138005"}`
	har := map[string]any{
		"log": map[string]any{"entries": []any{
			map[string]any{
				"request": map[string]any{
					"method": "POST",
					"url":    "https://api.example.com/login?phone=13800138001",
					"headers": []any{
						map[string]any{"name": "Content-Type", "value": "application/json"},
						map[string]any{"name": "X-Note", "value": "13800138002"},
					},
					"postData": map[string]any{
						"mimeType": "application/json",
						"text":     `{"phone":"13800138003"}`,
					},
				},
				"response": map[string]any{
					"status": 201,
					"headers": []any{
						map[string]any{"name": "Content-Type", "value": "application/json"},
						map[string]any{"name": "X-Trace", "value": "13800138004"},
					},
					"content": map[string]any{
						"mimeType": "application/json",
						"encoding": "base64",
						"text":     base64.StdEncoding.EncodeToString([]byte(body)),
					},
				},
			},
		}},
	}
	data, _ := json.Marshal(har)
	chunks, err := ParseSource("traffic.har", data)
	if err != nil {
		t.Fatalf("ParseSource: %v", err)
	}
	if len(chunks) != 5 {
		t.Fatalf("应生成 5 个片段，实际 %d", len(chunks))
	}
	want := []struct {
		path string
		part string
		mime string
	}{
		// request.url 片段带响应 MIME，使合成端点证据 HTTP 字段齐全。
		{"entries[0].request.url", PartReqURL, "application/json"},
		{"entries[0].request.headers", PartReqHeaders, "application/json"},
		{"entries[0].request.post_data", PartReqBody, "application/json"},
		{"entries[0].response.headers", PartRespHeaders, "application/json"},
		{"entries[0].response.body", PartRespBody, "application/json"},
	}
	for i, w := range want {
		ch := chunks[i]
		if ch.Path != w.path {
			t.Errorf("chunk[%d].Path=%q 期望 %q", i, ch.Path, w.path)
		}
		if ch.HTTP == nil {
			t.Fatalf("chunk[%d] 缺少 HTTP 元数据", i)
		}
		h := ch.HTTP
		if h.EntryIndex != 0 || h.ReqMethod != "POST" || h.ReqURL != "https://api.example.com/login?phone=13800138001" || h.RespStatus != 201 {
			t.Errorf("chunk[%d] 事务字段错误: %+v", i, h)
		}
		if h.Part != w.part {
			t.Errorf("chunk[%d].Part=%q 期望 %q", i, h.Part, w.part)
		}
		if h.MimeType != w.mime {
			t.Errorf("chunk[%d].MimeType=%q 期望 %q", i, h.MimeType, w.mime)
		}
		if ch.ByteBase != nil {
			t.Errorf("chunk[%d] HAR 片段不得声称精确原始字节基址: %v", i, *ch.ByteBase)
		}
	}
	if chunks[4].Text != body {
		t.Errorf("响应体 base64 未解码: %q", chunks[4].Text)
	}
}

// TestPlainInputByteBase 纯文本/文件：仅合法 UTF-8 且无 BOM 时 ByteBase=0（正文偏移
// 即原始输入字节偏移）；BOM 剥离或 GBK 转码后不得伪造精确偏移。
func TestPlainInputByteBase(t *testing.T) {
	plain := []byte("前缀 13800138000 后缀\n")
	chunks, err := ParseSource("plain.txt", plain)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) != 1 || chunks[0].HTTP != nil {
		t.Fatalf("纯文本不应有 HTTP 元数据: %+v", chunks)
	}
	if chunks[0].ByteBase == nil || *chunks[0].ByteBase != 0 {
		t.Fatalf("合法 UTF-8 纯文本 ByteBase 应为 0: %+v", chunks[0].ByteBase)
	}

	bom := append([]byte{0xEF, 0xBB, 0xBF}, plain...)
	chunks, err = ParseSource("bom.txt", bom)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) != 1 || chunks[0].HTTP != nil {
		t.Fatalf("BOM 文本片段异常: %+v", chunks)
	}
	if chunks[0].ByteBase != nil {
		t.Errorf("BOM 剥离后偏移不再与原始文件 1:1，应保持 nil: %v", *chunks[0].ByteBase)
	}

	gbk, err := simplifiedchinese.GBK.NewEncoder().Bytes(plain)
	if err != nil {
		t.Fatal(err)
	}
	chunks, err = ParseSource("gbk.txt", gbk)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) != 1 || !strings.Contains(chunks[0].Text, "13800138000") {
		t.Fatalf("GBK 文本解码异常: %+v", chunks)
	}
	if chunks[0].ByteBase != nil {
		t.Errorf("转码后偏移不再与原始字节 1:1，应保持 nil: %v", *chunks[0].ByteBase)
	}
}

// TestHARMimeFallbackFromHeader 响应 content.mimeType 缺失时从 Content-Type 头取得；
// 请求体缺 mimeType 时回退请求头 Content-Type；两者都没有时保持空值（不伪造）。
func TestHARMimeFallbackFromHeader(t *testing.T) {
	har := map[string]any{
		"log": map[string]any{"entries": []any{
			map[string]any{
				"request": map[string]any{
					"method":  "POST",
					"url":     "https://x.example.com/u",
					"headers": []any{map[string]any{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}},
					"postData": map[string]any{
						"text": "a=13800138001",
					},
				},
				"response": map[string]any{
					"status": 404,
					"headers": []any{
						map[string]any{"name": "Content-Type", "value": "text/html; charset=utf-8"},
					},
					"content": map[string]any{"text": "<p>13800138002</p>"},
				},
			},
			map[string]any{
				"request":  map[string]any{"method": "GET", "url": "https://x.example.com/no-mime"},
				"response": map[string]any{"status": 204, "content": map[string]any{"text": "13800138003"}},
			},
		}},
	}
	data, _ := json.Marshal(har)
	chunks, err := ParseSource("mime.har", data)
	if err != nil {
		t.Fatal(err)
	}
	for _, ch := range chunks {
		switch ch.Path {
		case "entries[0].request.post_data":
			if ch.HTTP == nil || ch.HTTP.MimeType != "application/x-www-form-urlencoded" || ch.HTTP.Part != PartReqBody {
				t.Errorf("请求体 MIME 回退错误: %+v", ch.HTTP)
			}
		case "entries[0].response.body":
			if ch.HTTP == nil || ch.HTTP.MimeType != "text/html; charset=utf-8" || ch.HTTP.RespStatus != 404 || ch.HTTP.Part != PartRespBody {
				t.Errorf("响应体 MIME 回退错误: %+v", ch.HTTP)
			}
		case "entries[1].response.body":
			if ch.HTTP == nil || ch.HTTP.MimeType != "" || ch.HTTP.RespStatus != 204 {
				t.Errorf("无 MIME 时应保持空值: %+v", ch.HTTP)
			}
		case "entries[1].request.url":
			if ch.HTTP == nil || ch.HTTP.Part != PartReqURL || ch.HTTP.RespStatus != 204 {
				t.Errorf("请求 URL 部位/状态错误: %+v", ch.HTTP)
			}
		}
	}
}
