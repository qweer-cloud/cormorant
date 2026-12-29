package input

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/text/encoding/simplifiedchinese"
)

func TestParseSourceAutoDetectsHAR(t *testing.T) {
	body := "用户手机号 13800138000，密钥 AKIAIOSFODNN7EXAMPLE"
	har := map[string]any{
		"log": map[string]any{
			"entries": []any{
				map[string]any{
					"request": map[string]any{
						"method":  "POST",
						"url":     "https://api.example.org/login",
						"headers": []any{map[string]any{"name": "Cookie", "value": "PHPSESSID=abc123def456ghi789jkl"}},
						"postData": map[string]any{
							"text": `{"password":"S3cr3t!Passw0rd"}`,
						},
					},
					"response": map[string]any{
						"status": 200,
						"headers": []any{
							map[string]any{"name": "Set-Cookie", "value": "JSESSIONID=8F3A2C1B9D0E7F6A5B4C3D2E1F0A9B8C; Path=/"},
						},
						"content": map[string]any{
							"encoding": "base64",
							"text":     base64.StdEncoding.EncodeToString([]byte(body)),
						},
					},
				},
			},
		},
	}
	data, err := json.Marshal(har)
	if err != nil {
		t.Fatal(err)
	}
	chunks, err := ParseSource("traffic.har", data)
	if err != nil {
		t.Fatal(err)
	}
	wantPaths := []string{
		"entries[0].request.url",
		"entries[0].request.headers",
		"entries[0].request.post_data",
		"entries[0].response.headers",
		"entries[0].response.body",
	}
	if len(chunks) != len(wantPaths) {
		t.Fatalf("片段数应为 %d，实际 %d", len(wantPaths), len(chunks))
	}
	for i, p := range wantPaths {
		if chunks[i].Path != p {
			t.Errorf("第 %d 个片段路径应为 %s，实际 %s", i, p, chunks[i].Path)
		}
	}
	if chunks[4].Text != body {
		t.Errorf("base64 响应体未正确解码: %q", chunks[4].Text)
	}
	if !strings.Contains(chunks[2].Text, "S3cr3t!Passw0rd") {
		t.Errorf("post_data 未保留原文: %q", chunks[2].Text)
	}
}

func TestParseSourcePlainText(t *testing.T) {
	chunks, err := ParseSource("a.txt", []byte("hello 13800138000\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) != 1 || chunks[0].Path != "" || chunks[0].Source != "a.txt" {
		t.Fatalf("纯文本应产出单个无 Path 片段: %+v", chunks)
	}
}

func TestParseSourceSkipsBinary(t *testing.T) {
	binary := []byte{0x89, 'P', 'N', 'G', 0x00, 0x01, 0x02, 0x03}
	chunks, err := ParseSource("x.png", binary)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) != 0 {
		t.Fatalf("二进制文件应跳过，实际产出 %d 个片段", len(chunks))
	}
}

func TestGBKTextAndHARResponseDecoded(t *testing.T) {
	src := "内部通知：请联系 13912345678，统一社会信用代码 91350100M000100Y43"
	gbk, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	chunks, err := ParseSource("gbk.txt", gbk)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) != 1 || !strings.Contains(chunks[0].Text, "内部通知") || !strings.Contains(chunks[0].Text, "13912345678") {
		t.Fatalf("GBK 文本应转成 UTF-8: %+v", chunks)
	}

	har := map[string]any{
		"log": map[string]any{"entries": []any{
			map[string]any{
				"request": map[string]any{"method": "GET", "url": "https://gov.test/api"},
				"response": map[string]any{"content": map[string]any{
					"encoding": "base64",
					"text":     base64.StdEncoding.EncodeToString(gbk),
				}},
			},
		}},
	}
	data, _ := json.Marshal(har)
	chunks, err = ParseSource("gbk.har", data)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ch := range chunks {
		if ch.Path == "entries[0].response.body" && strings.Contains(ch.Text, "内部通知") && strings.Contains(ch.Text, "91350100M000100Y43") {
			found = true
		}
	}
	if !found {
		t.Fatalf("HAR base64 GBK 响应体应转成 UTF-8: %+v", chunks)
	}
}

func TestParseHARReaderStreaming(t *testing.T) {
	raw := `{"log":{"version":"1.2","pages":[],"entries":[` +
		`{"request":{"method":"GET","url":"https://a.test/x","headers":[{"name":"Cookie","value":"PHPSESSID=abc123def456ghi789jkl"}]},"response":{"status":200,"content":{"mimeType":"application/json","text":"{\"phone\":\"13912345678\"}"}}},` +
		`"not-an-object",` +
		`{"request":{"method":"POST","url":"https://a.test/login","postData":{"text":"password=hunter2xx"}},"response":{"status":200,"content":{"text":"ok"}}}` +
		`]}}`
	chunks, err := ParseHARReader("stream.har", strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, ch := range chunks {
		seen[ch.Path] = true
	}
	for _, want := range []string{
		"entries[0].request.url",
		"entries[0].request.headers",
		"entries[0].response.body",
		"entries[2].request.url",
		"entries[2].request.post_data",
		"entries[2].response.body",
	} {
		if !seen[want] {
			t.Errorf("缺少片段 %s（实际: %v）", want, seen)
		}
	}
	for _, ch := range chunks {
		if strings.Contains(ch.Path, "entries[1]") {
			t.Errorf("坏 entry 应跳过: %s", ch.Path)
		}
	}
}
