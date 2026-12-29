package input

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

// D6 复核：编码名大小写与空格（" GZIP , BR "）按同一链式语义处理。
func TestD6ReviewEncodingCaseAndSpaces(t *testing.T) {
	inner := gzBytes(t, d6Body)
	outer := brBytes(t, string(inner))
	har := harRespBody(" GZIP , BR ", "base64", base64.StdEncoding.EncodeToString(outer))
	chunks, warns, err := ParseHARReaderWarn("t.har", strings.NewReader(har))
	if err != nil {
		t.Fatal(err)
	}
	text, ok := bodyChunk(chunks)
	if !ok || !strings.Contains(text, "S3cr3t!Passw0rd") {
		t.Fatalf("大小写/空格编码名未正确解码: ok=%v text=%q warns=%v", ok, text, warns)
	}
}

// D6 复核：Content-Encoding 头重复出现（gzip 与 br 各一个头）应按链式处理。
func TestD6ReviewMultipleContentEncodingHeaders(t *testing.T) {
	inner := gzBytes(t, d6Body)
	outer := brBytes(t, string(inner))
	har := fmt.Sprintf(`{"log":{"entries":[{"request":{"method":"GET","url":"https://x/"},"response":`+
		`{"status":200,"headers":[{"name":"Content-Encoding","value":"gzip"},{"name":"Content-Encoding","value":"br"}],`+
		`"content":{"encoding":"base64","text":%q}}}]}}`, base64.StdEncoding.EncodeToString(outer))
	chunks, warns, err := ParseHARReaderWarn("t.har", strings.NewReader(har))
	if err != nil {
		t.Fatal(err)
	}
	text, ok := bodyChunk(chunks)
	if !ok || !strings.Contains(text, "S3cr3t!Passw0rd") {
		t.Fatalf("多头 Content-Encoding 未按链式解码: ok=%v text=%q warns=%v", ok, text, warns)
	}
}

// D6 复核：损坏的 Brotli 数据不得当明文扫描，且不得静默丢弃。
// 实测（探针）：brotli 解码器会对随机垃圾"成功"解出二进制垃圾而非报错，
// 因此诊断点在"解码结果为二进制 → 跳过并警告"。
func TestD6ReviewCorruptBrotliBinarySkipped(t *testing.T) {
	bin := []byte{0x00, 0xff, 0x11, 0x22, 0x00, 0x33, 0x00}
	har := harRespBody("br", "base64", base64.StdEncoding.EncodeToString(bin))
	chunks, warns, err := ParseHARReaderWarn("t.har", strings.NewReader(har))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := bodyChunk(chunks); ok {
		t.Fatal("损坏 brotli 二进制不能产生正文片段")
	}
	if !warnHit(warns, "response.body") || !warnHit(warns, "已跳过") {
		t.Fatalf("跳过损坏解码结果必须产生明确警告: %v", warns)
	}
}

// D6 复核：identity 编码等价于无编码，正文直接扫描。
func TestD6ReviewIdentityPassthrough(t *testing.T) {
	har := harRespBody("identity", "", d6Body)
	chunks, _, err := ParseHARReaderWarn("t.har", strings.NewReader(har))
	if err != nil {
		t.Fatal(err)
	}
	text, ok := bodyChunk(chunks)
	if !ok || !strings.Contains(text, "S3cr3t!Passw0rd") {
		t.Fatalf("identity 未透传: ok=%v text=%q", ok, text)
	}
}

// D6 复核：请求体解压结果为二进制时不得送入检测（与响应体一致）。
// 修复前 post_data 缺少 isBinary 检查，压缩二进制经 decodeText 修补后被当文本扫描。
func TestD6ReviewPostDataBinarySkipped(t *testing.T) {
	var en harEntry
	en.Request.Method = "POST"
	en.Request.URL = "https://x/"
	en.Request.Headers = []harNameValue{{Name: "Content-Encoding", Value: "gzip"}}
	en.Request.PostData.Text = string(gzBytes(t, "BIN\x00\x01\x02\x00DATA\x00"))
	chunks, _ := entryChunks("t.har", 0, en)
	for _, c := range chunks {
		if c.Path == "entries[0].request.post_data" {
			t.Fatalf("二进制请求体不应产生扫描片段: %q", c.Text)
		}
	}
}
