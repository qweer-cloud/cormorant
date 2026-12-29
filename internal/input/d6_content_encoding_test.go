package input

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
)

func gzBytes(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	w.Close()
	return buf.Bytes()
}

func zlibBytes(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	w.Close()
	return buf.Bytes()
}

func rawDeflateBytes(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	w.Close()
	return buf.Bytes()
}

func brBytes(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := brotli.NewWriter(&buf)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	w.Close()
	return buf.Bytes()
}

// harRespBody 构造带 Content-Encoding 的响应体 HAR；text 直接放进 content.text。
func harRespBody(contentEncoding, contentEncodingField, text string) string {
	hdr := ""
	if contentEncoding != "" {
		hdr = fmt.Sprintf(`"headers":[{"name":"Content-Encoding","value":%q}],`, contentEncoding)
	}
	encField := ""
	if contentEncodingField != "" {
		encField = fmt.Sprintf(`"encoding":%q,`, contentEncodingField)
	}
	return fmt.Sprintf(`{"log":{"entries":[{"request":{"method":"GET","url":"https://x/"},"response":`+
		`{"status":200,%s"content":{%s"text":%q}}}]}}`, hdr, encField, text)
}

func bodyChunk(chunks []Chunk) (string, bool) {
	for _, c := range chunks {
		if c.Path == "entries[0].response.body" {
			return c.Text, true
		}
	}
	return "", false
}

func warnHit(warns []string, sub string) bool {
	return strings.Contains(strings.Join(warns, "\n"), sub)
}

const d6Body = "password is S3cr3t!Passw0rd and phone 13800138000"

// D6 复现（审查报告）：content.encoding=base64 且 text 为 gzip 后 base64，
// 必须解压出正文而不是把压缩体丢弃/漏报。
func TestD6GzipResponseBody(t *testing.T) {
	har := harRespBody("gzip", "base64", base64.StdEncoding.EncodeToString(gzBytes(t, d6Body)))
	chunks, warns, err := ParseHARReaderWarn("t.har", strings.NewReader(har))
	if err != nil {
		t.Fatal(err)
	}
	text, ok := bodyChunk(chunks)
	if !ok {
		t.Fatalf("gzip 响应体未被解压（漏报）: chunks=%+v warns=%v", chunks, warns)
	}
	if !strings.Contains(text, "S3cr3t!Passw0rd") {
		t.Fatalf("解压结果不正确: %q", text)
	}
}

// D6：deflate（zlib 包装，RFC 1950——HTTP 主流实现）。
func TestD6DeflateZlibResponseBody(t *testing.T) {
	har := harRespBody("deflate", "base64", base64.StdEncoding.EncodeToString(zlibBytes(t, d6Body)))
	chunks, _, err := ParseHARReaderWarn("t.har", strings.NewReader(har))
	if err != nil {
		t.Fatal(err)
	}
	text, ok := bodyChunk(chunks)
	if !ok || !strings.Contains(text, "S3cr3t!Passw0rd") {
		t.Fatalf("zlib deflate 未解压: ok=%v text=%q", ok, text)
	}
}

// D6：deflate（裸 DEFLATE，RFC 1951——少数实现）。
func TestD6DeflateRawResponseBody(t *testing.T) {
	har := harRespBody("deflate", "base64", base64.StdEncoding.EncodeToString(rawDeflateBytes(t, d6Body)))
	chunks, _, err := ParseHARReaderWarn("t.har", strings.NewReader(har))
	if err != nil {
		t.Fatal(err)
	}
	text, ok := bodyChunk(chunks)
	if !ok || !strings.Contains(text, "S3cr3t!Passw0rd") {
		t.Fatalf("裸 deflate 未解压: ok=%v text=%q", ok, text)
	}
}

// D6：Brotli（br）。
func TestD6BrotliResponseBody(t *testing.T) {
	har := harRespBody("br", "base64", base64.StdEncoding.EncodeToString(brBytes(t, d6Body)))
	chunks, _, err := ParseHARReaderWarn("t.har", strings.NewReader(har))
	if err != nil {
		t.Fatal(err)
	}
	text, ok := bodyChunk(chunks)
	if !ok || !strings.Contains(text, "S3cr3t!Passw0rd") {
		t.Fatalf("brotli 未解压: ok=%v text=%q", ok, text)
	}
}

// D6：链式编码 "gzip, br"（按声明顺序应用 gzip 再 br，解码逆序）。
func TestD6ChainedGzipThenBrotli(t *testing.T) {
	inner := gzBytes(t, d6Body)
	outer := brBytes(t, string(inner))
	har := harRespBody("gzip, br", "base64", base64.StdEncoding.EncodeToString(outer))
	chunks, _, err := ParseHARReaderWarn("t.har", strings.NewReader(har))
	if err != nil {
		t.Fatal(err)
	}
	text, ok := bodyChunk(chunks)
	if !ok || !strings.Contains(text, "S3cr3t!Passw0rd") {
		t.Fatalf("链式 gzip,br 未解压: ok=%v text=%q", ok, text)
	}
}

// D6：损坏的 gzip 流不得被当作文本扫描，必须跳过并警告。
func TestD6CorruptGzipSkippedWithWarning(t *testing.T) {
	corrupt := append([]byte{0x1f, 0x8b, 0x08, 0x00}, []byte("\x01\x02\x03\xffgarbage-not-deflate")...)
	har := harRespBody("gzip", "base64", base64.StdEncoding.EncodeToString(corrupt))
	chunks, warns, err := ParseHARReaderWarn("t.har", strings.NewReader(har))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := bodyChunk(chunks); ok {
		t.Fatal("损坏 gzip 不能产生正文片段（不得静默产生错误检测结果）")
	}
	if !warnHit(warns, "response.body") || !warnHit(warns, "解压失败") {
		t.Fatalf("损坏 gzip 必须产生明确警告: %v", warns)
	}
}

// D6：不支持的编码 + 二进制数据 → 跳过并警告，不扫描垃圾。
func TestD6UnsupportedEncodingBinarySkipped(t *testing.T) {
	bin := []byte{0x00, 0x01, 0x02, 0xff, 0xfe, 0x00, 0x7f}
	har := harRespBody("zstd", "base64", base64.StdEncoding.EncodeToString(bin))
	chunks, warns, err := ParseHARReaderWarn("t.har", strings.NewReader(har))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := bodyChunk(chunks); ok {
		t.Fatal("不支持编码的二进制体不能被扫描")
	}
	if !warnHit(warns, "zstd") {
		t.Fatalf("必须警告不支持的编码: %v", warns)
	}
}

// D6：不支持的编码但数据是普通文本（导出工具存了已解码文本 + 残留头）→
// 按明文处理并警告（兼容，不回退成漏报）。
func TestD6UnsupportedEncodingPlainTextFallback(t *testing.T) {
	har := harRespBody("zstd", "base64", base64.StdEncoding.EncodeToString([]byte(d6Body)))
	chunks, warns, err := ParseHARReaderWarn("t.har", strings.NewReader(har))
	if err != nil {
		t.Fatal(err)
	}
	text, ok := bodyChunk(chunks)
	if !ok || !strings.Contains(text, "13800138000") {
		t.Fatalf("明文兼容回退失败: ok=%v text=%q", ok, text)
	}
	if !warnHit(warns, "已按明文处理") {
		t.Fatalf("兼容回退必须产生警告: %v", warns)
	}
}

// D6 兼容回归：Content-Encoding=gzip 但 content.text 是已解码明文
// （部分导出工具如此存档）→ 必须照常扫描，不得因解压失败而丢弃。
func TestD6AlreadyDecodedTextCompat(t *testing.T) {
	har := harRespBody("gzip", "", d6Body)
	chunks, warns, err := ParseHARReaderWarn("t.har", strings.NewReader(har))
	if err != nil {
		t.Fatal(err)
	}
	text, ok := bodyChunk(chunks)
	if !ok || !strings.Contains(text, "S3cr3t!Passw0rd") {
		t.Fatalf("已解码明文被误丢弃（回归）: ok=%v text=%q", ok, text)
	}
	if !warnHit(warns, "已按明文处理") {
		t.Fatalf("必须产生警告: %v", warns)
	}
}

// D6：解压上限（防解压炸弹）→ 跳过并警告。
func TestD6DecompressLimitSkips(t *testing.T) {
	old := maxDecompressedBytes
	maxDecompressedBytes = 32
	t.Cleanup(func() { maxDecompressedBytes = old })

	har := harRespBody("gzip", "base64", base64.StdEncoding.EncodeToString(gzBytes(t, strings.Repeat("A", 1024))))
	chunks, warns, err := ParseHARReaderWarn("t.har", strings.NewReader(har))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := bodyChunk(chunks); ok {
		t.Fatal("超限解压结果不能被扫描")
	}
	if !warnHit(warns, "超过上限") {
		t.Fatalf("超限必须产生明确警告: %v", warns)
	}
}

// D6：请求体（postData）走同一解压机制。二进制无法经 JSON 字符串无损承载，
// 直接构造 harEntry 验证解压接线。
func TestD6RequestPostDataDecompressed(t *testing.T) {
	var en harEntry
	en.Request.Method = "POST"
	en.Request.URL = "https://x/"
	en.Request.Headers = []harNameValue{{Name: "Content-Encoding", Value: "gzip"}}
	en.Request.PostData.Text = string(gzBytes(t, d6Body))
	chunks, warns := entryChunks("t.har", 0, en)
	found := false
	for _, c := range chunks {
		if c.Path == "entries[0].request.post_data" {
			found = true
			if !strings.Contains(c.Text, "S3cr3t!Passw0rd") {
				t.Fatalf("请求体解压结果不正确: %q", c.Text)
			}
		}
	}
	if !found {
		t.Fatalf("gzip 请求体未被解压: chunks=%+v warns=%v", chunks, warns)
	}
}
