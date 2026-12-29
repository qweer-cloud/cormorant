package input

import (
	"bytes"
	"context"
	"testing"
	"unicode/utf8"
)

func fuzzCap(data []byte, max int) []byte {
	if len(data) > max {
		return data[:max]
	}
	return data
}

// FuzzDecodeContent 压缩解码边界：任意字节+编码声明，不得 panic，输出不超过上限。
func FuzzDecodeContent(f *testing.F) {
	f.Add([]byte("hello"), "gzip")
	f.Add([]byte("hello"), "deflate")
	f.Add([]byte("hello"), "br")
	f.Add([]byte("hello"), "gzip, br")
	f.Add([]byte{0x1f, 0x8b, 0x08, 0x00}, "gzip")
	f.Add([]byte{0x78, 0x9c, 0x03, 0x00}, "deflate")
	f.Add([]byte("plain"), "unsupported-enc")
	f.Add([]byte{}, "")

	f.Fuzz(func(t *testing.T, data []byte, enc string) {
		data = fuzzCap(data, 64<<10)
		if len(enc) > 32 {
			enc = enc[:32]
		}
		const limit = int64(128 << 10)
		out, skip, warns := decodeContentLimit(data, enc, limit)
		if !skip && int64(len(out)) > limit {
			t.Fatalf("输出超过上限: len=%d limit=%d enc=%q", len(out), limit, enc)
		}
		if skip && out != nil {
			t.Fatalf("skip 时不应返回输出")
		}
		_ = warns
	})
}

// FuzzParseHARReader 流式 HAR 解析：任意字节不得 panic，warns/err 语义合法，
// 解压与总内容预算受限（使用缩小上限的测试预算，避免 fuzz 中高内存放大）。
func FuzzParseHARReader(f *testing.F) {
	f.Add([]byte(`{"log":{"entries":[{"request":{"url":"https://a.test/1"},"response":{"content":{"text":"手机 13912345678","encoding":"base64"}}}]}}`))
	f.Add([]byte(`{"log":{"entries":[null,123,{"request":{"url":"u"}}]}}`))
	f.Add([]byte(`{"log":{"entries":[{"request":{"url":"u"}}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(``))
	f.Add([]byte(`{"log":{"entries":[]}}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		data = fuzzCap(data, 128<<10)
		oldD, oldT := maxDecompressedBytes, maxTotalDecodedBytes
		maxDecompressedBytes = 256 << 10
		maxTotalDecodedBytes = 1 << 20
		defer func() {
			maxDecompressedBytes, maxTotalDecodedBytes = oldD, oldT
		}()

		chunks, warns, err := ParseHARReaderWarnContext(context.Background(), "fuzz.har", bytes.NewReader(data))
		if err != nil && len(chunks) != 0 {
			t.Fatalf("返回错误时不应带 chunk: chunks=%d err=%v", len(chunks), err)
		}
		if err == nil && len(chunks) == 0 {
			t.Fatalf("成功解析应至少产生一个 chunk")
		}
		total := 0
		for _, c := range chunks {
			total += len(c.Text)
		}
		// 预算允许加上 entry 附属（URL/Header）等小文本；给宽松上界防内存放大。
		if total > int(maxTotalDecodedBytes)+len(data)+64<<10 {
			t.Fatalf("chunk 总量异常: %d", total)
		}
		if len(warns) > len(data)+64 {
			t.Fatalf("warn 数量异常: %d", len(warns))
		}
	})
}

// FuzzParseSource 自动识别 HAR/文本：任意字节不得 panic，输出 chunk 受预算约束。
func FuzzParseSource(f *testing.F) {
	f.Add([]byte("hello 13912345678"))
	f.Add([]byte{0xef, 0xbb, 0xbf, 'h', 'i'})
	f.Add([]byte{0xff, 0xfe, 0x00, 0x01})
	f.Add([]byte(`{"log":{"entries":[{"request":{"url":"https://a.test"}}]}}`))
	f.Add([]byte(""))

	f.Fuzz(func(t *testing.T, data []byte) {
		data = fuzzCap(data, 128<<10)
		oldD, oldT := maxDecompressedBytes, maxTotalDecodedBytes
		maxDecompressedBytes = 256 << 10
		maxTotalDecodedBytes = 1 << 20
		defer func() {
			maxDecompressedBytes, maxTotalDecodedBytes = oldD, oldT
		}()

		chunks, err := ParseSource("fuzz", data)
		if err != nil {
			return
		}
		total := 0
		for _, c := range chunks {
			total += len(c.Text)
		}
		if total > int(maxTotalDecodedBytes)+int(maxDecompressedBytes)+len(data)+64<<10 {
			t.Fatalf("chunk 总量异常: %d", total)
		}
		// 输出必须是合法 UTF-8（异常编码经 GB18030/替换处理）。
		for _, c := range chunks {
			if !utf8.ValidString(c.Text) {
				t.Fatalf("chunk 含非法 UTF-8")
			}
		}
	})
}
