package engine_test

import (
	"strings"
	"testing"

	"cormorant/internal/engine"
	"cormorant/internal/rule"
)

// FuzzScanChunk 任意不可信文本扫描：不 panic、不越界，位置/上下文/计数有界。
// 输入限制 16KB，避免 fuzz 中深嵌套 JSON 触发过长单次执行。
func FuzzScanChunk(f *testing.F) {
	f.Add([]byte("手机 13912345678"))
	f.Add([]byte(`{"password":"S3cretPass!","token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"}`))
	f.Add([]byte(strings.Repeat(`{"a":`, 200)))
	f.Add([]byte("\x1b[31m\u202e13912345678\x00"))
	f.Add([]byte(""))
	f.Add([]byte("AKIAIOSFODNN7EXAMPLE\n-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"))

	rules := rule.All()
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 16<<10 {
			data = data[:16<<10]
		}
		text := string(data)
		opt := engine.Options{}
		eng := newTestEngine(rules, opt)
		col := newTestCollector(opt)
		eng.ScanChunk(col, "fuzz", "", text)
		fs := col.Findings()
		for _, fi := range fs {
			if fi.Count < 1 || fi.Count > len(data)+1 {
				t.Fatalf("Count 异常: %d (len=%d)", fi.Count, len(data))
			}
			if len(fi.Locations) > 20 {
				t.Fatalf("Locations 未折叠: %d", len(fi.Locations))
			}
			for _, loc := range fi.Locations {
				if loc.Line < 1 || loc.Column < 1 {
					t.Fatalf("位置非法: line=%d col=%d", loc.Line, loc.Column)
				}
				if len(loc.Context) > 2048 {
					t.Fatalf("上下文过长: %d", len(loc.Context))
				}
				if len(loc.Source) > 16 {
					t.Fatalf("Source 被意外改写: %q", loc.Source)
				}
			}
		}
	})
}
