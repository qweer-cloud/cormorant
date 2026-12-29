package report_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"cormorant/internal/engine"
	"cormorant/internal/report"
)

// round7RawDesc 复用原 round7 跨字段一致性检查骨架，断言 Warnings / Description /
// Context / Meta 中的原始字符串完全一致（Raw-First 下逐字节等于输入 s）。
func round7RawDesc(t *testing.T, s string) string {
	t.Helper()
	f := &engine.Finding{
		RuleID: "custom_x", Type: "custom_x", Value: s, Count: 1, Confidence: 90,
		Description: s, Locations: []engine.Location{{Source: "loc.txt", Context: s}},
		Meta: map[string]string{"note": s},
	}
	rep := &report.Report{
		Stats:    report.Stats{Findings: 1, ByType: map[string]int{}},
		Warnings: []string{s},
		Findings: []*engine.Finding{f},
	}
	var js bytes.Buffer
	if err := report.RenderJSON(&js, rep); err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	var out report.Report
	if err := json.Unmarshal(js.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	fields := []string{out.Warnings[0], out.Findings[0].Description, out.Findings[0].Locations[0].Context, out.Findings[0].Meta["note"]}
	for _, g := range fields[1:] {
		if g != fields[0] {
			t.Errorf("同一文本跨字段输出不一致: in=%q got=%q fields=%q", s, fields[0], fields)
		}
	}
	if fields[0] != s || out.Findings[0].Value != s {
		t.Errorf("Raw-First 字段被改写: in=%q got=%q value=%q", s, fields[0], out.Findings[0].Value)
	}
	return fields[0]
}

func TestRound7RawFirstIDAndPhoneStringsPreserved(t *testing.T) {
	weirdID := round7Mk18Helper("11010119900101123")
	cases := []string{
		weirdID,
		"11010519491231002X",
		"110101900101123",
		"123456789012345678",
		"13800138000",
		"联系 +8613800138000 结束",
		"已掩码 138****8000 不变",
	}
	for _, in := range cases {
		got := round7RawDesc(t, in)
		if got != in {
			t.Errorf("输入未原样保留: in=%q got=%q", in, got)
		}
	}
}

func round7Mk18Helper(prefix17 string) string {
	weights := []int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
	codes := "10X98765432"
	sum := 0
	for i := 0; i < 17; i++ {
		sum += int(prefix17[i]-'0') * weights[i]
	}
	return prefix17 + string(codes[sum%11])
}

func TestRound7RawFirstCredentialAndTokenTextPreserved(t *testing.T) {
	texts := []string{
		"password=SecretPwd123?",
		"password: SecretPwd123?",
		`{"password":"SecretPwd123?"}`,
		"password=SecretPwd123#frag",
		"passwd=TopSecret99!",
		"token=Abcd1234efgh?",
		"AuthToken=Zx9Qw8Er7Ty6?",
		"https://example.com/api?password=RawURLPwd99&token=RawTok99",
		"库 mysql://root:OnlyDSNPass99@127.0.0.1/db 结束",
		"卡 6222021234567890123 结束",
		"信用 91110105MA01ABCD2X 结束",
		"候选 QZUNKNOWNWARN552 结束",
	}
	for _, in := range texts {
		rep := &report.Report{
			Findings: []*engine.Finding{{
				RuleID: "x", Type: "x", Value: in, Count: 1,
				Locations: []engine.Location{{Context: in, ReqURL: "https://example.com/?q=" + in}},
			}},
		}
		outs := renderAllRaw(t, rep)
		dec := unmarshalReport(t, outs["json"])
		if dec.Findings[0].Value != in || dec.Findings[0].Locations[0].Context != in || !strings.Contains(dec.Findings[0].Locations[0].ReqURL, in) {
			t.Errorf("原始凭据/URL 内容被改写: in=%q got=%+v", in, dec.Findings[0])
		}
	}
}

// TestRound7RawFirstOrdinaryAndUnknownTextsPreserved 复用原第 6 节 74 条普通文本负样本
// 与 B1 随机标识样本：在 Raw-First 下两类文本都原样保留、不被误改。
func TestRound7RawFirstOrdinaryAndUnknownTextsPreserved(t *testing.T) {
	negs := []string{
		"PostgreSQL", "GetFileAttributesEx", "ContentType", "HttpClientFactory", "MessageBodyReader",
		"internationalization", "counterproductive", "characteristically", "misunderstanding",
		"state-of-the-art", "end-to-end", "up-to-date", "well-known", "open-source",
		"spring.datasource.url", "logging.level.root", "org.hibernate.type", "server.servlet.context-path",
		"user_session_cache", "max_connections", "enable_audit_logging", "db_pool_size",
		"1735000000000", "1700000000123", "2026-12-24T21:00:00Z", "v1.24.3", "2024.10.1",
		"Content-Type: application/json", "Accept-Encoding: gzip, deflate, br", "User-Agent: Mozilla/5.0",
		"gzip", "br", "deflate", "identity",
		"/usr/local/lib/python3.12/site-packages", `C:\Users\Administrator\AppData\Local\Temp`,
		`$.data.items[0].attributes.created_at`, "$.response.headers.Content-Length",
		"550e8400-e29b-41d4-a716-446655440000", "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
		"订单处理失败，请稍后重试", "网络连接超时，正在重新尝试连接服务器", "配置文件加载完成，共加载 12 个参数",
		"HTTP request completed with status 200", "the quick brown fox jumps over the lazy dog",
		"this is a simple english sentence without any secret", "connection pool exhausted after timeout",
		"user login succeeded from internal network", "cache invalidation completed successfully",
		"token", "password", "authorization", "session_id", "api_key", "client_secret",
		"true", "false", "null", "0", "1", "64", "100",
		"build-2026-12-24", "release-1.2.3", "arm64-darwin", "x86_64-pc-windows-msvc",
		"github.com/stretchr/testify/assert", "golang.org/x/crypto/sha3", "encoding/json", "net/http",
	}
	b1 := []string{"code rg412s end", "id=81sw_cwrk9", "id=3kcc_tok0l", "val A9610ti9fy", "val F6789ma5kj", "atig_eqjmw", "python3.12"}
	for _, n := range append(append([]string{}, negs...), b1...) {
		if got := round7RawDesc(t, n); got != n {
			t.Errorf("文本未原样保留: in=%q out=%q", n, got)
		}
	}
}

func TestRound7RawFirstRenderDoesNotMutateInput(t *testing.T) {
	idx, off := 3, int64(99)
	rep := &report.Report{
		Warnings: []string{"warn 13800138000"},
		Findings: []*engine.Finding{{
			RuleID: "cn_mobile", Type: "手机号", Value: "13800138000",
			Meta: map[string]string{"k": "13800138000"},
			Locations: []engine.Location{{
				Source: "13800138000-a.txt", Context: "c 13800138000", EntryIndex: &idx, ByteOffset: &off,
			}},
		}},
	}
	before, _ := json.Marshal(rep)
	outs := renderAllRaw(t, rep)
	after, _ := json.Marshal(rep)
	if !bytes.Equal(before, after) {
		t.Fatal("渲染修改了原始报告")
	}
	for name, s := range outs {
		if !strings.Contains(s, "13800138000") {
			t.Errorf("普通 Render%s 应包含原始手机号: %s", name, fmt.Sprint(s[:min(80, len(s))]))
		}
	}
	if *rep.Findings[0].Locations[0].ByteOffset != 99 || *rep.Findings[0].Locations[0].EntryIndex != 3 {
		t.Fatal("定位元数据被改变")
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
