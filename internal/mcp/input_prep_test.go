package mcp

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/service"
)

func prepIntDetail(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	default:
		return -99999999
	}
}

func prepGzipBase64(t *testing.T, raw []byte) string {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(raw); err != nil {
		t.Fatalf("gzip 写入失败: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip 关闭失败: %v", err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func TestPrepareInlineInputsStage1Limits(t *testing.T) {
	ctx := context.Background()
	// 单条 > 4 MiB
	specs, _, te := prepareInlineInputs(ctx, []InlineInput{
		{Path: "ok.txt", Text: "hello"},
		{Path: "big.txt", Text: strings.Repeat("x", (4<<20)+1)},
	}, false)
	if te == nil || te.Code != "INPUT_TOO_LARGE" {
		t.Fatalf("单条超 4 MiB 应返回 INPUT_TOO_LARGE: %+v", te)
	}
	if prepIntDetail(te.Details["input_index"]) != 1 ||
		prepIntDetail(te.Details["limit_bytes"]) != 4194304 ||
		prepIntDetail(te.Details["actual_bytes"]) != (4<<20)+1 {
		t.Fatalf("单条超限 details 错误: %v", te.Details)
	}
	if specs != nil {
		t.Fatalf("超限时不应返回 specs")
	}

	// 累计 > 4 MiB（每条均 <= 4 MiB）
	specs, _, te = prepareInlineInputs(ctx, []InlineInput{
		{Path: "a.txt", Text: strings.Repeat("a", 2<<20)},
		{Path: "b.txt", Text: strings.Repeat("b", 2<<20)},
		{Path: "c.txt", Text: "tiny"},
	}, false)
	if te == nil || te.Code != "INPUT_TOO_LARGE" {
		t.Fatalf("累计超 4 MiB 应返回 INPUT_TOO_LARGE: %+v", te)
	}
	if prepIntDetail(te.Details["input_index"]) != 2 ||
		prepIntDetail(te.Details["limit_bytes"]) != 4194304 ||
		prepIntDetail(te.Details["actual_bytes"]) != (4<<20)+4 {
		t.Fatalf("累计超限 details 错误: %v", te.Details)
	}
	if specs != nil {
		t.Fatalf("累计超限时不应返回 specs")
	}
}

func TestPrepareInlineInputsStage2DecompressedLimit(t *testing.T) {
	ctx := context.Background()
	rawBody := bytes.Repeat([]byte("A"), 5<<20) // 压缩前 5 MiB 重复 'A'
	b64 := prepGzipBase64(t, rawBody)
	har := fmt.Sprintf(`{"log":{"entries":[{"request":{"method":"GET","url":"https://example.test/app.js"},`+
		`"response":{"status":200,"headers":[{"name":"Content-Encoding","value":"gzip"}],`+
		`"content":{"mimeType":"application/javascript","encoding":"base64","text":%q}}}]}`, b64)
	if len(har) > 4<<20 {
		t.Fatalf("测试前提失败：外层 HAR 不应超过 4 MiB，实际 %d", len(har))
	}

	specs, _, te := prepareInlineInputs(ctx, []InlineInput{{Path: "capture.har", Text: har}}, false)
	if te == nil || te.Code != "INPUT_TOO_LARGE" {
		t.Fatalf("解压后 chunk 超 4 MiB 应触发第 2 道 INPUT_TOO_LARGE: specs=%d err=%v", len(specs), te)
	}
	si := prepIntDetail(te.Details["spec_index"])
	lim := prepIntDetail(te.Details["limit_bytes"])
	act := prepIntDetail(te.Details["actual_bytes"])
	if si < 0 {
		t.Fatalf("第 2 道单条超限 spec_index 应 >= 0，实际 %d（details=%v）", si, te.Details)
	}
	if lim != service.MaxTextPayloadBytes || act <= lim {
		t.Fatalf("第 2 道超限 actual/limit 不符合要求: actual=%d limit=%d", act, lim)
	}

	// 额外覆盖第 2 道累计 MaxTaskTextBytes（32 MiB）分支：9 段各约 3.6 MiB 解压体
	singleRaw := bytes.Repeat([]byte("B"), service.MaxTextPayloadBytes*9/10)
	singleB64 := prepGzipBase64(t, singleRaw)
	var entries []string
	for i := 0; i < 9; i++ {
		entries = append(entries, fmt.Sprintf(
			`{"request":{"method":"GET","url":"https://example.test/r%d"},`+
				`"response":{"status":200,"headers":[{"name":"Content-Encoding","value":"gzip"}],`+
				`"content":{"mimeType":"application/octet-stream","encoding":"base64","text":%q}}}`, i, singleB64))
	}
	bigHAR := `{"log":{"entries":[` + strings.Join(entries, ",") + `]}}`
	_, _, te = prepareInlineInputs(ctx, []InlineInput{{Path: "multi.har", Text: bigHAR}}, false)
	if te == nil || te.Code != "INPUT_TOO_LARGE" {
		t.Fatalf("累计解压后超过 32 MiB 应返回 INPUT_TOO_LARGE，实际 %v", te)
	}
	if prepIntDetail(te.Details["spec_index"]) != -1 ||
		prepIntDetail(te.Details["limit_bytes"]) != service.MaxTaskTextBytes ||
		prepIntDetail(te.Details["actual_bytes"]) <= service.MaxTaskTextBytes {
		t.Fatalf("累计 spec 超限 details 不符合契约: %v", te.Details)
	}
}

func TestPrepareInlineInputsHARChunkMapping(t *testing.T) {
	ctx := context.Background()
	har := `{"log":{"entries":[null,` +
		`{"request":{"method":"POST","url":"https://api.example.test/v1/login","postData":{"text":"password=abc123"}},"response":{"status":200,"headers":[{"name":"Content-Type","value":"application/json"}],"content":{"mimeType":"application/json","text":"{\"token\":\"secret\"}"}}},` +
		`{"request":{"method":"GET","url":"https://api.example.test/v1/users"},"response":{"status":200,"content":{"mimeType":"text/plain","text":"user list body"}}}` +
		`]}}`
	specs, _, te := prepareInlineInputs(ctx, []InlineInput{{Path: "logical-capture.har", Text: har}}, false)
	if te != nil {
		t.Fatalf("合法 HAR 解析不应报错: %v", te)
	}
	if len(specs) < 4 {
		t.Fatalf("HAR 拆 chunk 数量过少: %d", len(specs))
	}
	bodySpecCount := 0
	warnSpecCount := 0
	for i, sp := range specs {
		if sp.ChunkKind != domain.ChunkText {
			t.Fatalf("spec[%d].ChunkKind = %v，必须为 ChunkText（AddInputs 只接受 ChunkText）", i, sp.ChunkKind)
		}
		if sp.Path != "logical-capture.har" {
			t.Fatalf("spec[%d].Path = %q，应为逻辑来源标签", i, sp.Path)
		}
		if sp.EntryIndex != nil || sp.SHA256 != "" || sp.SizeBytes != nil || sp.Encoding != "" {
			t.Fatalf("spec[%d] 不应预设 EntryIndex/SHA256/SizeBytes/Encoding", i)
		}
		if sp.SubPath == "" {
			t.Fatalf("spec[%d].SubPath 应保留解析器子路径", i)
		}
		if sp.HTTP != nil {
			if sp.HTTP.ReqURL == "" {
				t.Fatalf("spec[%d].HTTP.ReqURL 为空，HTTP 元数据未保留: %+v", i, sp.HTTP)
			}
			if sp.HTTP.ReqMethod != "POST" && sp.HTTP.ReqMethod != "GET" {
				t.Fatalf("spec[%d].HTTP.ReqMethod 未保留: %+v", i, sp.HTTP)
			}
			if strings.HasSuffix(sp.SubPath, "body") || strings.HasSuffix(sp.SubPath, "post_data") {
				bodySpecCount++
			}
		}
		if len(sp.Warnings) > 0 {
			warnSpecCount++
			if i != 0 {
				t.Fatalf("告警应只挂在该输入的第一个非空 chunk（spec[0]），却出现在 spec[%d]: %v", i, sp.Warnings)
			}
		}
	}
	if warnSpecCount != 1 {
		t.Fatalf("含 null 条目的 HAR 应产生恰好 1 处挂载告警的 spec，实际 %d", warnSpecCount)
	}
	if bodySpecCount == 0 {
		t.Fatalf("应保留带 HTTP 语义的 body/post_data 片段")
	}
	if specs[0].Warnings == nil || !strings.Contains(strings.Join(specs[0].Warnings, "\n"), "已跳过") {
		t.Fatalf("首个 chunk 应携带解析告警原文（交由 summarizeWarnings 汇总），实际 %v", specs[0].Warnings)
	}

	// 纯文本输入映射：HTTP 为 nil，无告警时 Warnings 为 nil
	specs2, _, te := prepareInlineInputs(ctx, []InlineInput{{Path: "app.js", Text: "const token = 'abc';"}}, false)
	if te != nil || len(specs2) != 1 {
		t.Fatalf("纯文本内联映射失败: len=%d err=%v", len(specs2), te)
	}
	if specs2[0].HTTP != nil || specs2[0].ChunkKind != domain.ChunkText {
		t.Fatalf("纯文本 spec 字段不符合契约: %+v", specs2[0])
	}
}

func TestPrepareInlineInputsNoContentAndParseError(t *testing.T) {
	ctx := context.Background()
	// 纯二进制内容（含 NUL）无 paths -> INVALID_INPUT_CONTENT / no_analyzable_content
	binText := string([]byte{0x00, 0x01, 0x02, 0xff, 0x00, 0x7f})
	specs, _, te := prepareInlineInputs(ctx, []InlineInput{{Path: "blob.bin", Text: binText}}, false)
	if te == nil || te.Code != "INVALID_INPUT_CONTENT" || te.Details["reason_code"] != "no_analyzable_content" {
		t.Fatalf("纯二进制无 paths 应返回 no_analyzable_content: specs=%v err=%+v", specs, te)
	}
	if prepIntDetail(te.Details["input_index"]) != 0 {
		t.Fatalf("no_analyzable_content 应含合法 input_index: %v", te.Details)
	}

	// 有 paths 时允许 0 个内联 spec，返回非 nil 空切片
	specs, _, te = prepareInlineInputs(ctx, []InlineInput{{Path: "blob.bin", Text: binText}}, true)
	if te != nil || specs == nil || len(specs) != 0 {
		t.Fatalf("pathsProvided=true 且内联无可分析内容应返回非 nil 空切片: specs=%v err=%v", specs, te)
	}
	// 空 inputs 切片 + 有 paths 同样返回非 nil 空切片
	specs, _, te = prepareInlineInputs(ctx, nil, true)
	if te != nil || specs == nil || len(specs) != 0 {
		t.Fatalf("空 inputs + pathsProvided=true 应返回非 nil 空切片: specs=%v err=%v", specs, te)
	}

	// HAR 解析失败（后缀 .har 但内容根本不是 JSON，无法进入条目容错恢复）-> har_parse_failed 且不泄露原始错误
	badHAR := `这不是合法的HAR JSON https://secret-host.internal/SECRETTOKEN`
	specs, _, te = prepareInlineInputs(ctx, []InlineInput{
		{Path: "ok.txt", Text: "normal text"},
		{Path: "broken.har", Text: badHAR},
	}, false)
	if te == nil || te.Code != "INVALID_INPUT_CONTENT" || te.Details["reason_code"] != "har_parse_failed" {
		t.Fatalf("损坏 HAR 应返回 har_parse_failed: specs=%v err=%+v", specs, te)
	}
	if prepIntDetail(te.Details["input_index"]) != 1 {
		t.Fatalf("解析失败的 input_index 应为 1，实际 %v", te.Details)
	}
	const wantFixedMsg = "输入内容无法作为可扫描数据分析（解析失败或无有效内容）。"
	if te.Message != wantFixedMsg ||
		strings.Contains(te.Message, "secret-host") || strings.Contains(te.Message, "SECRETTOKEN") ||
		strings.Contains(fmt.Sprint(te.Details), "secret-host") || strings.Contains(fmt.Sprint(te.Details), "SECRETTOKEN") {
		t.Fatalf("错误 message/details 泄露了底层解析错误或秘密: %+v", te)
	}
}
