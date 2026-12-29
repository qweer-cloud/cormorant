package report_test

import (
	"bytes"
	"strings"
	"testing"

	"cormorant/internal/engine"
	"cormorant/internal/report"
)

func semanticsReport() *report.Report {
	idx := 0
	off := int64(7)
	return &report.Report{
		Version: "test", GeneratedAt: "2026-01-02T03:04:05Z",
		Stats: report.Stats{Sources: 2, Chunks: 3, RawHits: 26, EffectiveHits: 25, Findings: 1},
		Findings: []*engine.Finding{{
			Fingerprint: "abcd1234", RuleID: "cn_mobile", Type: "手机号", Tier: "A",
			Value: "139****5678", Confidence: 90, Count: 25, LocationsTruncated: true,
			Locations: []engine.Location{
				{
					Source: "traffic.har", Path: "entries[0].response.body",
					Part: "resp.body", EntryIndex: &idx,
					ReqMethod: "POST", ReqURL: "https://api.example.com/login",
					RespStatus: 201, MimeType: "application/json",
					Context: "resp 139****5678 body",
				},
				{
					Source: "plain.txt", Part: "text", ByteOffset: &off,
					Line: 1, Column: 1, Context: "联系 139****5678 结束",
				},
			},
		}},
	}
}

// TestReportCarriesEffectiveStatsAndHTTPLocation 文本/Markdown/表格/HTML/JSON 报告
// 均输出有效命中统计与位置的 HTTP 语义/字节偏移；截断提示明确 Count 为完整有效命中数。
func TestReportCarriesEffectiveStatsAndHTTPLocation(t *testing.T) {
	rep := semanticsReport()

	var buf bytes.Buffer
	if err := report.RenderJSON(&buf, rep); err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	js := buf.String()
	for _, want := range []string{
		`"effective_hits": 25`, `"raw_hits": 26`, `"locations_truncated": true`,
		`"part": "resp.body"`, `"req_method": "POST"`,
		`"req_url": "https://api.example.com/login"`, `"resp_status": 201`,
		`"mime_type": "application/json"`, `"byte_offset": 7`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("JSON 缺少 %q:\n%s", want, js)
		}
	}

	buf.Reset()
	if err := report.RenderMarkdown(&buf, rep); err != nil {
		t.Fatalf("RenderMarkdown: %v", err)
	}
	md := buf.String()
	for _, want := range []string{
		"原始命中 26 处，有效命中 25 处", "POST https://api.example.com/login · 201 · application/json",
		"字节偏移 7", "另有 23 处相同值已折叠", "Count=25 为完整有效命中数",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("Markdown 缺少 %q:\n%s", want, md)
		}
	}

	buf.Reset()
	report.RenderText(&buf, rep)
	txt := buf.String()
	for _, want := range []string{
		"原始命中 26 处 · 有效命中 25 处", "POST https://api.example.com/login · 201 · application/json",
		"字节偏移 7", "Count=25 为完整有效命中数",
	} {
		if !strings.Contains(txt, want) {
			t.Errorf("Text 缺少 %q:\n%s", want, txt)
		}
	}

	buf.Reset()
	report.RenderTable(&buf, rep)
	tab := buf.String()
	for _, want := range []string{
		"原始命中 26 处 · 有效命中 25 处", "POST · 201 · application/json",
		"位置", "2（共 25，已截断）",
	} {
		if !strings.Contains(tab, want) {
			t.Errorf("Table 缺少 %q:\n%s", want, tab)
		}
	}

	buf.Reset()
	if err := report.RenderHTML(&buf, rep); err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	page := buf.String()
	for _, want := range []string{
		`stats.effective_hits`, `stats.raw_hits`, `l.req_method`, `l.resp_status`,
		`l.byte_offset`, "有效命中", "Count=", "byte_offset",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("HTML 缺少 %q", want)
		}
	}
	// HTML 内嵌 JSON 数据区必须携带 HTTP 语义与统计，供客户端渲染/筛选。
	for _, want := range []string{
		`"req_method":"POST"`, `"resp_status":201`, `"mime_type":"application/json"`,
		`"byte_offset":7`, `"effective_hits":25`, `"locations_truncated":true`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("HTML 内嵌数据缺少 %q", want)
		}
	}
}
