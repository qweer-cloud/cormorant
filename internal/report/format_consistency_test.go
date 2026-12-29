package report_test

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"cormorant/internal/engine"
	"cormorant/internal/report"
)

func csvExpectedCell(s string) string {
	s = report.SanitizeDisplay(s)
	// B21 后值列保留换行（CSV 引号承载），不再压平。
	trimmed := strings.TrimLeft(s, " \t")
	if trimmed == "" {
		return s
	}
	switch trimmed[0] {
	case '=', '+', '-', '@':
		return "'" + s
	}
	return s
}

// TestCSVRowAlignmentAndFieldFidelity 验证 0/1/2 个 Locations 的 Finding 混合时，
// 每一行列数严格等于表头列数，且标准库 encoding/csv 默认模式（FieldsPerRecord=0）
// 能零错误读回；逐列核对规则、值、位置序号（1-based）、位置总数与可选字段。
func TestCSVRowAlignmentAndFieldFidelity(t *testing.T) {
	idx0, idx3 := 0, 3
	off0, off9 := int64(0), int64(9)
	findings := []*engine.Finding{
		{
			Fingerprint: "fp-zero", RuleID: "rule_zero", Type: "零位置", Tier: "B",
			Value: "plain-zero-value", Confidence: 70, Count: 1,
		},
		{
			Fingerprint: "fp-two", RuleID: "rule_two", Type: "多位置", Tier: "A",
			Value: "line1,\"quoted\"\nline2", Confidence: 95, Count: 2,
			Locations: []engine.Location{
				{
					Source: "a.har", Path: "entries[0].response.body", Part: "resp.body",
					EntryIndex: &idx0, ByteOffset: &off0, Line: 1, Column: 5,
					ReqMethod: "GET", ReqURL: "https://example.test/a?x=1", RespStatus: 200, MimeType: "text/plain",
					JSONPath: "$.a", Context: "ctx0",
				},
				{
					Source: "b.txt", Part: "text",
					EntryIndex: &idx3, ByteOffset: &off9,
					ReqURL: "https://example.test/b", Context: "ctx1",
				},
			},
		},
		{
			Fingerprint: "fp-one", RuleID: "rule_one", Type: "单位置", Tier: "C",
			Value: "val-one", Confidence: 40, Count: 1,
			Locations: []engine.Location{{Source: "c.txt", Line: 3, Column: 2}},
		},
	}
	// CSV 公式注入前缀值逐一测试。
	formulaVals := []string{"=SUM(A1:A2)", "+8613800138000", "-1+2", "@cmd", "  =x", "\t+x", "'=already", "plain=mid"}
	for i, v := range formulaVals {
		findings = append(findings, &engine.Finding{
			Fingerprint: fmt.Sprintf("fp-f%d", i), RuleID: fmt.Sprintf("rule_f%d", i),
			Type: "公式", Tier: "B", Value: v, Confidence: 80, Count: 1,
		})
	}

	byType := map[string]int{}
	for _, f := range findings {
		byType[f.Type]++
	}
	rep := &report.Report{
		Version: "test", GeneratedAt: "2026-12-26T00:00:00Z",
		Stats:    report.Stats{Sources: 3, Chunks: 3, Findings: len(findings), TotalFindings: len(findings), ByType: byType},
		Findings: findings,
	}
	var buf bytes.Buffer
	if err := report.RenderCSV(&buf, rep); err != nil {
		t.Fatalf("RenderCSV: %v", err)
	}
	raw := bytes.TrimPrefix(buf.Bytes(), []byte{0xEF, 0xBB, 0xBF})
	r := csv.NewReader(bytes.NewReader(raw))
	records, err := r.ReadAll()
	if err != nil {
		t.Fatalf("csv.ReadAll 默认参数读回报错（列数不对齐？）: %v", err)
	}
	if len(records) == 0 {
		t.Fatal("CSV 无记录")
	}
	header := records[0]
	if len(header) != 28 {
		t.Fatalf("CSV 表头列数应为 28（23 + 上下文/描述/元数据 + 宽松线索/报告分区），实际 %d: %v", len(header), header)
	}
	for i, rec := range records[1:] {
		if len(rec) != len(header) {
			t.Errorf("数据行 %d 列数=%d，期望 %d", i+1, len(rec), len(header))
		}
	}

	rowIdx := 1
	for _, f := range findings {
		nLoc := len(f.Locations)
		nRows := nLoc
		if nLoc == 0 {
			nRows = 1
		}
		for j := 0; j < nRows; j++ {
			if rowIdx >= len(records) {
				t.Fatalf("缺少数据行 %d", rowIdx)
			}
			rec := records[rowIdx]
			if len(rec) != len(header) {
				rowIdx++
				continue
			}
			if rec[2] != csvExpectedCell(f.RuleID) {
				t.Errorf("行 %d 规则ID=%q，期望 %q", rowIdx, rec[2], f.RuleID)
			}
			if wantVal := csvExpectedCell(f.Value); rec[5] != wantVal {
				t.Errorf("规则 %s 值列不符:\n got=%q\nwant=%q", f.RuleID, rec[5], wantVal)
			}
			if rec[8] != f.Fingerprint {
				t.Errorf("行 %d Finding指纹=%q，期望 %q", rowIdx, rec[8], f.Fingerprint)
			}
			wantPos, wantTotal := strconv.Itoa(j+1), strconv.Itoa(nLoc)
			if nLoc == 0 {
				wantPos = ""
			}
			if rec[9] != wantPos || rec[10] != wantTotal {
				t.Errorf("行 %d 位置序号/总数=(%q,%q)，期望 (%q,%q)", rowIdx, rec[9], rec[10], wantPos, wantTotal)
			}
			if nLoc > 0 {
				loc := f.Locations[j]
				if rec[16] != csvExpectedCell(loc.ReqURL) {
					t.Errorf("行 %d 请求URL=%q，期望 %q", rowIdx, rec[16], loc.ReqURL)
				}
				wantEntry := ""
				if loc.EntryIndex != nil {
					wantEntry = strconv.Itoa(*loc.EntryIndex)
				}
				if rec[14] != wantEntry {
					t.Errorf("行 %d 条目索引=%q，期望 %q", rowIdx, rec[14], wantEntry)
				}
				wantByte := ""
				if loc.ByteOffset != nil {
					wantByte = strconv.FormatInt(*loc.ByteOffset, 10)
				}
				if rec[22] != wantByte {
					t.Errorf("行 %d 字节偏移=%q，期望 %q", rowIdx, rec[22], wantByte)
				}
			} else {
				for col := 13; col <= 22; col++ {
					if rec[col] != "" {
						t.Errorf("0 Location 行第 %d 列（%s）应为空，实际 %q", col, header[col], rec[col])
					}
				}
			}
			rowIdx++
		}
	}
	if rowIdx != len(records) {
		t.Errorf("CSV 数据行数=%d，期望 %d", len(records)-1, rowIdx-1)
	}
}

// TestJSONAndHTMLRoundTripConsistency 空报告（nil Findings）与含特殊字符报告
// 在 JSON 与 HTML 内嵌 JSON 中往返精确一致，且切片序列化不输出 null。
func TestJSONAndHTMLRoundTripConsistency(t *testing.T) {
	special := "a&<>\"'b\u2028c\u2029d\u202ee"
	cases := []struct {
		name string
		rep  *report.Report
	}{
		{
			name: "empty-nil-slices",
			rep:  &report.Report{Version: "0.1", GeneratedAt: "now"},
		},
		{
			name: "special-and-multiloc",
			rep: &report.Report{
				Version: "1.2.3-" + special, GeneratedAt: "2026-12-26T00:00:00Z",
				Warnings: []string{"warn &<>" + special, "second"},
				Stats: report.Stats{
					Sources: 2, Chunks: 3, RawHits: 10, EffectiveHits: 7,
					Findings: 3, TotalFindings: 3, VisibleEffectiveHits: 7,
					ByType: map[string]int{"类型甲": 2, "类型乙": 1},
				},
				Findings: []*engine.Finding{
					{
						Fingerprint: "fp1", RuleID: "r1", Type: "类型甲", Tier: "A",
						Value: special + "\n第二行", Confidence: 99, Count: 5, LocationsTruncated: true,
						Meta: map[string]string{"k": "v<>&"},
						Locations: []engine.Location{
							{Source: "s1", Line: 12, Column: 34, Context: "ctx\n多行 <b>", ReqURL: "https://example.test/?a=1&b=2"},
							{Source: "s2", Line: 0, Column: 0, Context: "", ReqURL: ""},
						},
					},
					{
						Fingerprint: "fp2", RuleID: "r2", Type: "类型甲", Tier: "B",
						Value: "v2", Confidence: 60, Count: 1, Meta: map[string]string{},
						Locations: []engine.Location{{Source: "s3", Line: 1, Column: 1, Context: "c", ReqURL: "http://127.0.0.1/"}},
					},
					{
						Fingerprint: "fp3", RuleID: "r3", Type: "类型乙", Tier: "C",
						Value: "v3", Confidence: 20, Count: 1, Meta: nil,
					},
				},
			},
		},
	}

	locFieldsEqual := func(a, b []engine.Location) bool {
		if len(a) != len(b) {
			return false
		}
		for i := range a {
			x, y := a[i], b[i]
			if x.Line != y.Line || x.Column != y.Column || x.Context != y.Context ||
				x.ReqURL != y.ReqURL || x.Source != y.Source {
				return false
			}
		}
		return true
	}
	assertConsistent := func(t *testing.T, label string, src, dec *report.Report) {
		t.Helper()
		if dec.Version != src.Version || dec.GeneratedAt != src.GeneratedAt {
			t.Errorf("%s Version/GeneratedAt 不一致", label)
		}
		if !reflect.DeepEqual(dec.Stats, src.Stats) {
			t.Errorf("%s Stats 不一致:\n got=%+v\nwant=%+v", label, dec.Stats, src.Stats)
		}
		if len(dec.Warnings) != len(src.Warnings) {
			t.Errorf("%s Warnings 长度不一致: %d vs %d", label, len(dec.Warnings), len(src.Warnings))
		}
		if len(dec.Findings) != len(src.Findings) {
			t.Fatalf("%s Findings 数量不一致: %d vs %d", label, len(dec.Findings), len(src.Findings))
		}
		for i, sf := range src.Findings {
			df := dec.Findings[i]
			if df.RuleID != sf.RuleID || df.Value != sf.Value || df.Type != sf.Type ||
				df.Count != sf.Count || df.Confidence != sf.Confidence || !locFieldsEqual(df.Locations, sf.Locations) {
				t.Errorf("%s Finding[%d] 字段不一致:\n got=%+v\nwant=%+v", label, i, df, sf)
			}
		}
	}
	assertNoNullSlices := func(t *testing.T, data []byte) {
		t.Helper()
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(data, &raw); err != nil {
			t.Fatalf("解析原始 JSON: %v", err)
		}
		if string(raw["findings"]) == "null" || len(raw["findings"]) == 0 {
			t.Errorf("JSON findings 不应为 null: %s", raw["findings"])
		}
		if w, ok := raw["warnings"]; ok && string(w) == "null" {
			t.Errorf("JSON warnings 不应显式为 null")
		}
		var items []map[string]json.RawMessage
		if err := json.Unmarshal(raw["findings"], &items); err != nil {
			t.Fatalf("findings 不是数组: %v", err)
		}
		for i, it := range items {
			if string(it["locations"]) == "null" || len(it["locations"]) == 0 {
				t.Errorf("Finding[%d] locations 不应为 null: %s", i, it["locations"])
			}
		}
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var jb bytes.Buffer
			if err := report.RenderJSON(&jb, tc.rep); err != nil {
				t.Fatalf("RenderJSON: %v", err)
			}
			var jDec report.Report
			if err := json.Unmarshal(jb.Bytes(), &jDec); err != nil {
				t.Fatalf("JSON Unmarshal: %v", err)
			}
			assertNoNullSlices(t, jb.Bytes())
			assertConsistent(t, "JSON", tc.rep, &jDec)

			// 调用方结构不应被归一化过程改写。
			if tc.rep.Findings == nil && len(tc.rep.Findings) != 0 {
				t.Fatal("调用方 Findings 被修改")
			}

			var hb bytes.Buffer
			if err := report.RenderHTML(&hb, tc.rep); err != nil {
				t.Fatalf("RenderHTML: %v", err)
			}
			page := hb.String()
			inner := coreExtractReportData(t, page)
			if strings.ContainsAny(inner, "<>&") {
				t.Errorf("HTML 内嵌 JSON 含未转义 <>&")
			}
			assertNoNullSlices(t, []byte(inner))
			var hDec report.Report
			if err := json.Unmarshal([]byte(inner), &hDec); err != nil {
				t.Fatalf("HTML report-data Unmarshal: %v", err)
			}
			assertConsistent(t, "HTML", tc.rep, &hDec)
			if !reflect.DeepEqual(hDec.Stats, jDec.Stats) || len(hDec.Findings) != len(jDec.Findings) {
				t.Errorf("HTML 与 JSON 解析结果不一致")
			}
			coreCheckCSPNonce(t, page)
			// 检查 HTML 内嵌 JS 对数组的防御与页面 script 数量。
			shell := strings.Replace(page, inner, "", 1)
			if strings.Count(strings.ToLower(shell), "<script") != 2 {
				t.Errorf("HTML script 标签数量异常")
			}
			for _, bad := range []string{"src=", "href=", "<img", "<link", "<iframe"} {
				if strings.Contains(shell, bad) {
					t.Errorf("HTML 壳包含外部资源属性 %q", bad)
				}
			}
		})
	}
}

// TestMarkdownTextTableStatsAndCompleteness 核对 Markdown/Text/Table 统计与明细条数一致。
func TestMarkdownTextTableStatsAndCompleteness(t *testing.T) {
	longVal := strings.Repeat("s3cr3tValue0123456789", 12) // 264 字节长值，Text 不应按列宽截断
	rep := &report.Report{
		Version: "test", GeneratedAt: "now",
		Stats: report.Stats{
			Sources: 2, Chunks: 4, RawHits: 9, EffectiveHits: 9,
			Findings: 3, TotalFindings: 3, VisibleEffectiveHits: 9,
			ByType: map[string]int{"类型A": 2, "类型B": 1},
		},
		Findings: []*engine.Finding{
			{RuleID: "rule_a1", Type: "类型A", Tier: "A", Value: "val_a1", Confidence: 90, Count: 4, Locations: []engine.Location{{Source: "f1", Line: 1, Column: 2}}},
			{RuleID: "rule_a2", Type: "类型A", Tier: "B", Value: longVal, Confidence: 80, Count: 3, Locations: []engine.Location{{Source: "f2", Line: 2, Column: 3}, {Source: "f3"}}},
			{RuleID: "rule_b1", Type: "类型B", Tier: "C", Value: "val_b1", Confidence: 50, Count: 2, Locations: []engine.Location{}},
		},
	}

	var mdBuf, txtBuf, tabBuf bytes.Buffer
	if err := report.RenderMarkdown(&mdBuf, rep); err != nil {
		t.Fatal(err)
	}
	report.RenderText(&txtBuf, rep)
	report.RenderTable(&tabBuf, rep)
	md, txt, tab := mdBuf.String(), txtBuf.String(), tabBuf.String()

	if !strings.Contains(md, "去重后 3 条") {
		t.Errorf("Markdown 统计行不符")
	}
	mdRows := regexp.MustCompile(`(?m)^\| \d+ \| `).FindAllString(md, -1)
	if len(mdRows) != 3 {
		t.Errorf("Markdown 明细行数=%d，期望 3", len(mdRows))
	}
	if n := strings.Count(md, "\n### ["); n != 3 {
		t.Errorf("Markdown 出处小节数=%d，期望 3", n)
	}

	if !strings.Contains(txt, "去重后 3 条") {
		t.Errorf("Text 统计行不符")
	}
	txtItems := regexp.MustCompile(`(?m)^\[\d+\] `).FindAllString(txt, -1)
	if len(txtItems) != 3 {
		t.Errorf("Text 明细条数=%d，期望 3", len(txtItems))
	}
	if !strings.Contains(txt, longVal) {
		t.Errorf("Text 导出不应按宽度截断原始 Value")
	}

	if !strings.Contains(tab, "去重后 3 条") {
		t.Errorf("Table 统计行不符")
	}
	tabRows := 0
	for _, line := range strings.Split(tab, "\n") {
		for _, r := range []string{"rule_a1", "rule_a2", "rule_b1"} {
			if strings.Contains(line, r) {
				tabRows++
			}
		}
	}
	if tabRows != 3 {
		t.Errorf("Table 明细行数=%d，期望 3", tabRows)
	}

	sumByType := 0
	for _, v := range rep.Stats.ByType {
		sumByType += v
	}
	if sumByType != rep.Stats.Findings {
		t.Errorf("sum(ByType)=%d != Stats.Findings=%d", sumByType, rep.Stats.Findings)
	}
	for k, v := range map[string]int{"类型A": 2, "类型B": 1} {
		if rep.Stats.ByType[k] != v {
			t.Errorf("ByType[%s]=%d 期望 %d", k, rep.Stats.ByType[k], v)
		}
	}
}

// TestLargeReportRenderingStability 5,000 条 Finding（每条 2 个位置）四种大文本格式
// 线性渲染完整性验证（行数、条数、读回字段完整且无 O(n²) 退化）。
func TestLargeReportRenderingStability(t *testing.T) {
	const n = 5000
	findings := make([]*engine.Finding, n)
	byType := map[string]int{}
	for i := 0; i < n; i++ {
		typ := fmt.Sprintf("类型%d", i%5)
		byType[typ]++
		findings[i] = &engine.Finding{
			Fingerprint: fmt.Sprintf("fp%08d", i),
			RuleID:      fmt.Sprintf("rule_%d", i%50),
			Type:        typ, Tier: "A", Value: fmt.Sprintf("secret-value-%08d", i),
			Confidence: 90, Count: 2,
			Locations: []engine.Location{
				{Source: "src1", Line: i + 1, Column: 1, Context: "ctx-a"},
				{Source: "src2", Line: i + 2, Column: 2, Context: "ctx-b"},
			},
		}
	}
	rep := &report.Report{
		Version: "bench", GeneratedAt: "now",
		Stats: report.Stats{
			Sources: 2, Chunks: 2, RawHits: 2 * n, EffectiveHits: 2 * n,
			Findings: n, TotalFindings: n, VisibleEffectiveHits: 2 * n, ByType: byType,
		},
		Findings: findings,
	}

	var js, csvOut, md, htmlOut bytes.Buffer
	start := time.Now()
	if err := report.RenderJSON(&js, rep); err != nil {
		t.Fatal(err)
	}
	tJSON := time.Since(start)

	start = time.Now()
	if err := report.RenderCSV(&csvOut, rep); err != nil {
		t.Fatal(err)
	}
	tCSV := time.Since(start)

	start = time.Now()
	if err := report.RenderMarkdown(&md, rep); err != nil {
		t.Fatal(err)
	}
	tMD := time.Since(start)

	start = time.Now()
	if err := report.RenderHTML(&htmlOut, rep); err != nil {
		t.Fatal(err)
	}
	tHTML := time.Since(start)

	t.Logf("5000 Findings 渲染耗时: JSON=%v (%d B), CSV=%v (%d B), MD=%v (%d B), HTML=%v (%d B)",
		tJSON, js.Len(), tCSV, csvOut.Len(), tMD, md.Len(), tHTML, htmlOut.Len())
	for name, d := range map[string]time.Duration{"JSON": tJSON, "CSV": tCSV, "MD": tMD, "HTML": tHTML} {
		if d > 15*time.Second {
			t.Errorf("%s 渲染耗时异常（疑似 O(n²)）: %v", name, d)
		}
	}

	var dec report.Report
	if err := json.Unmarshal(js.Bytes(), &dec); err != nil || len(dec.Findings) != n {
		t.Fatalf("大报告 JSON 读回失败: err=%v len=%d", err, len(dec.Findings))
	}
	if dec.Findings[n-1].Value != fmt.Sprintf("secret-value-%08d", n-1) {
		t.Errorf("大报告 JSON 末尾值不一致")
	}

	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(csvOut.Bytes(), []byte{0xEF, 0xBB, 0xBF})))
	recs, err := r.ReadAll()
	if err != nil {
		t.Fatalf("大报告 CSV ReadAll 报错: %v", err)
	}
	if len(recs) != 1+2*n {
		t.Errorf("大报告 CSV 行数=%d，期望 %d", len(recs), 1+2*n)
	}
	if len(recs) > 0 {
		for i := 1; i < len(recs); i += 1000 {
			if len(recs[i]) != len(recs[0]) {
				t.Fatalf("大报告 CSV 第 %d 行列数 %d != %d", i, len(recs[i]), len(recs[0]))
			}
		}
	}

	if c := strings.Count(md.String(), "\n### ["); c != n {
		t.Errorf("大报告 Markdown 出处条数=%d，期望 %d", c, n)
	}
	if c := len(regexp.MustCompile(`(?m)^\| \d+ \| `).FindAllString(md.String(), -1)); c != n {
		t.Errorf("大报告 Markdown 明细行数=%d，期望 %d", c, n)
	}

	inner := coreExtractReportData(t, htmlOut.String())
	var hDec report.Report
	if err := json.Unmarshal([]byte(inner), &hDec); err != nil || len(hDec.Findings) != n {
		t.Fatalf("大报告 HTML 内嵌数据读回失败: err=%v len=%d", err, len(hDec.Findings))
	}
}
