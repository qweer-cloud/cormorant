//go:build windows

package gui

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cormorant/internal/engine"
)

// TestGUIDisplaySanitized GUI 展示层（表格/详情/导出）中和控制字符与双向文本（SEC-5），
// 同时保留原始敏感值内容本身。
func TestGUIDisplaySanitized(t *testing.T) {
	raw := "13912345678"
	f := &engine.Finding{
		Fingerprint: "fp\u202e123",
		RuleID:      "cn_mobile\u001b[31m",
		Type:        "手机\u202e号",
		Tier:        "B",
		Description: "说明\u2066注入\u2069",
		Value:       raw + "\u202e",
		Meta:        map[string]string{"k\u202e": "v\u001b"},
		Confidence:  85,
		Count:       1,
		Locations: []engine.Location{{
			Source:   "a\u202e.har",
			Path:     "entries[0].response.body\x1b",
			JSONPath: "x\u2066",
			Line:     1,
			Column:   2,
			Context:  "ctx\u202e\u001b[31m",
		}},
	}
	for _, s := range []string{
		cellText(f.Type), cellText(f.RuleID), cellText(f.Value),
		cellText(displayValue(f)), cellText(firstLocation(f)),
		safeDetail(f.Locations[0].Context),
	} {
		for _, bad := range []string{"\u202e", "\u2066", "\u2069", "\x1b", "\x07"} {
			if strings.Contains(s, bad) {
				t.Errorf("GUI 展示文本含未中和字符 %q: %q", bad, s)
			}
		}
	}
	if displayValue(f) != "13912345678 " {
		t.Errorf("默认应显示原始值（末尾 RLO 替换为空格），实际 %q", displayValue(f))
	}
}

// TestExportCSVFormulaAndControlNeutralized CSV 导出防公式注入与展示层中和（SEC-14/SEC-5），
// 保留 BOM 与原始值内容（公式字符加单引号前缀不属于脱敏）。
func TestExportCSVFormulaAndControlNeutralized(t *testing.T) {
	f := &engine.Finding{
		RuleID:     "generic",
		Type:       "=HYPERLINK(\"http://evil\")",
		Tier:       "C",
		Value:      "=1+1",
		Confidence: 40,
		Count:      1,
		Locations: []engine.Location{{
			Source:  "+evil\u202e.har",
			Path:    "-entries[0]",
			Line:    1,
			Column:  1,
			Context: "\x1b[31m=cmd",
		}},
	}
	out := filepath.Join(t.TempDir(), "r.csv")
	if err := ExportCSV([]*engine.Finding{f}, out); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(data), "\xef\xbb\xbf") {
		t.Fatal("CSV 应保留 UTF-8 BOM")
	}
	recs, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(data), "\xef\xbb\xbf"))).ReadAll()
	if err != nil {
		t.Fatalf("CSV 解析失败: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("应有表头+1 行数据，实际 %d", len(recs))
	}
	row := recs[1]
	for _, cell := range row {
		if strings.Contains(cell, "\u202e") || strings.Contains(cell, "\x1b") {
			t.Errorf("CSV 单元格含未中和字符: %q", cell)
		}
	}
	for i, cell := range row {
		trimmed := strings.TrimLeft(cell, " \t")
		if trimmed == "" {
			continue
		}
		switch trimmed[0] {
		case '=', '+', '-', '@':
			t.Errorf("第 %d 列仍以公式字符开头: %q", i, cell)
		}
	}
	if row[5] != "'=1+1" {
		t.Errorf("值列公式前缀防护异常: %q", row[5])
	}
	if !strings.HasPrefix(row[1], "'") {
		t.Errorf("类型列公式应被中和: %q", row[1])
	}
}

func TestGUISafeDetail(t *testing.T) {
	out := safeDetail("a\u202eb\x1b\nc")
	if strings.ContainsAny(out, "\u202e\x1b") {
		t.Fatalf("详情含未中和字符: %q", out)
	}
	if !strings.Contains(out, "\r\n") {
		t.Fatalf("详情应保留换行（\\r\\n）: %q", out)
	}
}
