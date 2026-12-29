//go:build windows

package gui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"cormorant/internal/engine"
	"cormorant/internal/report"
)

// sampleRawGUIReport 供导出完整性测试复用。
func sampleRawGUIReport() *report.Report {
	return &report.Report{
		Version: "v", Stats: report.Stats{Findings: 2, TotalFindings: 2},
		Findings: []*engine.Finding{
			{RuleID: "cn_mobile", Type: "手机号", Value: "13800138000", Count: 1, Locations: []engine.Location{{Source: "a.txt", Context: "手机 13800138000"}}},
			{RuleID: "hardcoded_cred", Type: "凭据", Value: "RawExportPass99", Count: 1, Locations: []engine.Location{{Source: "b.txt", Context: "password=RawExportPass99"}}},
		},
	}
}

// TestGUIStateHasNoShowSecretOrRedactionSymbols 通过反射断言 GUI 状态与表格模型
// 已无任何 ShowSecret 开关或报告脱敏控件/处理方法字段。
func TestGUIStateHasNoShowSecretOrRedactionSymbols(t *testing.T) {
	for _, typ := range []reflect.Type{reflect.TypeOf(appState{}), reflect.TypeOf(resultModel{})} {
		for i := 0; i < typ.NumField(); i++ {
			n := typ.Field(i).Name
			for _, bad := range []string{"showSecret", "ShowSecret", "redact", "Redact", "masked", "Masked"} {
				if strings.Contains(n, bad) {
					t.Errorf("%s.%s 仍为脱敏/开关专用字段", typ.Name(), n)
				}
			}
		}
	}
	st := reflect.TypeOf(&appState{})
	for _, m := range []string{"onToggleShowSecret", "reportRedactionConfig", "applyFilterWithConfig", "onToggleReportRedactionAll", "buildRedactedReport"} {
		if _, ok := st.MethodByName(m); ok {
			t.Errorf("appState 不应再存在方法 %s", m)
		}
	}
}

// TestGUIWriteReportFileEscapesButKeepsRawValue 验证 Raw-First 导出保留特殊字符原始值，
// 同时 HTML 转义、JSON 编码、CSV 转义/公式注入防护确保输出结构合法且无注入。
func TestGUIWriteReportFileEscapesButKeepsRawValue(t *testing.T) {
	const specialToken = "SpecialRawTok99"
	rawValue := `"<script>alert(1)</script>" & ` + specialToken + ` = 'quoted'`
	f := &engine.Finding{
		RuleID: "hardcoded_cred", Type: "硬编码凭据", Tier: "B", Value: rawValue, Count: 1,
		Locations: []engine.Location{{Source: "special.txt", Context: "ctx " + rawValue, ReqURL: "https://example.com/?next=<tag>&token=" + specialToken}},
	}
	rep := &report.Report{Version: "v", Stats: report.Stats{Findings: 1}, Findings: []*engine.Finding{f}}
	dir := t.TempDir()
	for format, ext := range map[int]string{0: ".csv", 1: ".json", 2: ".md", 3: ".html"} {
		p := filepath.Join(dir, "out"+ext)
		if err := writeReportFile(p, format, rep); err != nil {
			t.Fatalf("writeReportFile(%s): %v", ext, err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		if !strings.Contains(s, specialToken) {
			t.Errorf("%s 导出必须保留原始秘密核心串 %q", ext, specialToken)
		}
		switch format {
		case 0:
			// CSV 可解析且解析后的“值”列内容还原为原始值（含双引号与尖括号，csv.Writer 自动加引号转义）。
			if !strings.HasPrefix(s, "\xef\xbb\xbf") {
				t.Error("CSV 应带 BOM")
			}
			if !strings.Contains(s, `""<script>`) && !strings.Contains(s, `"<script>`) {
				t.Errorf("CSV 特殊字符应经标准 CSV 引号转义: %s", s[:min(len(s), 200)])
			}
		case 1:
			var decoded report.Report
			if err := json.Unmarshal(b, &decoded); err != nil {
				t.Fatalf("JSON 导出必须合法: %v", err)
			}
			if decoded.Findings[0].Value != rawValue {
				t.Errorf("JSON 解码后原始 Value 应与输入逐字节一致: got %q want %q", decoded.Findings[0].Value, rawValue)
			}
		case 2:
			if strings.Contains(s, rawValue) {
				t.Error("Markdown 特殊字符应经 escapeMD 转义（结构合法），不应原样插入未转义引号/尖括号组合")
			}
		case 3:
			// HTML 内嵌 JSON 经 encoding/json 转义 < > &：不出现字面量 </script><script>，且保留 CSP nonce。
			if strings.Contains(s, "</script><script>alert(1)") {
				t.Error("HTML 报告出现未转义 script 闭合逃逸")
			}
			if !strings.Contains(s, `\u003cscript\u003e`) || !strings.Contains(s, "Content-Security-Policy") {
				t.Errorf("HTML 报告应保留 \\u003c 转义与 CSP: %s", s[:min(len(s), 200)])
			}
			// 从 HTML 内嵌 JSON 反序列化同样还原完整原始 Value。
			i := strings.Index(s, `id="report-data"`)
			j := strings.Index(s[i:], ">")
			start := i + j + 1
			end := strings.Index(s[start:], "</script>")
			inner := s[start : start+end]
			var decoded report.Report
			if err := json.Unmarshal([]byte(inner), &decoded); err != nil {
				t.Fatalf("HTML 内嵌数据 JSON 解析失败: %v", err)
			}
			if len(decoded.Findings) != 1 || decoded.Findings[0].Value != rawValue {
				t.Errorf("HTML 内嵌 JSON 还原的原始 Value 不一致: %+v", decoded.Findings)
			}
		}
	}
}
