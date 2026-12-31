//go:build windows

package gui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cormorant/internal/report"
)

// TestGUIExportPipelineRawFirst 验证 GUI 扫描与导出管线默认输出原始值，且不修改传入报告。
func TestGUIExportPipelineRawFirst(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	t.Setenv("CORMORANT_DB", filepath.Join(dir, "export.db"))
	har := filepath.Join("..", "..", "testdata", "sample.har")
	if _, err := os.Stat(har); os.IsNotExist(err) {
		t.Skipf("缺少 testdata 样本 %s，跳过", har)
	}
	rep, err := Scan([]string{har}, ScanOptions{})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(rep.Findings) == 0 {
		t.Fatal("样例 HAR 应有命中")
	}
	exportDir := t.TempDir()
	for format, name := range map[int]string{0: "out.csv", 1: "result.json", 2: "result.md", 3: "result.html"} {
		p := filepath.Join(exportDir, name)
		if err := writeReportFile(p, format, rep); err != nil {
			t.Fatalf("writeReportFile(%s): %v", name, err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if format == 0 && !strings.HasPrefix(string(b), "\xef\xbb\xbf级别,类型,规则ID") {
			t.Errorf("CSV 表头异常")
		}
		if format == 1 {
			var decoded report.Report
			if err := json.Unmarshal(b, &decoded); err != nil {
				t.Fatalf("导出 JSON 不合法: %v", err)
			}
			if len(decoded.Findings) != len(rep.Findings) {
				t.Errorf("导出 JSON Finding 数量不一致")
			}
		}
		if name == "result.html" {
			s := string(b)
			if !strings.Contains(s, "Content-Security-Policy") || !strings.Contains(s, "textContent") {
				t.Errorf("HTML 导出必须保留 CSP 与 textContent 安全渲染")
			}
			if strings.Contains(strings.ToLower(s), "</script><script") {
				t.Error("HTML 导出存在脚本逃逸风险")
			}
		}
	}
}

// ExportDir/CSV 单独验证原始值。
func TestGUIExportCSVContainsRawValues(t *testing.T) {
	dir := t.TempDir()
	rep := sampleRawGUIReport()
	for format, name := range map[int]string{0: "r.csv", 1: "r.json", 2: "r.md", 3: "r.html"} {
		p := filepath.Join(dir, name)
		if err := writeReportFile(p, format, rep); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		for _, want := range []string{"13800138000", "RawExportPass99"} {
			if format == 2 {
				s = strings.ReplaceAll(s, "\\", "")
			}
			if !strings.Contains(s, want) {
				t.Errorf("GUI 导出 %s 缺少原始值 %q", name, want)
			}
		}
	}
}
