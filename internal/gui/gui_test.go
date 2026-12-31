//go:build windows

package gui_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cormorant/internal/gui"
)

// requireSample 样本文件缺失时跳过测试（clone 未带 testdata 时不报错）；
// 样本存在但内容不对仍由各测试断言失败。
func requireSample(t testing.TB, path string) string {
	t.Helper()
	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Skipf("缺少 testdata 样本 %s，跳过", path)
	} else if err != nil {
		t.Fatal(err)
	}
	return path
}

func TestScanSampleHAR(t *testing.T) {
	rep, err := gui.Scan([]string{requireSample(t, filepath.Join("..", "..", "testdata", "sample.har"))}, gui.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Stats.Findings == 0 || len(rep.Findings) != rep.Stats.Findings {
		t.Fatalf("应命中样例 HAR，实际 stats=%+v findings=%d", rep.Stats, len(rep.Findings))
	}
	if rep.Stats.Sources == 0 || rep.Stats.RawHits < rep.Stats.Findings {
		t.Fatalf("统计不合理: %+v", rep.Stats)
	}
	for _, f := range rep.Findings {
		if len(f.Locations) == 0 {
			t.Errorf("%s 缺少出处", f.RuleID)
		}
	}
}

func TestExportCSV(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	t.Setenv("CORMORANT_DB", filepath.Join(dir, "gui-csv.db"))
	rep, err := gui.Scan([]string{requireSample(t, filepath.Join("..", "..", "testdata", "pos"))}, gui.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "result.csv")
	if err := gui.ExportCSV(rep.Findings, out); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if !strings.HasPrefix(s, "\xef\xbb\xbf级别,类型,规则ID") {
		t.Errorf("CSV 应有 BOM 与表头: %q", s[:min(len(s), 40)])
	}
	// Raw-First：默认 CSV 直接包含完整原始手机号，不含掩码值。
	if !strings.Contains(s, "cn_mobile") || !strings.Contains(s, "13800138000") || strings.Contains(s, "138****8000") {
		t.Errorf("Raw-First CSV 应输出原始手机号命中行: %s", s[:min(len(s), 400)])
	}

	// ExportDir 格式路径与非法格式校验。
	for idx := 0; idx < 4; idx++ {
		p, err := gui.ExportDir(dir, idx, rep.Findings)
		if err != nil || p == "" {
			t.Errorf("ExportDir(%d) 异常: p=%q err=%v", idx, p, err)
		}
	}
	if _, err := gui.ExportDir(dir, 99, rep.Findings); err == nil {
		t.Error("未知导出格式应返回错误")
	}
}
