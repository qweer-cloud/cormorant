//go:build windows

package gui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cormorant/internal/app"
)

// TestRawFirstGUIDetailAndCSVPreserveRaw 复用原 URL/DSN 测试输入，验证 GUI 详情与 CSV
// 导出完整保留原始敏感内容（Raw-First），告警摘要正常且不含脱敏提示。
func TestRawFirstGUIDetailAndCSVPreserveRaw(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	t.Setenv("CORMORANT_DB", filepath.Join(dir, "cormorant.db"))
	rt, err := app.Open(app.Options{DBPath: filepath.Join(dir, "cormorant.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	ctx := context.Background()
	text := "mysql://GUIDSNSUSERSECRET:GUIDSNSSTART@db.corp.internal:3306/prod?signature=GUIDSNSQUERYSECRET phone 13912345678\n" +
		"https://mybucket.s3.amazonaws.com/v1/GUIOSSPATHSECRET#GUIOSSFRAGSECRET phone 13912345679\n" +
		"custom_token=GUICUSTOMCONF phone 13912345683"
	res, err := rt.RunScan(ctx, app.ScanRequest{Name: "gui-raw-c1", Texts: []app.TextInput{{Path: "<text>", Text: text}}})
	if err != nil {
		t.Fatal(err)
	}
	var detail strings.Builder
	for _, f := range res.Report.Findings {
		detail.WriteString(detailTextFor(f))
	}
	detailStr := detail.String()
	for _, s := range []string{"13912345678", "GUIDSNSUSERSECRET", "GUIDSNSQUERYSECRET", "GUICUSTOMCONF"} {
		if !strings.Contains(detailStr, s) {
			t.Errorf("GUI 详情应包含原始敏感内容 %q:\n%s", s, detailStr)
		}
	}

	csvPath := filepath.Join(t.TempDir(), "gui-raw.csv")
	if err := ExportCSV(res.Report.Findings, csvPath); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(csvPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "13912345678") || strings.Contains(string(b), "139****5678") {
		t.Errorf("GUI CSV 默认应包含原始手机号而非掩码: %s", string(b)[:min(len(b), 300)])
	}

	hist, err := rt.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	histCSV := filepath.Join(t.TempDir(), "hist-raw.csv")
	if err := ExportCSV(hist.Findings, histCSV); err != nil {
		t.Fatal(err)
	}
	hb, _ := os.ReadFile(histCSV)
	if !strings.Contains(string(hb), "13912345678") {
		t.Errorf("GUI 历史 CSV 应包含原始手机号")
	}
	line := appendWarningsSummary("扫描完成", []string{"entries[1] 损坏已跳过", "entries[2] 损坏已跳过"})
	if !strings.Contains(line, "解析告警 2 条") || !strings.Contains(line, "entries[1]") {
		t.Errorf("GUI 告警摘要异常: %q", line)
	}
}
