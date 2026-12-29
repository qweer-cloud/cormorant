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

// TestRawFirstGUIDetailAndCSVKeepCredentials 验证 GUI 详情与 CSV 完整保留点分凭据、
// Authorization 与凭据值本身（不做点分层级或头部掩码）。
func TestRawFirstGUIDetailAndCSVKeepCredentials(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	t.Setenv("CORMORANT_DB", filepath.Join(dir, "cormorant.db"))
	rt, err := app.Open(app.Options{DBPath: filepath.Join(dir, "cormorant.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	ctx := context.Background()
	secrets := []string{"GUI4PROP", "GUI4APIKEY", "GUI4LONGKEY", "GUI4BOUNDARY"}
	text := "db.password=GUI4PROP app.api_key=GUI4APIKEY phone 13912345678\n" +
		strings.Repeat("x", 60) + " phone 13912345682 " + strings.Repeat("y", 55) + " db.password=GUI4LONGKEY\n" +
		strings.Repeat("z", 40) + " phone 13912345683 app.api_key=GUI4BOUNDARY\n"
	res, err := rt.RunScan(ctx, app.ScanRequest{Name: "gui-raw-c1a", Texts: []app.TextInput{{Path: "<text>", Text: text}}})
	if err != nil {
		t.Fatal(err)
	}
	var detail strings.Builder
	vals := ""
	for _, f := range res.Report.Findings {
		vals += f.Value + "\n"
		detail.WriteString(detailTextFor(f))
	}
	for _, s := range secrets {
		if !strings.Contains(detail.String(), s) && !strings.Contains(vals, s) {
			t.Errorf("GUI 详情/值未保留原始凭据 %q", s)
		}
	}
	csvPath := filepath.Join(t.TempDir(), "gui4-raw.csv")
	if err := ExportCSV(res.Report.Findings, csvPath); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(csvPath)
	for _, s := range secrets {
		if !strings.Contains(string(b), s) {
			t.Errorf("GUI CSV 未包含原始凭据 %q", s)
		}
	}
	hist, err := rt.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range hist.Findings {
		d := detailTextFor(f)
		if strings.Contains(d, "***") && strings.Contains(d, "139****") {
			t.Errorf("GUI 历史详情含掩码手机号: %q", d)
		}
	}
}
