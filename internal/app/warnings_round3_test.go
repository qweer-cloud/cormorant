package app_test

import (
	"bytes"
	"context"
	"cormorant/internal/app"
	"cormorant/internal/domain"
	"cormorant/internal/report"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestL1Round3ProductionWarningsPersistAndDisplay 验证生产路径解析告警：
// Service 持久化、 Result/报告各渠道、历史任务重启后可查，且文件阈值/目录容错不静默。
func TestL1Round3ProductionWarningsPersistAndDisplay(t *testing.T) {
	rt, dir := openRuntime(t)
	ctx := context.Background()
	raw := `{"log":{"version":"1.2","entries":[` +
		`{"request":{"method":"GET","url":"https://ok.test/a"},"response":{"status":200,"content":{"mimeType":"text/plain","text":"phone 13912345678"}}},` +
		`"not-an-object",` +
		`{"foo":"bar"},` +
		`{"request":{"method":"GET","url":"https://ok.test/b"},"response":{"status":200,"content":{"mimeType":"text/plain","text":"phone 13912345679"}}}` +
		`]}}`
	harDir := t.TempDir()
	harPath := filepath.Join(harDir, "partial.har")
	if err := os.WriteFile(harPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := rt.RunScan(ctx, app.ScanRequest{Name: "warnings", InputPaths: []string{harPath}})
	if err != nil {
		t.Fatalf("RunScan: %v", err)
	}
	if res.Detail == nil || len(res.Detail.Warnings) == 0 {
		t.Fatalf("TaskDetail 应包含解析告警: %+v", res.Detail)
	}
	if res.Report == nil || len(res.Report.Warnings) == 0 {
		t.Fatal("Report 应包含解析告警")
	}
	warns := strings.Join(res.Report.Warnings, "\n")
	if !strings.Contains(warns, "entries[1]") || !strings.Contains(warns, "缺少 request/response") {
		t.Errorf("告警内容缺少损坏/缺失 entry 信息: %v", res.Report.Warnings)
	}
	var jb, tb, mb, hb, tab bytes.Buffer
	_ = report.RenderJSON(&jb, res.Report)
	report.RenderText(&tb, res.Report)
	_ = report.RenderMarkdown(&mb, res.Report)
	_ = report.RenderHTML(&hb, res.Report)
	report.RenderTable(&tab, res.Report)
	for name, out := range map[string]string{
		"json": jb.String(), "text": tb.String(), "md": mb.String(),
		"html": hb.String(), "table": tab.String(),
	} {
		switch name {
		case "json":
			if !strings.Contains(out, `"warnings"`) || !strings.Contains(out, "entries[1]") {
				t.Errorf("JSON 渠道未包含警告字段")
			}
		case "md":
			// Markdown 对 [ ] 做了转义。
			if !strings.Contains(out, "## 解析告警") || !strings.Contains(out, "缺少 request/response") {
				t.Errorf("md 渠道未展示解析告警")
			}
		default:
			if !strings.Contains(out, "entries[1]") || !strings.Contains(out, "解析告警") {
				t.Errorf("%s 渠道未展示解析告警", name)
			}
		}
	}
	// 落库字段与历史读取。
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "cormorant.db"))
	if err != nil {
		t.Fatal(err)
	}
	var warnsJSON sql.NullString
	if err := db.QueryRow(`SELECT warnings_json FROM scan_tasks WHERE id=?`, string(res.TaskID)).Scan(&warnsJSON); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if !warnsJSON.Valid || !strings.Contains(warnsJSON.String, "entries[1]") {
		t.Errorf("scan_tasks.warnings_json 未持久化告警: %v", warnsJSON)
	}
	hist, err := rt.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(hist.Warnings) == 0 || !strings.Contains(strings.Join(hist.Warnings, "\n"), "entries[1]") {
		t.Errorf("历史 TaskReport 未包含告警: %v", hist.Warnings)
	}
	detail, err := rt.Service().GetTask(ctx, res.TaskID)
	if err != nil || len(detail.Warnings) == 0 {
		t.Errorf("历史 TaskDetail 未包含告警: %+v err=%v", detail, err)
	}
	tasks, err := rt.History(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	foundSummaryWarn := false
	for _, tk := range tasks {
		if tk.ID == res.TaskID && len(tk.Warnings) > 0 {
			foundSummaryWarn = true
		}
	}
	if !foundSummaryWarn {
		t.Errorf("TaskSummary 列表未包含告警")
	}

	// 文本载荷告警（stdin HAR 解析层经由 app.TextInput.Warnings 传入）同样持久化。
	res2, err := rt.RunScan(ctx, app.ScanRequest{Name: "text-warn", Texts: []app.TextInput{{
		Path: "<stdin>", Text: "phone 13912345680", Warnings: []string{"stdin 解析告警样本 entries[7] 损坏"},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res2.Report.Warnings) == 0 || !strings.Contains(strings.Join(res2.Report.Warnings, "\n"), "entries[7]") {
		t.Errorf("文本载荷告警未进入报告: %v", res2.Report.Warnings)
	}

	// 目录扫描中损坏的 .har 不使整个任务失败，但告警必须可见。
	badDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(badDir, "broken.har"), []byte(`{"log":{"entries":[123,null]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badDir, "good.txt"), []byte("phone 13912345681"), 0o600); err != nil {
		t.Fatal(err)
	}
	res3, err := rt.RunScan(ctx, app.ScanRequest{Name: "dir", InputPaths: []string{badDir}})
	if err != nil {
		t.Fatalf("目录扫描不应因单个坏 HAR 失败: %v", err)
	}
	if len(res3.Report.Findings) == 0 {
		t.Errorf("目录中有效文件未扫描")
	}
	if len(res3.Report.Warnings) == 0 || !strings.Contains(strings.Join(res3.Report.Warnings, "\n"), "broken.har") {
		t.Errorf("目录扫描损坏 HAR 告警不可见: %v", res3.Report.Warnings)
	}

	// 关闭重开后历史任务仍可查看告警。
	if err := rt.Close(); err != nil {
		t.Fatal(err)
	}
	rt2, err := app.Open(app.Options{DBPath: filepath.Join(dir, "cormorant.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer rt2.Close()
	d2, err := rt2.Service().GetTask(ctx, res.TaskID)
	if err != nil || d2.Status != domain.TaskStatusCompleted || len(d2.Warnings) == 0 {
		t.Errorf("重启后历史任务告警丢失: %+v err=%v", d2, err)
	}
}
