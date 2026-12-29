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

// TestCoreJSAnalyzerGUIConsistency 验证 GUI 默认预览/详情/导出与 App Report 完全一致：
// 端点 URL 原始保留，Source 上下文中的秘密在 GUI 详情/预览/导出中默认可见；历史视图同样原始。
func TestCoreJSAnalyzerGUIConsistency(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	dbPath := filepath.Join(dir, "gui-js.db")
	rt, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	ctx := context.Background()

	const (
		secret = "GuiJsSecretVal9988"
		hdrTok = "GuiJsHeaderTok7766"
	)
	js := `fetch("/api/gui/v1/orders", {method: "POST", headers: {"X-Token": "` + hdrTok + `"}, body: JSON.stringify({password: "` + secret + `"})});`
	p := filepath.Join(dir, "gui-input.js")
	if err := os.WriteFile(p, []byte(js), 0o600); err != nil {
		t.Fatal(err)
	}
	run, err := rt.Start(ctx, app.ScanRequest{Name: "gui-js", InputPaths: []string{p}})
	if err != nil {
		t.Fatal(err)
	}
	if err := run.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	res, err := run.Result(ctx)
	if err != nil {
		t.Fatal(err)
	}

	s := &appState{rt: rt, run: run, rep: res.Report, model: &resultModel{}}
	s.applyFilter()
	foundJS := false
	for _, f := range s.current {
		if f.RuleID != "js_api_endpoint" {
			continue
		}
		foundJS = true
		d := detailTextFor(f)
		if !strings.Contains(f.Value, "/api/gui/v1/orders") {
			t.Errorf("GUI 端点 Value 异常: %q", f.Value)
		}
		if !strings.Contains(d, secret) || !strings.Contains(d, hdrTok) {
			t.Errorf("默认 GUI 详情应包含原始 Source 中的密码与 Header 秘密: detail=%q", d)
		}
		if strings.Contains(d, secret) && strings.Contains(d, "****") {
			t.Errorf("详情中原始秘密不应被掩码: %q", d)
		}
	}
	if !foundJS {
		t.Fatal("GUI 默认视图缺少 JS 端点")
	}

	// 四种导出格式均包含端点路径，且含 Context 的 JSON/Markdown 导出包含原始秘密。
	exportDir := t.TempDir()
	for fi, ext := range []string{"csv", "json", "md", "html"} {
		outP := filepath.Join(exportDir, "raw."+ext)
		if err := writeReportFile(outP, fi, res.Report); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(outP)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "/api/gui/v1/orders") {
			t.Errorf("GUI 导出 %s 应包含 JS 端点路径", ext)
		}
		if fi == 1 || fi == 2 {
			if !strings.Contains(string(b), secret) {
				t.Errorf("含上下文的导出 %s 应包含原始 Source 秘密 %q", ext, secret)
			}
		}
	}

	// 历史视图 TaskReport -> GUI 默认模型与详情包含原始秘密。
	hist, err := rt.TaskReport(ctx, run.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	hs := &appState{rt: rt, taskID: run.TaskID, rep: hist, model: &resultModel{}, history: true}
	hs.applyFilter()
	histFound := false
	for _, f := range hs.current {
		if f.RuleID == "js_api_endpoint" {
			histFound = true
			if !strings.Contains(detailTextFor(f), secret) {
				t.Errorf("GUI 历史 JS 详情应包含原始秘密 %q", secret)
			}
		}
	}
	if !histFound {
		t.Error("GUI 历史 JS 视图缺少端点")
	}
}
