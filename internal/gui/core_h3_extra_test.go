//go:build windows

package gui

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cormorant/internal/app"
	"cormorant/internal/report"
)

func h3xGUIJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// TestRawFirstCoreH3GUIViewsAndExports 覆盖 GUI 默认预览、详情、会话、历史与导出全为原始内容。
func TestRawFirstCoreH3GUIViewsAndExports(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	dbPath := filepath.Join(dir, "gui-h3.db")
	rt, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	const (
		mobile   = "13958274160"
		pw       = "GuiP@ssw0rd%7788"
		urlToken = "UrlQuerySecret77889900"
		rawURL   = "https://api.example.cn/api/orders/detail?token=" + urlToken + "&page=2"
	)
	har := fmt.Sprintf(`{"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":%s,"headers":[{"name":"X-Auth","value":"password=%s"}]},"response":{"status":200,"content":{"mimeType":"application/json","text":"{\"mobile\":\"%s\"}"}}}]}}`,
		h3xGUIJSON(rawURL), pw, mobile)
	harPath := filepath.Join(dir, "gui.har")
	if err := os.WriteFile(harPath, []byte(har), 0o600); err != nil {
		t.Fatal(err)
	}
	txtPath := filepath.Join(dir, "gui.txt")
	if err := os.WriteFile(txtPath, []byte(`{"mobile":"`+mobile+`","password":"`+pw+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	secrets := []string{mobile, pw, urlToken}

	run, err := rt.Start(context.Background(), app.ScanRequest{Name: "gui-h3", InputPaths: []string{txtPath, harPath}})
	if err != nil {
		t.Fatal(err)
	}
	if err := run.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	res, err := run.Result(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// 1) 默认预览（applyFilter 不带任何脱敏配置）：s.current 与报告源一致且详情含原始秘密。
	s := &appState{rt: rt, run: run, rep: res.Report, model: &resultModel{}}
	s.applyFilter()
	if len(s.current) != len(res.Report.Findings) || len(s.current) == 0 {
		t.Fatalf("默认预览 Finding 数应与报告源一致: current=%d report=%d", len(s.current), len(res.Report.Findings))
	}
	rawVal, rawDetail, rawLoc := false, false, false
	for _, f := range s.current {
		for _, sec := range secrets {
			if strings.Contains(f.Value, sec) {
				rawVal = true
			}
			if strings.Contains(detailTextFor(f), sec) {
				rawDetail = true
			}
		}
		for _, l := range f.Locations {
			if strings.Contains(l.Context, pw) || strings.Contains(l.Context, mobile) || strings.Contains(l.ReqURL, urlToken) {
				rawLoc = true
			}
		}
	}
	if !rawVal || !rawDetail || !rawLoc {
		t.Errorf("默认 GUI 视图应展示原始值/详情/位置内容: val=%v detail=%v loc=%v", rawVal, rawDetail, rawLoc)
	}
	// resultModel 第 5 列（值）直接显示原始 Value。
	m := &resultModel{}
	m.SetFindings(s.current)
	foundColRaw := false
	for r := 0; r < m.RowCount(); r++ {
		if v, ok := m.Value(r, 5).(string); ok && (strings.Contains(v, mobile) || strings.Contains(v, pw)) {
			foundColRaw = true
		}
	}
	if !foundColRaw {
		t.Error("GUI 表格值列应显示原始 Finding 值")
	}

	// 2) 四种 GUI 导出格式默认全部包含原始值。
	exportDir := filepath.Join(dir, "exp")
	if err := os.MkdirAll(exportDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for fi, name := range []string{"csv", "json", "md", "html"} {
		outP := filepath.Join(exportDir, "raw-"+name)
		repOut := &report.Report{Version: "t", Stats: s.rep.Stats, Findings: s.filterFindings(s.activeFindings())}
		if err := writeReportFile(outP, fi, repOut); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(outP)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{mobile, pw, urlToken} {
			chk := string(b)
			if fi == 2 {
				chk = strings.ReplaceAll(chk, "\\", "")
			}
			if !strings.Contains(chk, want) {
				t.Errorf("GUI %s 默认导出缺少原始值 %q", name, want)
			}
		}
	}

	// 3) 历史任务 TaskReport -> GUI 默认视图含原始内容。
	histRep, err := rt.TaskReport(ctx, run.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	hs := &appState{rt: rt, taskID: run.TaskID, rep: histRep, model: &resultModel{}, history: true}
	hs.applyFilter()
	histFoundRaw := false
	for _, f := range hs.current {
		if strings.Contains(f.Value, pw) || strings.Contains(detailTextFor(f), pw) {
			histFoundRaw = true
		}
	}
	if !histFoundRaw {
		t.Error("GUI 历史默认视图应包含原始密码")
	}

	// 4) Session 快照 Value 与 Location.Context/ReqURL 直接为原始内容。
	sessURL, sessCtx := false, false
	for _, sf := range res.Session.Findings {
		for _, l := range sf.Locations {
			if strings.Contains(l.ReqURL, urlToken) {
				sessURL = true
			}
			if strings.Contains(l.Context, pw) || strings.Contains(l.Context, mobile) {
				sessCtx = true
			}
		}
	}
	if !sessURL || !sessCtx {
		t.Errorf("Session Location 原始 Context/ReqURL 不完整: url=%v ctx=%v", sessURL, sessCtx)
	}
}
