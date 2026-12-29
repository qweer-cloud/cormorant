package app_test

import (
	"bytes"
	"context"
	"cormorant/internal/app"
	"cormorant/internal/report"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fsnap struct {
	id, rule, value, raw, fp, ctx string
	count, offset                 int
	line, col                     int
}

func TestRawFirstReportRenderingDoesNotModifyPersistentData(t *testing.T) {
	rt, _ := openRuntime(t)
	ctx := context.Background()
	res, err := rt.RunScan(ctx, app.ScanRequest{
		Name:  "render-immut",
		Texts: []app.TextInput{{Path: "<text>", Text: `password="RenderKeepSecret99" mobile=13912345678`}},
	})
	if err != nil {
		t.Fatal(err)
	}
	before, err := rt.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	_ = report.RenderJSON(&bytes.Buffer{}, res.Report)
	_ = report.RenderCSV(&bytes.Buffer{}, res.Report)
	_ = report.RenderMarkdown(&bytes.Buffer{}, res.Report)
	_ = report.RenderHTML(&bytes.Buffer{}, res.Report)
	report.RenderText(&bytes.Buffer{}, res.Report)
	report.RenderTable(&bytes.Buffer{}, res.Report)
	after, err := rt.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	bj, _ := json.Marshal(before.Findings)
	aj, _ := json.Marshal(after.Findings)
	if !bytes.Equal(bj, aj) {
		t.Errorf("渲染报告不得改变数据库历史 Finding")
	}
	found := false
	for _, f := range after.Findings {
		if strings.Contains(f.Value, "RenderKeepSecret99") {
			found = true
		}
	}
	if !found {
		t.Errorf("历史报告 Finding.Value 应包含原始密码 RenderKeepSecret99")
	}
}

func TestRawFirstAppWarningsAndMetadataIntegrity(t *testing.T) {
	rt, _ := openRuntime(t)
	ctx := context.Background()
	const warnTok = "WarnSecretToken7788"
	harText := `{"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"https://example.com/?token=` + warnTok + `"},"response":{"status":200,"content":{"mimeType":"application/json","text":"{\"a\":1"}}}]`
	p := filepath.Join(t.TempDir(), "partial-warn.har")
	if err := os.WriteFile(p, []byte(harText), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := rt.RunScan(ctx, app.ScanRequest{Name: "warn-raw", InputPaths: []string{p}})
	if err != nil {
		t.Fatal(err)
	}
	hv, err := rt.HistoryView(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(hv) == 0 {
		t.Fatal("HistoryView 应有记录")
	}
	origPath := hv[0].InputPath
	hv[0].InputPath = "tampered-path"
	hv2, err := rt.HistoryView(ctx, 10)
	if err != nil || hv2[0].InputPath != origPath {
		t.Errorf("HistoryView 返回副本被篡改后污染了后续读取: %+v", hv2)
	}
	hist, err := rt.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	var jsB bytes.Buffer
	if err := report.RenderJSON(&jsB, hist); err != nil || !json.Valid(jsB.Bytes()) {
		t.Fatalf("历史报告 JSON 渲染异常: %v", err)
	}
	if !strings.Contains(jsB.String(), warnTok) {
		t.Errorf("历史报告 JSON 应包含原始 URL token %q", warnTok)
	}
}
