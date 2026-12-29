package app_test

import (
	"bytes"
	"context"
	"cormorant/internal/app"
	"cormorant/internal/report"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func h3xWriteHARFile(t *testing.T, dir, name string, entries []any) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{"log": map[string]any{"version": "1.2", "entries": entries}})
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func h3xReadDBBytes(dbPath string) map[string]string {
	out := map[string]string{}
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		b, err := os.ReadFile(dbPath + suffix)
		if err == nil {
			out[filepath.Base(dbPath+suffix)] = string(b)
		}
	}
	return out
}

func h3xRenderRawAll(t *testing.T, rep *report.Report) map[string]string {
	t.Helper()
	out := map[string]string{}
	var buf bytes.Buffer
	check := func(name string, fn func(io.Writer, *report.Report) error) {
		buf.Reset()
		if err := fn(&buf, rep); err != nil {
			t.Fatalf("render %s: %v", name, err)
		}
		out[name] = buf.String()
	}
	check("csv", report.RenderCSV)
	check("json", report.RenderJSON)
	check("md", report.RenderMarkdown)
	check("html", report.RenderHTML)
	buf.Reset()
	report.RenderText(&buf, rep)
	out["text"] = buf.String()
	buf.Reset()
	report.RenderTable(&buf, rep)
	out["table"] = buf.String()
	return out
}

func TestRawFirstAppViewsAndAllExports(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	dbPath := filepath.Join(dir, "h31-raw.db")
	rt, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const (
		tok   = "RawViewTok1234567890"
		pw    = "RawViewPass!99"
		phone = "13912345678"
	)
	harPath := h3xWriteHARFile(t, dir, "raw-view.har", []any{
		map[string]any{
			"request": map[string]any{"method": "GET", "url": "https://api.example.com/u?token=" + tok},
			"response": map[string]any{"status": 200, "content": map[string]any{
				"mimeType": "application/json", "text": `{"password":"` + pw + `","phone":"` + phone + `"}`,
			}},
		},
	})
	res, err := rt.RunScan(ctx, app.ScanRequest{Name: "raw-view", InputPaths: []string{harPath}})
	if err != nil {
		t.Fatal(err)
	}
	outs := h3xRenderRawAll(t, res.Report)
	for name, s := range outs {
		for _, raw := range []string{tok, pw, phone} {
			if name == "table" {
				pre := raw
				if len(pre) > 12 {
					pre = pre[:12]
				}
				if !strings.Contains(s, pre) {
					t.Errorf("table 缺少原始值列前缀 %q", pre)
				}
				continue
			}
			if !strings.Contains(strings.ReplaceAll(s, "\\", ""), raw) {
				t.Errorf("格式 %s 缺少原始值 %q", name, raw)
			}
		}
	}
	hist, err := rt.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	houts := h3xRenderRawAll(t, hist)
	for _, raw := range []string{tok, pw, phone} {
		if !strings.Contains(houts["json"], raw) || !strings.Contains(houts["csv"], raw) {
			t.Errorf("历史 TaskReport JSON/CSV 缺少原始值 %q", raw)
		}
	}
	if err := rt.Close(); err != nil {
		t.Fatal(err)
	}
	rt2, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer rt2.Close()
	hist2, err := rt2.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h3xRenderRawAll(t, hist2)["csv"], pw) {
		t.Errorf("重启后历史 CSV 导出未包含完整原始密码")
	}
	_ = h3xReadDBBytes
}

func TestRawFirstAppURLPersistenceAndBusinessPath(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	dbPath := filepath.Join(dir, "h32-url.db")
	rt, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	ctx := context.Background()
	secretURL := "https://api.example.cn/api/v1/export?token=Ab9xK2m7Secret&sign=Qz7wE4rT&next=/api/files/7f3a9c1e8b2d4f60718293a4b5c6d7e8"
	bizURL := "https://api.example.cn/api/v1/orders/100293/detail?page=2&pageSize=20&sort=asc"
	harPath := h3xWriteHARFile(t, dir, "urls.har", []any{
		map[string]any{
			"request":  map[string]any{"method": "GET", "url": secretURL},
			"response": map[string]any{"status": 200, "content": map[string]any{"mimeType": "application/json", "text": `{"password":"UrlBodySecret99"}`}},
		},
		map[string]any{
			"request":  map[string]any{"method": "GET", "url": bizURL},
			"response": map[string]any{"status": 200, "content": map[string]any{"mimeType": "application/json", "text": `{"password":"BizBodySecret88"}`}},
		},
	})
	res, err := rt.RunScan(ctx, app.ScanRequest{Name: "h32-url", InputPaths: []string{harPath}})
	if err != nil {
		t.Fatal(err)
	}
	evs, err := rt.Service().ListEvidence(ctx, res.TaskID)
	if err != nil || len(evs) == 0 {
		t.Fatalf("Evidence 应有数据: n=%d err=%v", len(evs), err)
	}
	reqURLSeen := map[string]bool{}
	for _, e := range evs {
		reqURLSeen[e.ReqURL] = true
	}
	if !reqURLSeen[secretURL] || !reqURLSeen[bizURL] {
		t.Errorf("Evidence.ReqURL 必须完整保存原始请求 URL（含全部查询参数）: secretSeen=%v bizSeen=%v", reqURLSeen[secretURL], reqURLSeen[bizURL])
	}
	hist, err := rt.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	hj := h3xRenderRawAll(t, hist)["json"]
	if !strings.Contains(hj, secretURL) || !strings.Contains(hj, bizURL) {
		t.Errorf("历史报告 JSON 应包含完整原始 ReqURL")
	}
}

func TestRawFirstAppCodeParameterPersistence(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	dbPath := filepath.Join(dir, "h3-code.db")
	rt, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	ctx := context.Background()
	urls := []string{
		"https://api.final-audit.cn/api/cb?token=8f3a2b1c&page=1",
		"https://api.final-audit.cn/api/cb?token=Ab9xK2m7&page=1",
		"https://api.final-audit.cn/api/cb?token=abcdef12&page=1",
		"https://api.final-audit.cn/api/cb?token=deadbeef&page=1",
		"https://api.final-audit.cn/api/cb?code=200&token=CodeTok200xyz&page=1",
	}
	entries := make([]any, 0, len(urls))
	for _, u := range urls {
		entries = append(entries, map[string]any{
			"request":  map[string]any{"method": "GET", "url": u},
			"response": map[string]any{"status": 200, "content": map[string]any{"mimeType": "application/json", "text": `{"password":"BodyCodePass123"}`}},
		})
	}
	harPath := h3xWriteHARFile(t, dir, "codes.har", entries)
	res, err := rt.RunScan(ctx, app.ScanRequest{Name: "code-params", InputPaths: []string{harPath}})
	if err != nil {
		t.Fatal(err)
	}
	evs, err := rt.Service().ListEvidence(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	reqSeen := map[string]bool{}
	for _, e := range evs {
		reqSeen[e.ReqURL] = true
	}
	for _, u := range urls {
		if !reqSeen[u] {
			t.Errorf("Evidence ReqURL 必须逐字节保留原始 URL: %q", u)
		}
	}
	hist, err := rt.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	hj := h3xRenderRawAll(t, hist)["json"]
	for _, u := range urls {
		if !strings.Contains(hj, u) {
			t.Errorf("历史报告 JSON 未包含完整原始 URL %q", u)
		}
	}
}
