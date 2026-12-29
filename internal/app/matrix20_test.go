package app_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"cormorant/internal/app"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMatrix20HARScenarios18(t *testing.T) {
	dir := t.TempDir()
	dbDir := filepath.Join(dir, "db")
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))

	mimes := []string{
		"application/javascript",
		"text/javascript; charset=utf-8",
		"application/ecmascript",
		"application/x-javascript",
	}
	const urlSecret = "MatrixHarToken777"
	entries := make([]any, 0, len(mimes))
	decodedBodies := make([]string, 0, len(mimes))
	for i, mime := range mimes {
		body := fmt.Sprintf("// entry %d 注释\nfetch(\"/api/har/m%d/orders?token=%s&page=1\", {headers:{\"X-Trace\":\"MatrixHdrTrace%d\"}});\n", i, i, urlSecret, i)
		decodedBodies = append(decodedBodies, body)
		if i%2 == 0 {
			var gz bytes.Buffer
			gw := gzip.NewWriter(&gz)
			if _, err := gw.Write([]byte(body)); err != nil {
				t.Fatal(err)
			}
			if err := gw.Close(); err != nil {
				t.Fatal(err)
			}
			entries = append(entries, map[string]any{
				"request": map[string]any{"method": "GET", "url": fmt.Sprintf("https://h.example.cn/a%d.js", i), "headers": []any{}},
				"response": map[string]any{
					"status":  200,
					"headers": []any{map[string]string{"name": "Content-Encoding", "value": "gzip"}},
					"content": map[string]any{"mimeType": mime, "text": base64.StdEncoding.EncodeToString(gz.Bytes()), "encoding": "base64"},
				},
			})
		} else {
			entries = append(entries, map[string]any{
				"request": map[string]any{"method": "GET", "url": fmt.Sprintf("https://h.example.cn/a%d.js", i), "headers": []any{}},
				"response": map[string]any{
					"status":  200,
					"headers": []any{},
					"content": map[string]any{"mimeType": mime, "text": base64.StdEncoding.EncodeToString([]byte(body)), "encoding": "base64"},
				},
			})
		}
	}
	hb, err := json.Marshal(map[string]any{"log": map[string]any{"version": "1.2", "entries": entries}})
	if err != nil {
		t.Fatal(err)
	}
	harPath := filepath.Join(dir, "matrix18.har")
	if err := os.WriteFile(harPath, hb, 0o600); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(dbDir, "m18.db")
	rt, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	run, err := rt.Start(ctx, app.ScanRequest{Name: "m18", InputPaths: []string{harPath}})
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

	jsFindings := 0
	for _, f := range res.Report.Findings {
		if f.RuleID != "js_api_endpoint" || f.Meta["match_type"] == "harRequest" {
			continue
		}
		jsFindings++
		l := f.Locations[0]
		if l.Part != "resp.body" || l.EntryIndex == nil || l.ByteOffset != nil {
			t.Errorf("HAR 元数据/ByteOffset 边界错误: %+v", l)
		}
		idx := *l.EntryIndex
		if idx < 0 || idx >= len(decodedBodies) {
			t.Fatalf("EntryIndex 越界: %d", idx)
		}
		if l.Path != fmt.Sprintf("entries[%d].response.body", idx) {
			t.Errorf("HAR Path 不符: got=%q", l.Path)
		}
		if l.Line != 2 || l.Column != 1 {
			t.Errorf("解码后 JS 行/列应以解码正文为基准: line=%d col=%d want 2:1", l.Line, l.Column)
		}
		if !strings.Contains(l.Context, "fetch(") || !strings.Contains(l.Context, urlSecret) {
			t.Errorf("Raw-First Source 上下文应包含 fetch 调用与原始 token: %q", l.Context)
		}
		if l.MimeType == "" || f.Meta["mime"] == "" {
			t.Errorf("MIME 未保留: loc=%q meta=%q", l.MimeType, f.Meta["mime"])
		}
	}
	if jsFindings != len(mimes) {
		t.Errorf("期望 %d 个不同 URL 的 JS 端点，实际 %d", len(mimes), jsFindings)
	}
	evs, err := rt.Service().ListEvidence(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range evs {
		if e.RuleID == "js_api_endpoint" && e.Part == "resp.body" {
			if !strings.Contains(e.Context, urlSecret) {
				t.Errorf("Raw-First JS Evidence.Context 应包含原始 URL token: %+v", e)
			}
			if e.ByteOffset != nil {
				t.Errorf("Evidence 不得持久化解码 JS 的伪造 ByteOffset: %+v", e)
			}
		}
	}
	if err := rt.Close(); err != nil {
		t.Fatal(err)
	}
	checkJSDBFiles(t, dbDir, []string{urlSecret})
}

func TestMatrix20DedupeAndAppDir19And20(t *testing.T) {
	dir := t.TempDir()
	inDir := filepath.Join(dir, "bundle-dir")
	if err := os.MkdirAll(inDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	dbDir := filepath.Join(dir, "db")
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dbDir, "m1920.db")

	jsA := `// 中文注释
fetch("/api/v1/shared?x=1", {headers: {"X-Auth": "MatrixDedupeHdr111"}});
fetch("/api/v1/shared?x=1");
`
	jsB := `axios.get("/api/v1/shared?x=1", {params: {y: "2"}});
fetch("/api/v1/shared?x=1", {method: "POST", body: JSON.stringify({pwd: "MatrixDedupePwd222"})});
`
	jsC := `axios.post("/api/v1/cjs-only", {cjsFlag: true});
`
	files := map[string]string{"a.js": jsA, "b.mjs": jsB, "c.cjs": jsC}
	for name, content := range files {
		p := filepath.Join(inDir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	rt, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	rtClosed := false
	defer func() {
		if !rtClosed {
			_ = rt.Close()
		}
	}()
	ctx := context.Background()
	run, err := rt.Start(ctx, app.ScanRequest{Name: "m19-20", InputPaths: []string{inDir}})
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

	secrets := []string{"MatrixDedupeHdr111", "MatrixDedupePwd222"}
	var getShared, postShared, cjsFinding int
	seenLineByFile := map[string]map[int]bool{}
	jsCtxAll := ""
	for _, f := range res.Report.Findings {
		if f.RuleID != "js_api_endpoint" {
			continue
		}
		for _, l := range f.Locations {
			jsCtxAll += l.Context + "\n"
		}
		if strings.Contains(f.Value, "***") {
			t.Errorf("App Report 端点 URL 不应含掩码: %q", f.Value)
		}
		switch f.Meta["method"] {
		case "GET":
			if f.Value == "/api/v1/shared?x=1" {
				getShared++
				if f.Count != 3 || len(f.Locations) != 3 {
					t.Errorf("跨调用方式/多位置应聚合 Count=3 locs=3: count=%d locs=%d", f.Count, len(f.Locations))
				}
				mt := f.Meta["match_types"]
				if !strings.Contains(mt, "fetch") || !strings.Contains(mt, "axios.get") {
					t.Errorf("match_types 应保留多种调用方式上下文: %q", mt)
				}
				if !strings.Contains(f.Meta["query_params"], "y") || !strings.Contains(f.Meta["query_params"], "x") {
					t.Errorf("合并后 query_params 应保留 x/y: %q", f.Meta["query_params"])
				}
				for _, l := range f.Locations {
					if seenLineByFile[l.Source] == nil {
						seenLineByFile[l.Source] = map[int]bool{}
					}
					if seenLineByFile[l.Source][l.Line] {
						t.Errorf("重复位置 Evidence 未区分: file=%s line=%d", l.Source, l.Line)
					}
					seenLineByFile[l.Source][l.Line] = true
					raw, rerr := os.ReadFile(l.Source)
					if rerr != nil {
						t.Errorf("回读源文件失败: %v", rerr)
					} else if l.ByteOffset == nil || *l.ByteOffset < 0 || *l.ByteOffset >= int64(len(raw)) {
						t.Errorf("ByteOffset 异常: %v", l.ByteOffset)
					}
				}
			}
		case "POST":
			if f.Value == "/api/v1/shared?x=1" {
				postShared++
				if f.Count != 1 {
					t.Errorf("POST 同路径独立 Finding 应 count=1: %d", f.Count)
				}
			}
			if f.Value == "/api/v1/cjs-only" {
				cjsFinding++
				if f.Meta["body_params"] != "cjsFlag" {
					t.Errorf(".cjs body_params 异常: %v", f.Meta)
				}
			}
		}
	}
	for _, s := range secrets {
		if !strings.Contains(jsCtxAll, s) {
			t.Errorf("默认 App JS 报告上下文汇合应包含原始秘密 %q", s)
		}
	}
	if getShared != 1 || postShared != 1 || cjsFinding != 1 {
		t.Errorf("聚合/独立端点计数异常: get=%d post=%d cjs=%d", getShared, postShared, cjsFinding)
	}

	secretHits := 0
	for _, f := range res.Report.Findings {
		if f.RuleID == "js_api_endpoint" {
			if f.Value == "MatrixDedupePwd222" {
				t.Error("JS Analyzer 将密码字面量作为 API 端点重复输出")
			}
			continue
		}
		if f.Value == "MatrixDedupePwd222" {
			secretHits++
		}
	}
	if secretHits != 1 {
		t.Errorf("body 密码秘密应由原 Secrets 规则独立命中 1 次，实际 %d", secretHits)
	}

	evs, err := rt.Service().ListEvidence(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	jsEv, wantPos := 0, 0
	for _, f := range res.Report.Findings {
		if f.RuleID == "js_api_endpoint" {
			wantPos += f.Count
		}
	}
	for _, e := range evs {
		if e.RuleID == "js_api_endpoint" {
			jsEv++
			if e.Line <= 0 || e.Column <= 0 || e.MimeType == "" {
				t.Errorf("持久化 Evidence 位置/MIME 不完整: %+v", e)
			}
		}
	}
	if jsEv != wantPos {
		t.Errorf("Evidence 持久化数应等于聚合前位置总数: ev=%d want=%d", jsEv, wantPos)
	}

	if err := rt.Close(); err != nil {
		t.Fatal(err)
	}
	rtClosed = true
	checkJSDBFiles(t, dbDir, secrets)
	rt2, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	hist, err := rt2.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	histCnt := 0
	for _, f := range hist.Findings {
		if f.RuleID == "js_api_endpoint" {
			histCnt++
		}
	}
	if histCnt != getShared+postShared+cjsFinding {
		t.Errorf("重开库历史报告 js_api_endpoint 数不一致: got=%d want=%d", histCnt, getShared+postShared+cjsFinding)
	}
	if err := rt2.Close(); err != nil {
		t.Fatal(err)
	}
	checkJSDBFiles(t, dbDir, secrets)
}
