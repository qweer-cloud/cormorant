package app_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"cormorant/internal/app"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func checkJSDBFiles(t *testing.T, dir string, secrets []string) {
	t.Helper()
	// Raw-First：提交到 SQLite 的原始值应真实写入主库或 WAL 文件（不规定 SHM 必须包含字符串）。
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var all []byte
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		b, rerr := os.ReadFile(filepath.Join(dir, ent.Name()))
		if rerr == nil {
			all = append(all, b...)
		}
	}
	for _, s := range secrets {
		if !bytes.Contains(all, []byte(s)) {
			t.Errorf("SQLite 主库/WAL 文件中应持久化原始值 %q", s)
		}
	}
}

func TestJSAnalyzerAppEndToEndAndSQLite(t *testing.T) {
	dir := t.TempDir()
	dbDir := filepath.Join(dir, "db")
	inDir := filepath.Join(dir, "inputs")
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(inDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	dbPath := filepath.Join(dbDir, "js.db")

	const (
		urlSecret  = "UrlTokSecret555"
		hdrSecret  = "HeaderAuthSecret777"
		bodySecret = "BodyPwdSecret888"
	)
	js1 := strings.Join([]string{
		`// 中文注释：接口列表`,
		`fetch("/api/v1/items?page=2&token=` + urlSecret + `", {headers: {"Authorization": "Bearer ` + hdrSecret + `", "X-Trace": "plainTrace"}});`,
		`fetch("/api/v1/items?page=2&token=` + urlSecret + `", {headers: {"Authorization": "Bearer ` + hdrSecret + `", "X-Trace": "plainTrace"}});`,
		`fetch("/api/v1/items", {method: "POST", body: JSON.stringify({username: "u", password: "` + bodySecret + `"})});`,
		`fetch("/api/v1/tpl/" + id + "/detail");`,
	}, "\n")
	js2 := `fetch("/api/v1/items?page=2&token=` + urlSecret + `", {headers: {"Authorization": "Bearer ` + hdrSecret + `"}});`
	f1 := filepath.Join(inDir, "app.js")
	f2 := filepath.Join(inDir, "extra.mjs")
	if err := os.WriteFile(f1, []byte(js1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f2, []byte(js2), 0o600); err != nil {
		t.Fatal(err)
	}
	secrets := []string{urlSecret, hdrSecret, bodySecret}

	rt, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	run, err := rt.Start(ctx, app.ScanRequest{Name: "js-e2e", InputPaths: []string{f1, f2}})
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
	taskID := res.TaskID

	getAgg, postCount := 0, 0
	for _, f := range res.Report.Findings {
		if f.RuleID != "js_api_endpoint" {
			continue
		}
		if f.Meta["method"] == "GET" && strings.Contains(f.Value, "/api/v1/items?") {
			getAgg++
			if f.Count != 3 || len(f.Locations) != 3 {
				t.Errorf("跨文件 GET 接口应聚合 Count=3 Locations=3: count=%d locs=%d value=%q", f.Count, len(f.Locations), f.Value)
			}
			if !strings.Contains(f.Value, "token="+urlSecret) || strings.Contains(f.Value, "token=***") {
				t.Errorf("Raw-First GET URL 必须保留完整原始 token 参数: %q", f.Value)
			}
		}
		if f.Meta["method"] == "POST" {
			postCount++
			if f.Count != 1 {
				t.Errorf("POST 应独立 1 次命中: count=%d", f.Count)
			}
			if !strings.Contains(f.Meta["body_params"], "password") {
				t.Errorf("POST body_params 应含参数名 password: %v", f.Meta)
			}
		}
		for k, v := range f.Meta {
			if strings.Contains(v, hdrSecret) {
				t.Errorf("Meta[%s] 不应混入 Header 原始值", k)
			}
		}
	}
	if getAgg != 1 || postCount != 1 {
		t.Errorf("GET/POST 数量异常: getAgg=%d post=%d", getAgg, postCount)
	}

	rawSourceSeen := false
	ctxSecrets := map[string]bool{}
	for _, f := range res.Report.Findings {
		if f.RuleID != "js_api_endpoint" {
			continue
		}
		for i, l := range f.Locations {
			var src string
			switch l.Source {
			case f1:
				src = js1
			case f2:
				src = js2
			default:
				continue
			}
			for _, s := range secrets {
				if strings.Contains(l.Context, s) {
					ctxSecrets[s] = true
				}
			}
			if strings.Contains(l.Context, hdrSecret) || strings.Contains(l.Context, bodySecret) {
				rawSourceSeen = true
			}
			if l.ByteOffset == nil {
				t.Errorf("普通 UTF-8 JS 文件 ByteOffset 不应为空")
				continue
			}
			off := int(*l.ByteOffset)
			if off < 0 || off+len(l.Context) > len(src) || src[off:off+len(l.Context)] != l.Context {
				t.Errorf("ByteOffset 未切回对应 Source: off=%d ctx=%q", off, l.Context)
			}
			if i == 0 {
				sb, err1 := strconv.Atoi(f.Meta["start_byte"])
				eb, err2 := strconv.Atoi(f.Meta["end_byte"])
				if err1 == nil && err2 == nil {
					if sb != off {
						t.Errorf("代表 Meta start_byte 与首位置 ByteOffset 不一致: sb=%d off=%d", sb, off)
					}
					if eb-sb != len(l.Context) {
						t.Errorf("代表 Meta end_byte 与首位置 Source 长度不一致: eb=%d sb=%d len=%d", eb, sb, len(l.Context))
					}
				}
			}
		}
	}
	if !rawSourceSeen {
		t.Error("Raw-First 默认 Location.Context 应包含原始 Source 中的凭据")
	}
	for _, s := range secrets {
		if !ctxSecrets[s] {
			t.Errorf("默认报告 Context 汇集中应包含原始秘密 %q", s)
		}
	}

	evs, err := rt.Service().ListEvidence(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	expectedEv, jsEv := 0, 0
	for _, f := range res.Report.Findings {
		if f.RuleID == "js_api_endpoint" {
			expectedEv += f.Count
		}
	}
	evCtx := ""
	for _, e := range evs {
		if e.RuleID != "js_api_endpoint" {
			continue
		}
		jsEv++
		evCtx += e.Context + "\n"
		if e.MimeType == "" || e.Line <= 0 || e.Column <= 0 || e.ByteOffset == nil {
			t.Errorf("Evidence 定位/MIME 不完整: %+v", e)
		}
	}
	for _, s := range secrets {
		if !strings.Contains(evCtx, s) {
			t.Errorf("持久化 Evidence DTO.Context 应包含原始 JS 秘密 %q", s)
		}
	}
	if jsEv != expectedEv {
		t.Errorf("Evidence 条数应与位置总数一致: ev=%d want=%d", jsEv, expectedEv)
	}
	if err := rt.Close(); err != nil {
		t.Fatal(err)
	}
	checkJSDBFiles(t, dbDir, secrets)

	rt2, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer rt2.Close()
	hist, err := rt2.TaskReport(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	histJS := 0
	histURLSeen := false
	for _, f := range hist.Findings {
		if f.RuleID != "js_api_endpoint" {
			continue
		}
		histJS++
		if strings.Contains(f.Value, urlSecret) {
			histURLSeen = true
		}
	}
	if histJS == 0 || !histURLSeen {
		t.Errorf("关闭重开后历史报告应保留原始 URL 参数: histJS=%d urlSeen=%v", histJS, histURLSeen)
	}
	histEvs, err := rt2.Service().ListEvidence(ctx, taskID)
	if err != nil || len(histEvs) == 0 {
		t.Fatalf("历史 Evidence 读取失败: %v", err)
	}
	histEvCtx := ""
	for _, e := range histEvs {
		histEvCtx += e.Context + "\n"
	}
	for _, s := range secrets {
		if !strings.Contains(histEvCtx, s) {
			t.Errorf("重开后历史 Evidence 应保留原始秘密 %q", s)
		}
	}
}

func maxInt0(a int) int {
	if a < 0 {
		return 0
	}
	return a
}
func minInt0(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestJSAnalyzerHARDecodedBase64GzipPositionsAndPersistence(t *testing.T) {
	dir := t.TempDir()
	dbDir := filepath.Join(dir, "db")
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	dbPath := filepath.Join(dbDir, "harjs.db")

	js := "// HAR gzip/base64 解码后的 JS\nfetch(\"/api/har/v1/orders/\" + orderId, {method: \"POST\", headers: {\"X-Auth\": \"HarHeaderSecret321\"}, body: JSON.stringify({secretField: \"HarBodySecret654\"})});\n"
	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	if _, err := gw.Write([]byte(js)); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString(gz.Bytes())
	har := map[string]any{"log": map[string]any{"version": "1.2", "entries": []any{
		map[string]any{
			"request": map[string]any{"method": "GET", "url": "https://app.example.cn/static/vendor.js", "headers": []any{}},
			"response": map[string]any{
				"status":  200,
				"headers": []any{map[string]string{"name": "Content-Type", "value": "application/javascript"}, map[string]string{"name": "Content-Encoding", "value": "gzip"}},
				"content": map[string]any{"mimeType": "application/javascript", "text": b64, "encoding": "base64"},
			},
		},
	}}}
	hb, err := json.Marshal(har)
	if err != nil {
		t.Fatal(err)
	}
	harPath := filepath.Join(dir, "decoded-js.har")
	if err := os.WriteFile(harPath, hb, 0o600); err != nil {
		t.Fatal(err)
	}

	rt, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	run, err := rt.Start(ctx, app.ScanRequest{Name: "har-js", InputPaths: []string{harPath}})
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
	secrets := []string{"HarHeaderSecret321", "HarBodySecret654"}
	foundRaw := false
	for _, f := range res.Report.Findings {
		if f.RuleID != "js_api_endpoint" || !strings.Contains(f.Value, "/api/har/v1/orders") {
			continue
		}
		foundRaw = true
		if f.Meta["method"] != "POST" || f.Meta["body_params"] != "secretField" || f.Meta["header_names"] != "X-Auth" {
			t.Errorf("HAR JS 参数提取异常: meta=%v", f.Meta)
		}
		for _, l := range f.Locations {
			if l.Part != "resp.body" || l.Path != "entries[0].response.body" || l.MimeType != "application/javascript" || l.EntryIndex == nil || *l.EntryIndex != 0 {
				t.Errorf("HAR 解码 JS Location 元数据不符: %+v", l)
			}
			if l.ByteOffset != nil {
				t.Errorf("HAR Base64/gzip 解码后不得伪造原始 HAR ByteOffset: %v", *l.ByteOffset)
			}
			if l.Line != 2 || l.Column != 1 {
				t.Errorf("HAR 解码 JS 行列应以解码后 JS 正文为基准: line=%d col=%d", l.Line, l.Column)
			}
			if !strings.Contains(l.Context, "/api/har/v1/orders") {
				t.Errorf("原始 Source Context 应可切出对应调用: %q", l.Context)
			}
		}
	}
	if !foundRaw {
		t.Fatal("HAR 解压解码后的 JS 响应未提取到端点")
	}

	evs, err := rt.Service().ListEvidence(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	evFound := false
	foundSecrets := map[string]bool{}
	for _, e := range evs {
		for _, s := range secrets {
			if strings.Contains(e.Context, s) {
				foundSecrets[s] = true
			}
		}
		if e.RuleID == "js_api_endpoint" && e.Part == "resp.body" {
			evFound = true
			if e.Part != "resp.body" || e.MimeType != "application/javascript" || e.EntryIndex == nil || e.ByteOffset != nil || e.Line != 2 {
				t.Errorf("HAR Evidence 持久化定位异常: %+v", e)
			}
		}
	}
	if !evFound {
		t.Error("HAR Evidence 中未保留 js_api_endpoint")
	}
	for _, s := range secrets {
		if !foundSecrets[s] {
			t.Errorf("Raw-First HAR Evidence.Context 应包含原始秘密 %q", s)
		}
	}
	taskID := res.TaskID
	if err := rt.Close(); err != nil {
		t.Fatal(err)
	}
	checkJSDBFiles(t, dbDir, secrets)
	rt2, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer rt2.Close()
	hist, err := rt2.TaskReport(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	histFound := false
	histCtxJoined := ""
	for _, f := range hist.Findings {
		if f.RuleID == "js_api_endpoint" {
			histFound = true
			for _, l := range f.Locations {
				histCtxJoined += l.Context + "\n"
			}
		}
	}
	if !histFound {
		t.Error("HAR 历史任务未保留 JS 端点")
	}
	for _, s := range secrets {
		if !strings.Contains(histCtxJoined, s) {
			t.Errorf("HAR 历史 TaskReport 上下文应包含原始秘密 %q", s)
		}
	}
}
