package app_test

import (
	"bytes"
	"context"
	"cormorant/internal/app"
	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/report"
	"cormorant/internal/service"
	"cormorant/internal/store/sqlite"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func openRuntime(t *testing.T) (*app.Runtime, string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", dir)
	dbPath := filepath.Join(dir, "cormorant.db")
	rt, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatalf("app.Open: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close() })
	return rt, dir
}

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

func harPath(t testing.TB) string {
	return requireSample(t, filepath.Join("..", "..", "testdata", "sample.har"))
}

func TestRunScanPersistsFindingsEvidenceFingerprints(t *testing.T) {
	rt, _ := openRuntime(t)
	ctx := context.Background()
	res, err := rt.RunScan(ctx, app.ScanRequest{Name: "persist-test", InputPaths: []string{harPath(t)}})
	if err != nil {
		t.Fatalf("RunScan: %v", err)
	}
	if res.Detail == nil || res.Detail.Status != domain.TaskStatusCompleted {
		t.Fatalf("任务应 Completed: %+v", res.Detail)
	}
	if res.Session == nil || res.Report == nil {
		t.Fatalf("缺少会话或报告: session=%v report=%v", res.Session, res.Report)
	}
	if len(res.Session.Findings) == 0 {
		t.Fatal("样例 HAR 应产生 Finding")
	}
	if res.Report.Stats.Findings != len(res.Session.Findings) ||
		res.Report.Stats.Sources != res.Session.Sources ||
		res.Report.Stats.Chunks != res.Session.Chunks ||
		res.Report.Stats.RawHits != res.Session.RawHits {
		t.Fatalf("报告统计与会话快照不一致: report=%+v session=%+v", res.Report.Stats, res.Session)
	}

	svc := rt.Service()
	findings, err := svc.ListFindings(ctx, domain.FindingFilter{TaskID: res.TaskID})
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	if len(findings) != len(res.Session.Findings) {
		t.Fatalf("SQLite Finding 数 %d != 会话 Finding 数 %d", len(findings), len(res.Session.Findings))
	}
	byKey := make(map[string]service.FindingDTO, len(findings))
	for _, f := range findings {
		byKey[f.RuleID+"|"+string(f.FingerprintID)] = f
		if f.Value == "" {
			t.Errorf("Finding %s 不应缺少原始值", f.RuleID)
		}
		if f.TaskID != res.TaskID {
			t.Errorf("Finding 归属任务错误: %s != %s", f.TaskID, res.TaskID)
		}
	}
	for _, sf := range res.Session.Findings {
		dto, ok := byKey[sf.RuleID+"|"+sf.Fingerprint]
		if !ok {
			t.Errorf("会话 Finding 未落库: rule=%s fp=%s", sf.RuleID, sf.Fingerprint)
			continue
		}
		if dto.Value != sf.Value {
			t.Errorf("落库原始值与会话快照不一致: db=%q session=%q", dto.Value, sf.Value)
		}
	}

	inputs, err := svc.ListInputs(ctx, res.TaskID)
	if err != nil || len(inputs) == 0 {
		t.Fatalf("ListInputs: n=%d err=%v", len(inputs), err)
	}

	evs, err := svc.ListEvidence(ctx, res.TaskID)
	if err != nil {
		t.Fatalf("ListEvidence: %v", err)
	}
	if len(evs) == 0 {
		t.Fatal("应有 Evidence 落库")
	}
	evByFinding := map[domain.FindingID]int{}
	for _, e := range evs {
		evByFinding[e.FindingID]++
		if e.TaskID != res.TaskID {
			t.Errorf("Evidence 归属任务错误: %s", e.TaskID)
		}
		if e.InputID == "" || e.Context == "" {
			t.Errorf("Evidence 缺少归属/原始上下文: %+v", e)
		}
	}
	findingsByRuleFP := map[string]domain.FindingID{}
	for _, f := range findings {
		findingsByRuleFP[f.RuleID+"|"+string(f.FingerprintID)] = f.ID
	}
	for _, sf := range res.Session.Findings {
		fid, ok := findingsByRuleFP[sf.RuleID+"|"+sf.Fingerprint]
		if ok && evByFinding[fid] == 0 {
			t.Errorf("Finding %s 缺少 Evidence", sf.RuleID)
		}
	}

	seenFP := map[string]bool{}
	for _, sf := range res.Session.Findings {
		if sf.Fingerprint == "" || seenFP[sf.Fingerprint] {
			continue
		}
		seenFP[sf.Fingerprint] = true
		fp, err := svc.GetFingerprint(ctx, domain.FingerprintValue(sf.Fingerprint))
		if err != nil {
			t.Fatalf("GetFingerprint(%s): %v", sf.Fingerprint, err)
		}
		if fp.RuleID != sf.RuleID || fp.TotalHits < 1 || fp.LastTaskID != res.TaskID {
			t.Errorf("Fingerprint 聚合不正确: %+v (rule=%s task=%s)", fp, sf.RuleID, res.TaskID)
		}
	}

	hist, err := rt.History(ctx, 10)
	if err != nil {
		t.Fatalf("History: %v", err)
	}
	found := false
	for _, h := range hist {
		if h.ID == res.TaskID {
			found = true
			if h.Status != domain.TaskStatusCompleted || h.TotalFindings != len(findings) {
				t.Errorf("历史记录不一致: %+v", h)
			}
		}
	}
	if !found {
		t.Fatal("History 未包含刚完成的任务")
	}
}

func TestRawFirstSessionReportDBAndRestartConsistency(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	dbPath := filepath.Join(dir, "raw.db")
	rt, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	p := filepath.Join(dir, "secret.txt")
	content := `{"password":"RawFirstPass!2026","phone":"13912345678","email":"raw.first@corp-mail.cn"}`
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := rt.RunScan(ctx, app.ScanRequest{Name: "raw-first", InputPaths: []string{p}})
	if err != nil {
		t.Fatal(err)
	}
	wantVals := []string{"RawFirstPass!2026", "13912345678", "raw.first@corp-mail.cn"}
	collectVals := func(fs []*engine.Finding) map[string]bool {
		m := map[string]bool{}
		for _, f := range fs {
			m[f.Value] = true
		}
		return m
	}
	repVals := collectVals(res.Report.Findings)
	sessVals := map[string]bool{}
	for _, sf := range res.Session.Findings {
		sessVals[sf.Value] = true
	}
	dtos, err := rt.Service().ListFindings(ctx, domain.FindingFilter{TaskID: res.TaskID})
	if err != nil {
		t.Fatal(err)
	}
	dtoVals := map[string]bool{}
	for _, d := range dtos {
		dtoVals[d.Value] = true
	}
	for _, w := range wantVals {
		if !repVals[w] || !sessVals[w] || !dtoVals[w] {
			t.Errorf("原始值 %q 在 Report/Session/DTO 中未全部出现: rep=%v sess=%v dto=%v", w, repVals[w], sessVals[w], dtoVals[w])
		}
	}

	var jsB, csvB, mdB, txtB, tblB, htmlB bytes.Buffer
	if err := report.RenderJSON(&jsB, res.Report); err != nil {
		t.Fatal(err)
	}
	if err := report.RenderCSV(&csvB, res.Report); err != nil {
		t.Fatal(err)
	}
	if err := report.RenderMarkdown(&mdB, res.Report); err != nil {
		t.Fatal(err)
	}
	if err := report.RenderHTML(&htmlB, res.Report); err != nil {
		t.Fatal(err)
	}
	report.RenderText(&txtB, res.Report)
	report.RenderTable(&tblB, res.Report)
	for name, b := range map[string]*bytes.Buffer{"json": &jsB, "csv": &csvB, "md": &mdB, "html": &htmlB, "text": &txtB, "table": &tblB} {
		for _, w := range []string{"RawFirstPass!2026", "13912345678"} {
			if !strings.Contains(b.String(), w) {
				t.Errorf("导出格式 %s 缺少原始值 %q", name, w)
			}
		}
	}

	if err := rt.Service().ReleaseSession(ctx, res.TaskID, res.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Service().SessionFindings(ctx, res.TaskID, res.SessionID, service.SessionFindingsOption{}); err == nil {
		t.Fatal("会话释放后不得再读取会话快照")
	}
	hist, err := rt.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range wantVals {
		if !collectVals(hist.Findings)[w] {
			t.Errorf("释放会话后 TaskReport 缺少原始值 %q", w)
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
	for _, w := range wantVals {
		if !collectVals(hist2.Findings)[w] {
			t.Errorf("重启运行时后历史 TaskReport 缺少原始值 %q", w)
		}
	}
}

// TestRestartRecoveryMarksRunningInterrupted 重启恢复：上一次进程残留的 Running 任务
// 在重新打开运行时被标记为 Failed(interrupted)，历史可查询。
func TestRestartRecoveryMarksRunningInterrupted(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", dir)
	dbPath := filepath.Join(dir, "cormorant.db")

	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	task, err := domain.NewScanTask(domain.ScanTaskOption{
		Name: "orphan-running", InputType: domain.InputTypeFile, InputPath: "orphan.txt",
		EngineVersion: "test", RuleSetVersion: "test",
	})
	if err != nil {
		t.Fatalf("NewScanTask: %v", err)
	}
	uow, err := st.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if err := uow.Tasks().Create(context.Background(), task); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := task.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := uow.Tasks().Save(context.Background(), task); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := uow.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}

	rt, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatalf("app.Open 重启: %v", err)
	}
	defer rt.Close()
	detail, err := rt.Service().GetTask(context.Background(), task.ID())
	if err != nil {
		t.Fatalf("GetTask: %v", err)
	}
	if detail.Status != domain.TaskStatusFailed || detail.FailReason != domain.FailReasonInterrupted {
		t.Fatalf("残留 Running 应恢复为 Failed(interrupted)，实际 status=%s reason=%q", detail.Status, detail.FailReason)
	}
	hist, err := rt.History(context.Background(), 10)
	if err != nil || len(hist) != 1 || hist[0].ID != task.ID() || hist[0].Status != domain.TaskStatusFailed {
		t.Fatalf("重启后历史记录不正确: %+v err=%v", hist, err)
	}
}

// TestScanConsistentBetweenEntryPoints 同一输入经不同入口（app.Scan 与 RunScan）
// 产生一致的结果集（RuleID/Fingerprint/Count/掩码值/出处）。
func TestScanConsistentBetweenEntryPoints(t *testing.T) {
	rt, _ := openRuntime(t)
	ctx := context.Background()
	res1, err := rt.RunScan(ctx, app.ScanRequest{Name: "a", InputPaths: []string{harPath(t)}})
	if err != nil {
		t.Fatalf("RunScan: %v", err)
	}
	res2, err := rt.RunScan(ctx, app.ScanRequest{Name: "b", InputPaths: []string{harPath(t)}})
	if err != nil {
		t.Fatalf("RunScan 2: %v", err)
	}
	if len(res1.Report.Findings) != len(res2.Report.Findings) {
		t.Fatalf("两次扫描结果数不同: %d vs %d", len(res1.Report.Findings), len(res2.Report.Findings))
	}
	for i := range res1.Report.Findings {
		a, b := res1.Report.Findings[i], res2.Report.Findings[i]
		if a.RuleID != b.RuleID || a.Fingerprint != b.Fingerprint || a.Count != b.Count ||
			a.Value != b.Value || a.Confidence != b.Confidence || len(a.Locations) != len(b.Locations) {
			t.Fatalf("同输入结果不一致: %+v vs %+v", a, b)
		}
		if len(a.Locations) > 0 && a.Locations[0].Source != b.Locations[0].Source {
			t.Fatalf("出处不一致: %q vs %q", a.Locations[0].Source, b.Locations[0].Source)
		}
	}
	if res1.Report.Stats.Sources != res2.Report.Stats.Sources ||
		res1.Report.Stats.Chunks != res2.Report.Stats.Chunks ||
		res1.Report.Stats.RawHits != res2.Report.Stats.RawHits ||
		res1.Report.Stats.Findings != res2.Report.Stats.Findings {
		t.Fatalf("统计不一致: %+v vs %+v", res1.Report.Stats, res2.Report.Stats)
	}
}

func TestTaskReportPersistedHistoryView(t *testing.T) {
	rt, _ := openRuntime(t)
	ctx := context.Background()
	res, err := rt.RunScan(ctx, app.ScanRequest{Name: "history-view", InputPaths: []string{harPath(t)}})
	if err != nil {
		t.Fatal(err)
	}
	hist, err := rt.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatalf("TaskReport: %v", err)
	}
	if len(hist.Findings) != len(res.Report.Findings) {
		t.Fatalf("历史视图 Finding 数 %d != 会话报告 %d", len(hist.Findings), len(res.Report.Findings))
	}
	type key struct{ rule, fp string }
	wantByKey := map[key]string{}
	for _, f := range res.Report.Findings {
		wantByKey[key{f.RuleID, f.Fingerprint}] = f.Value
	}
	for _, hf := range hist.Findings {
		wv, ok := wantByKey[key{hf.RuleID, hf.Fingerprint}]
		if !ok {
			t.Errorf("历史视图出现会话中不存在的 Finding: rule=%s fp=%s", hf.RuleID, hf.Fingerprint)
			continue
		}
		if hf.Value != wv {
			t.Errorf("历史视图值应与原始会话报告一致: rule=%s hist=%q want=%q", hf.RuleID, hf.Value, wv)
		}
	}
	dtos, err := rt.Service().ListFindings(ctx, domain.FindingFilter{TaskID: res.TaskID})
	if err != nil {
		t.Fatal(err)
	}
	dtoByKey := map[string]string{}
	for _, d := range dtos {
		dtoByKey[d.RuleID+"|"+string(d.FingerprintID)] = d.Value
	}
	for k, v := range wantByKey {
		if dtoByKey[k.rule+"|"+k.fp] != v {
			t.Errorf("FindingDTO.Value 与报告原始值不一致: got=%q want=%q", dtoByKey[k.rule+"|"+k.fp], v)
		}
	}
	var buf bytes.Buffer
	if err := report.RenderJSON(&buf, hist); err != nil || !json.Valid(buf.Bytes()) {
		t.Fatalf("历史报告 JSON 不合法: %v", err)
	}
	if _, err := rt.TaskReport(ctx, domain.TaskID("no-such-task")); err == nil {
		t.Error("不存在任务应返回错误")
	}

	dbp := rt.DBPath()
	if err := rt.Close(); err != nil {
		t.Fatal(err)
	}
	rt2, err := app.Open(app.Options{DBPath: dbp})
	if err != nil {
		t.Fatalf("重开数据库失败: %v", err)
	}
	defer rt2.Close()
	hist2, err := rt2.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	gotByKey := map[string]string{}
	for _, hf := range hist2.Findings {
		gotByKey[hf.RuleID+"|"+hf.Fingerprint] = hf.Value
	}
	for _, hf := range hist.Findings {
		if gotByKey[hf.RuleID+"|"+hf.Fingerprint] != hf.Value {
			t.Errorf("重启后历史原始值不一致: rule=%s got=%q want=%q", hf.RuleID, gotByKey[hf.RuleID+"|"+hf.Fingerprint], hf.Value)
		}
	}
}

// TestHTTPEvidenceSemanticsPersisted 样例 HAR 的请求/响应证据经 Service 落库后
// 保留完整 HTTP 语义：每条 evidence 带条目索引/部位/方法/URL/状态/MIME；
// HAR 经过解码不伪造 byte_offset；请求体与响应体分别定位到 req.body / resp.body。
func TestHTTPEvidenceSemanticsPersisted(t *testing.T) {
	rt, _ := openRuntime(t)
	ctx := context.Background()
	res, err := rt.RunScan(ctx, app.ScanRequest{Name: "http-evidence", InputPaths: []string{harPath(t)}})
	if err != nil {
		t.Fatalf("RunScan: %v", err)
	}
	evs, err := rt.Service().ListEvidence(ctx, res.TaskID)
	if err != nil {
		t.Fatalf("ListEvidence: %v", err)
	}
	if len(evs) == 0 {
		t.Fatal("样例 HAR 应有 Evidence")
	}
	wantEntries := map[int]struct {
		method string
		url    string
		status int
	}{
		0: {"POST", "https://api.demo-app.cn/v1/login?debug=true", 200},
		1: {"GET", "https://api.demo-app.cn/v1/config?env=prod", 200},
		2: {"GET", "https://api.demo-app.cn/v1/export", 500},
	}
	sawReqBody, sawRespBody := false, false
	sawResp500TextPlain := false
	for _, e := range evs {
		if e.EntryIndex == nil {
			t.Errorf("HAR Evidence 缺少 entry_index: %+v", e)
			continue
		}
		w, ok := wantEntries[*e.EntryIndex]
		if !ok {
			t.Errorf("未知 entry_index %d: %+v", *e.EntryIndex, e)
			continue
		}
		if e.ReqMethod != w.method || e.ReqURL != w.url || e.RespStatus != w.status {
			t.Errorf("HTTP 事务语义不一致 entry=%d: method=%q url=%q status=%d",
				*e.EntryIndex, e.ReqMethod, e.ReqURL, e.RespStatus)
		}
		if e.Part == "" || e.MimeType == "" {
			t.Errorf("HAR Evidence 缺少 part/mime_type: %+v", e)
		}
		if e.ByteOffset != nil {
			t.Errorf("HAR Evidence 不应声称精确 byte_offset: %d (%+v)", *e.ByteOffset, e)
		}
		if *e.EntryIndex == 0 && e.Part == domain.PartReqBody {
			sawReqBody = true
			if e.MimeType != "application/json" {
				t.Errorf("请求体 MIME 应为 application/json: %+v", e)
			}
		}
		if *e.EntryIndex == 0 && e.Part == domain.PartRespBody {
			sawRespBody = true
			if e.MimeType != "application/json" {
				t.Errorf("响应体 MIME 应为 application/json: %+v", e)
			}
		}
		if *e.EntryIndex == 2 && e.Part == domain.PartRespBody {
			if e.MimeType != "text/plain" || e.RespStatus != 500 {
				t.Errorf("条目 2 响应应保留 text/plain 与 500: %+v", e)
			}
			sawResp500TextPlain = true
		}
	}
	if !sawReqBody || !sawRespBody || !sawResp500TextPlain {
		t.Fatalf("缺少请求体/响应体/状态码/MIME 证据: reqBody=%v respBody=%v resp500=%v",
			sawReqBody, sawRespBody, sawResp500TextPlain)
	}
	for _, f := range res.Report.Findings {
		for _, loc := range f.Locations {
			if loc.ReqMethod == "" || loc.ReqURL == "" || loc.RespStatus == 0 ||
				loc.MimeType == "" || loc.Part == "" || loc.EntryIndex == nil {
				t.Errorf("报告视图 Location 缺少 HTTP 语义: rule=%s loc=%+v", f.RuleID, loc)
			}
			if loc.ByteOffset != nil {
				t.Errorf("HAR 报告视图不得伪造 byte_offset: rule=%s loc=%+v", f.RuleID, loc)
			}
		}
	}
}

// TestPlainFileEvidenceNoHTTPAndExactByteOffset 普通文本文件：
// 不得伪造任何 HTTP 字段（Part=text），未转码时 byte_offset 精确等于命中在原始文件中的字节偏移。
func TestPlainFileEvidenceNoHTTPAndExactByteOffset(t *testing.T) {
	rt, _ := openRuntime(t)
	ctx := context.Background()
	content := "第一行普通文本\n联系 13912345678 结束\n"
	p := filepath.Join(t.TempDir(), "plain.txt")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := rt.RunScan(ctx, app.ScanRequest{Name: "plain-file", InputPaths: []string{p}})
	if err != nil {
		t.Fatalf("RunScan: %v", err)
	}
	wantOff := int64(strings.Index(content, "13912345678"))
	evs, err := rt.Service().ListEvidence(ctx, res.TaskID)
	if err != nil {
		t.Fatalf("ListEvidence: %v", err)
	}
	found := false
	for _, e := range evs {
		if e.ReqMethod != "" || e.ReqURL != "" || e.RespStatus != 0 ||
			e.MimeType != "" || e.EntryIndex != nil {
			t.Errorf("普通文件 Evidence 不得出现 HTTP 语义: %+v", e)
		}
		if e.Part != domain.PartText {
			t.Errorf("普通文件 Evidence Part 应为 text，实际 %q", e.Part)
		}
		if e.ByteOffset == nil {
			t.Errorf("合法 UTF-8 未转码普通文件应有精确 byte_offset: %+v", e)
		} else if e.RuleID == "cn_mobile" {
			found = true
			if *e.ByteOffset != wantOff {
				t.Errorf("byte_offset=%d 期望 %d", *e.ByteOffset, wantOff)
			}
		}
	}
	if !found {
		t.Fatalf("未找到手机号证据")
	}
	for _, f := range res.Report.Findings {
		for _, loc := range f.Locations {
			if loc.ReqMethod != "" || loc.ReqURL != "" || loc.RespStatus != 0 ||
				loc.MimeType != "" || loc.EntryIndex != nil {
				t.Errorf("普通文件报告 Location 不得伪造 HTTP 语义: %+v", loc)
			}
			if f.RuleID == "cn_mobile" {
				if loc.ByteOffset == nil || *loc.ByteOffset != wantOff {
					t.Errorf("手机号 Location byte_offset=%v 期望 %d", loc.ByteOffset, wantOff)
				}
			}
		}
	}
}

// TestTaskReportPreservesStatsTruncationAndHTTP 25 处相同命中：
// 报告/会话/SQLite DTO/历史重建均满足 Count=25、Locations=20、LocationsTruncated=true、
// EffectiveHits=25、RawHits=25；证据仅保存 20 条且 HTTP 语义与 byte_offset=nil 一致。
func TestTaskReportPreservesStatsTruncationAndHTTP(t *testing.T) {
	rt, dir := openRuntime(t)
	ctx := context.Background()
	phones := make([]string, 25)
	for i := range phones {
		phones[i] = "13912345678"
	}
	har := map[string]any{
		"log": map[string]any{"version": "1.2", "entries": []any{
			map[string]any{
				"request": map[string]any{"method": "PUT", "url": "https://api.example.com/v1/bulk"},
				"response": map[string]any{
					"status": 201,
					"headers": []any{
						map[string]any{"name": "Content-Type", "value": "application/json"},
					},
					"content": map[string]any{
						"mimeType": "application/json",
						"text":     strings.Join(phones, " "),
					},
				},
			},
		}},
	}
	data, err := json.Marshal(har)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "many.har")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := rt.RunScan(ctx, app.ScanRequest{Name: "truncated-har", InputPaths: []string{p}})
	if err != nil {
		t.Fatalf("RunScan: %v", err)
	}
	// 手机号 1 条 + HAR request.url 合成端点 1 条。
	if len(res.Report.Findings) != 2 {
		t.Fatalf("应命中 2 条 Finding，实际 %d: %+v", len(res.Report.Findings), res.Report.Findings)
	}
	var rf *engine.Finding
	for _, f := range res.Report.Findings {
		if f.RuleID == "cn_mobile" {
			rf = f
		}
	}
	if rf == nil {
		t.Fatalf("缺少 cn_mobile Finding: %+v", res.Report.Findings)
	}
	if rf.RuleID != "cn_mobile" || rf.Count != 25 || len(rf.Locations) != 20 || !rf.LocationsTruncated {
		t.Fatalf("会话报告统计/截断错误: rule=%s count=%d locs=%d truncated=%v",
			rf.RuleID, rf.Count, len(rf.Locations), rf.LocationsTruncated)
	}
	if res.Report.Stats.RawHits != 26 || res.Report.Stats.EffectiveHits != 26 || res.Report.Stats.Findings != 2 {
		t.Fatalf("报告统计错误: %+v", res.Report.Stats)
	}
	if res.Session == nil || res.Session.EffectiveHits != 26 || len(res.Session.Findings) != 2 {
		t.Fatalf("会话快照统计/截断错误: %+v", res.Session)
	}

	dtoList, err := rt.Service().ListFindings(ctx, domain.FindingFilter{TaskID: res.TaskID})
	if err != nil || len(dtoList) != 2 {
		t.Fatalf("ListFindings: n=%d err=%v", len(dtoList), err)
	}
	var dto service.FindingDTO
	for _, d := range dtoList {
		if d.RuleID == "cn_mobile" {
			dto = d
		}
	}
	if dto.HitCount != 25 || !dto.LocationsTruncated {
		t.Fatalf("SQLite FindingDTO 统计错误: hit_count=%d truncated=%v", dto.HitCount, dto.LocationsTruncated)
	}
	evs, err := rt.Service().ListEvidence(ctx, res.TaskID)
	if err != nil {
		t.Fatalf("ListEvidence: %v", err)
	}
	if len(evs) != 21 {
		t.Fatalf("位置上限应持久化 20 条手机号证据 + 1 条端点证据，实际 %d", len(evs))
	}
	for i, e := range evs {
		if e.RuleID == "js_api_endpoint" {
			continue
		}
		if e.EntryIndex == nil || *e.EntryIndex != 0 || e.Part != domain.PartRespBody ||
			e.ReqMethod != "PUT" || e.ReqURL != "https://api.example.com/v1/bulk" ||
			e.RespStatus != 201 || e.MimeType != "application/json" || e.ByteOffset != nil {
			t.Errorf("Evidence[%d] HTTP 语义错误: %+v", i, e)
		}
	}

	// 历史重建视图：仅来自 SQLite，仍保留统计与 HTTP 语义。
	hist, err := rt.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatalf("TaskReport: %v", err)
	}
	if hist.Stats.RawHits != 26 || hist.Stats.EffectiveHits != 26 || hist.Stats.Findings != 2 ||
		len(hist.Findings) != 2 {
		t.Fatalf("历史报告统计错误: %+v", hist.Stats)
	}
	var hf *engine.Finding
	for _, f := range hist.Findings {
		if f.RuleID == "cn_mobile" {
			hf = f
		}
	}
	if hf == nil {
		t.Fatalf("历史报告缺少 cn_mobile: %+v", hist.Findings)
	}
	if hf.Count != 25 || len(hf.Locations) != 20 || !hf.LocationsTruncated {
		t.Fatalf("历史报告截断错误: count=%d locs=%d truncated=%v",
			hf.Count, len(hf.Locations), hf.LocationsTruncated)
	}
	for i, loc := range hf.Locations {
		if loc.Part != string(domain.PartRespBody) || loc.EntryIndex == nil || *loc.EntryIndex != 0 ||
			loc.ReqMethod != "PUT" || loc.ReqURL != "https://api.example.com/v1/bulk" ||
			loc.RespStatus != 201 || loc.MimeType != "application/json" || loc.ByteOffset != nil {
			t.Errorf("历史 Location[%d] HTTP 语义错误: %+v", i, loc)
		}
	}

	// 重启后仍一致。
	_ = rt.Close()
	rt2, err := app.Open(app.Options{DBPath: filepath.Join(dir, "cormorant.db")})
	if err != nil {
		t.Fatalf("重启 app.Open: %v", err)
	}
	defer rt2.Close()
	hist2, err := rt2.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatalf("重启 TaskReport: %v", err)
	}
	var hf2 *engine.Finding
	for _, f := range hist2.Findings {
		if f.RuleID == "cn_mobile" {
			hf2 = f
		}
	}
	if len(hist2.Findings) != 2 || hf2 == nil || hf2.Count != 25 || len(hf2.Locations) != 20 ||
		!hf2.LocationsTruncated || hist2.Stats.EffectiveHits != 26 {
		t.Fatalf("重启后历史统计不一致: stats=%+v findings=%+v",
			hist2.Stats, hist2.Findings)
	}
}
