package app_test

import (
	"bytes"
	"context"
	"cormorant/internal/app"
	"cormorant/internal/domain"
	"cormorant/internal/report"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

// TestSnapshotTruncationStatsAcrossChannels 小容量快照强制截断：
// 完整扫描统计与当前可见统计必须分字段表达，报告明确警告截断，
// JSON/Text/Markdown/表格/HTML 语义一致。
func TestSnapshotTruncationStatsAcrossChannels(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", dir)
	rt, err := app.Open(app.Options{
		DBPath:                    filepath.Join(dir, "cormorant.db"),
		SessionSnapshotLimitBytes: 1,
	})
	if err != nil {
		t.Fatalf("app.Open: %v", err)
	}
	defer rt.Close()
	ctx := context.Background()
	res, err := rt.RunScan(ctx, app.ScanRequest{
		Name:  "truncated",
		Texts: []app.TextInput{{Path: "<text>", Text: "联系 13912345678 和 13800138000"}},
	})
	if err != nil {
		t.Fatalf("RunScan: %v", err)
	}
	if res.Report == nil || res.Session == nil {
		t.Fatal("缺少报告或会话")
	}
	st := res.Report.Stats
	if !st.Truncated {
		t.Fatalf("小容量快照应标记 Truncated: %+v", st)
	}
	if st.Findings != 0 || len(res.Report.Findings) != 0 {
		t.Fatalf("1 字节上限应无可见 Finding: %+v", st)
	}
	if st.TotalFindings != 2 || st.DroppedFindingCount != 2 {
		t.Fatalf("总/丢弃 Finding 数错误: %+v", st)
	}
	if st.EffectiveHits != 2 || st.VisibleEffectiveHits != 0 {
		t.Fatalf("完整有效命中/可见有效命中必须区分: %+v", st)
	}
	if st.DroppedEffectiveHitCount != 2 || st.DroppedRawHitCount != 2 {
		t.Fatalf("Dropped 有效/原始命中统计错误: %+v", st)
	}
	if res.Session.DroppedFindingCount != 2 || res.Session.DroppedEffectiveHitCount != 2 ||
		res.Session.DroppedRawHitCount != 2 || res.Session.EffectiveHits != 2 {
		t.Fatalf("Session 截断字段错误: %+v", res.Session)
	}

	var jsonBuf bytes.Buffer
	if err := report.RenderJSON(&jsonBuf, res.Report); err != nil {
		t.Fatal(err)
	}
	js := jsonBuf.String()
	for _, want := range []string{
		`"truncated": true`, `"total_findings": 2`, `"findings": 0`,
		`"effective_hits": 2`, `"visible_effective_hits": 0`,
		`"dropped_finding_count": 2`, `"dropped_effective_hit_count": 2`,
		`"dropped_raw_hit_count": 2`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("JSON 缺少 %q:\n%s", want, js)
		}
	}
	var textBuf bytes.Buffer
	report.RenderText(&textBuf, res.Report)
	var mdBuf bytes.Buffer
	if err := report.RenderMarkdown(&mdBuf, res.Report); err != nil {
		t.Fatal(err)
	}
	var tableBuf bytes.Buffer
	report.RenderTable(&tableBuf, res.Report)
	var htmlBuf bytes.Buffer
	if err := report.RenderHTML(&htmlBuf, res.Report); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{
		"text": textBuf.String(), "md": mdBuf.String(), "table": tableBuf.String(),
	} {
		if !strings.Contains(out, "截断") {
			t.Errorf("%s 报告未明确提示快照截断:\n%s", name, out)
		}
		if strings.Contains(out, "未发现敏感信息") {
			t.Errorf("%s 截断为空时不得误报未发现敏感信息:\n%s", name, out)
		}
	}
	if !strings.Contains(htmlBuf.String(), "stats.truncated") ||
		!strings.Contains(htmlBuf.String(), `"truncated":true`) {
		t.Error("HTML 报告未传递截断状态")
	}
	// 历史报告来自 SQLite 全量 Finding（不依赖会话快照），应完整而非截断。
	hist, err := rt.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatalf("TaskReport: %v", err)
	}
	hs := hist.Stats
	if hs.Truncated || hs.Findings != 2 || hs.TotalFindings != 2 ||
		hs.EffectiveHits != 2 || hs.VisibleEffectiveHits != 2 || hs.DroppedFindingCount != 0 {
		t.Fatalf("历史报告应与截断会话区分（完整落库）: %+v", hs)
	}
	// 不截断时可见统计与完整统计一致。
	dir2 := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", dir2)
	rt2, err := app.Open(app.Options{DBPath: filepath.Join(dir2, "cormorant.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer rt2.Close()
	res2, err := rt2.RunScan(ctx, app.ScanRequest{
		Name:  "normal",
		Texts: []app.TextInput{{Path: "<text>", Text: "联系 13912345678"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	s2 := res2.Report.Stats
	if s2.Truncated || s2.StatsIncomplete || s2.Findings != 1 || s2.TotalFindings != 1 ||
		s2.EffectiveHits != 1 || s2.VisibleEffectiveHits != 1 || s2.DroppedFindingCount != 0 {
		t.Fatalf("正常报告统计异常: %+v", s2)
	}
}

func createLegacyV1DB(t *testing.T, path string) {
	t.Helper()
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	for _, q := range []string{
		`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL, note TEXT)`,
		`INSERT INTO schema_migrations(version, applied_at, note) VALUES(1,'2026-01-01T00:00:00.000000000Z','v1')`,
		`CREATE TABLE scan_tasks (
  id TEXT PRIMARY KEY, name TEXT, status TEXT NOT NULL, input_type TEXT NOT NULL, input_path TEXT,
  created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT,
  total_files INTEGER NOT NULL DEFAULT 0, scanned_files INTEGER NOT NULL DEFAULT 0,
  total_raw_hits INTEGER NOT NULL DEFAULT 0, total_findings INTEGER NOT NULL DEFAULT 0,
  engine_version TEXT NOT NULL, rule_set_version TEXT NOT NULL, config_snapshot TEXT,
  fail_reason TEXT, schema_version INTEGER NOT NULL)`,
		`CREATE TABLE scan_inputs (
  id TEXT PRIMARY KEY, task_id TEXT NOT NULL, path TEXT NOT NULL, sha256 TEXT NOT NULL,
  size_bytes INTEGER, encoding TEXT, chunk_kind TEXT, entry_index INTEGER)`,
		`CREATE TABLE findings (
  id TEXT PRIMARY KEY, task_id TEXT NOT NULL, fingerprint_id TEXT NOT NULL,
  rule_id TEXT NOT NULL, category TEXT, tier TEXT NOT NULL, match_confidence INTEGER NOT NULL,
  severity TEXT NOT NULL, validation_status TEXT NOT NULL, exposure_context TEXT,
  status TEXT NOT NULL, value_masked TEXT NOT NULL, value_enc BLOB, meta_json TEXT,
  placeholder INTEGER NOT NULL DEFAULT 0, tentative INTEGER NOT NULL DEFAULT 0,
  found_at TEXT NOT NULL, created_at TEXT NOT NULL)`,
		`CREATE TABLE evidence (
  id TEXT PRIMARY KEY, finding_id TEXT NOT NULL, task_id TEXT NOT NULL, input_id TEXT,
  source_sha256 TEXT, entry_index INTEGER, req_method TEXT, req_url TEXT, resp_status INTEGER,
  mime_type TEXT, part TEXT, json_path TEXT, line INTEGER, column INTEGER, byte_offset INTEGER,
  context_masked TEXT, rule_id TEXT, found_at TEXT NOT NULL)`,
		`INSERT INTO scan_tasks(id,name,status,input_type,input_path,created_at,started_at,finished_at,
  total_files,scanned_files,total_raw_hits,total_findings,engine_version,rule_set_version,config_snapshot,fail_reason,schema_version)
VALUES('LEGACYTASK','legacy','completed','file','old.har','2026-01-02T03:04:05.000000000Z','2026-01-02T03:04:05.000000000Z','2026-01-02T03:04:06.000000000Z',1,1,1,1,'v0.3.0','v1',NULL,NULL,1)`,
		`INSERT INTO scan_inputs(id,task_id,path,sha256,size_bytes,encoding,chunk_kind,entry_index)
VALUES('INPUTLEGACY','LEGACYTASK','old.har','deadbeef',10,'utf-8','har-entry',0)`,
		`INSERT INTO findings(id,task_id,fingerprint_id,rule_id,category,tier,match_confidence,severity,
  validation_status,exposure_context,status,value_masked,value_enc,meta_json,placeholder,tentative,found_at,created_at)
VALUES('FINDINGLEGACY','LEGACYTASK','FPLEGACY','cn_mobile','手机号','A',90,'high','format-valid','config','open',
  '139****5678',NULL,NULL,0,0,'2026-01-02T03:04:05.000000000Z','2026-01-02T03:04:05.000000000Z')`,
		`INSERT INTO evidence(id,finding_id,task_id,input_id,source_sha256,entry_index,req_method,req_url,resp_status,
  mime_type,part,json_path,line,column,byte_offset,context_masked,rule_id,found_at)
VALUES('EVLEGACY','FINDINGLEGACY','LEGACYTASK','INPUTLEGACY','deadbeef',0,'GET',
  'https://old.example.com/a?token=OLDLEGACYURLSECRET',200,'text/plain','req.url',NULL,1,1,NULL,
  'GET https://old.example.com/a?token=OLDLEGACYURLSECRET','cn_mobile','2026-01-02T03:04:05.000000000Z')`,
	} {
		if _, err := raw.Exec(q); err != nil {
			t.Fatalf("创建 v1 历史库失败: %v\nSQL: %s", err, q)
		}
	}
}

func TestLegacyV1FindingStatsUnknownAndRawRead(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", dir)
	dbPath := filepath.Join(dir, "cormorant.db")
	createLegacyV1DB(t, dbPath)
	rt, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatalf("app.Open(v1 legacy): %v", err)
	}
	defer rt.Close()
	ctx := context.Background()
	rep, err := rt.TaskReport(ctx, domain.TaskID("LEGACYTASK"))
	if err != nil {
		t.Fatalf("TaskReport: %v", err)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("旧 Finding 应保留: %d", len(rep.Findings))
	}
	f := rep.Findings[0]
	if !f.CountUnknown || f.Count != 0 {
		t.Fatalf("旧 Finding 不得伪造 Count: count=%d unknown=%v", f.Count, f.CountUnknown)
	}
	if !f.LocationsTruncatedUnknown || f.LocationsTruncated {
		t.Fatalf("旧 Finding 截断状态必须未知而非 false: truncated=%v unknown=%v", f.LocationsTruncated, f.LocationsTruncatedUnknown)
	}
	if f.Value != "139****5678" || len(f.Locations) != 1 {
		t.Fatalf("旧数据内容被破坏: value=%q locs=%d", f.Value, len(f.Locations))
	}
	if !strings.Contains(f.Locations[0].ReqURL, "token=OLDLEGACYURLSECRET") ||
		!strings.Contains(f.Locations[0].Context, "OLDLEGACYURLSECRET") {
		t.Fatalf("旧证据必须返回数据库实际存储内容: %+v", f.Locations[0])
	}
	st := rep.Stats
	if !st.StatsIncomplete || st.UnknownFindingCount != 1 || st.EffectiveHits != 0 ||
		st.VisibleEffectiveHits != 0 || st.Findings != 1 || st.TotalFindings != 1 || st.Truncated {
		t.Fatalf("历史报告统计不完整状态错误: %+v", st)
	}

	var jsonBuf bytes.Buffer
	if err := report.RenderJSON(&jsonBuf, rep); err != nil {
		t.Fatal(err)
	}
	js := jsonBuf.String()
	for _, want := range []string{
		`"count_unknown": true`, `"locations_truncated_unknown": true`,
		`"stats_incomplete": true`, `"unknown_finding_count": 1`, `"count": 0`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("历史 JSON 缺少 %q:\n%s", want, js)
		}
	}
	if !strings.Contains(js, "OLDLEGACYURLSECRET") {
		t.Error("历史 JSON 应包含数据库实际存储的 URL 原文")
	}
	var textBuf, htmlBuf bytes.Buffer
	report.RenderText(&textBuf, rep)
	if err := report.RenderHTML(&htmlBuf, rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(textBuf.String(), "OLDLEGACYURLSECRET") || !strings.Contains(htmlBuf.String(), "OLDLEGACYURLSECRET") {
		t.Error("文本与 HTML 报告也应原样输出历史 URL 内容")
	}
}
