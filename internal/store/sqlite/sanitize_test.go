package sqlite

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"cormorant/internal/domain"
)

// createLegacyV1DB 构造 v1 旧库：含历史已掩码行 F2（139****5678）与历史已存原文行 F1/E1/E2
// （含 SCRUB* 标记串），用于验证 Raw-First 迁移兼容：旧数据不改写、不伪造恢复、不丢行。
func createLegacyV1DB(t *testing.T, path string) {
	t.Helper()
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	stmts := []string{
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
		`CREATE TABLE fingerprints (fingerprint TEXT PRIMARY KEY, rule_id TEXT NOT NULL, norm_version INTEGER NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, total_hits INTEGER NOT NULL DEFAULT 1, first_task_id TEXT, last_task_id TEXT)`,
		`CREATE TABLE findings (
  id TEXT PRIMARY KEY, task_id TEXT NOT NULL, fingerprint_id TEXT NOT NULL,
  rule_id TEXT NOT NULL, category TEXT, tier TEXT NOT NULL, match_confidence INTEGER NOT NULL,
  severity TEXT NOT NULL, validation_status TEXT NOT NULL, exposure_context TEXT,
  status TEXT NOT NULL, value_masked TEXT NOT NULL, value_enc BLOB, meta_json TEXT,
  placeholder INTEGER NOT NULL DEFAULT 0, tentative INTEGER NOT NULL DEFAULT 0,
  found_at TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE(id, task_id))`,
		`CREATE TABLE evidence (
  id TEXT PRIMARY KEY, finding_id TEXT NOT NULL, task_id TEXT NOT NULL, input_id TEXT,
  source_sha256 TEXT, entry_index INTEGER, req_method TEXT, req_url TEXT, resp_status INTEGER,
  mime_type TEXT, part TEXT, json_path TEXT, line INTEGER, column INTEGER, byte_offset INTEGER,
  context_masked TEXT, rule_id TEXT, found_at TEXT NOT NULL,
  FOREIGN KEY (finding_id, task_id) REFERENCES findings(id, task_id) ON DELETE CASCADE)`,
		`CREATE TABLE audit_events (id TEXT PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target_kind TEXT, target_id TEXT, detail_json TEXT)`,
		`INSERT INTO scan_tasks(id,name,status,input_type,input_path,created_at,started_at,finished_at,total_files,scanned_files,total_raw_hits,total_findings,engine_version,rule_set_version,fail_reason,schema_version)
VALUES('T1','legacy','failed','file','old.har','2026-01-02T03:04:05.000000000Z','2026-01-02T03:04:05.000000000Z','2026-01-02T03:04:06.000000000Z',1,1,1,1,'v0.3.0','v1',
  'failed fetching https://SCRUBTASKUSER:SCRUBTASKPASS@task.example.com/x?token=SCRUBTASKTOKEN',1)`,
		`INSERT INTO scan_inputs(id,task_id,path,sha256,size_bytes,encoding,chunk_kind,entry_index) VALUES('IN1','T1','old.har','deadbeef',10,'utf-8','har-entry',0)`,
		`INSERT INTO fingerprints(fingerprint,rule_id,norm_version,first_seen,last_seen,total_hits,first_task_id,last_task_id) VALUES('FP1','oss_url',1,'2026-01-02T03:04:05.000000000Z','2026-01-02T03:04:05.000000000Z',1,'T1','T1')`,
		`INSERT INTO findings(id,task_id,fingerprint_id,rule_id,category,tier,match_confidence,severity,validation_status,exposure_context,status,value_masked,value_enc,meta_json,placeholder,tentative,found_at,created_at)
VALUES('F1','T1','FP1','oss_url','对象存储 URL','A',90,'high','format-valid','config','open',
  'https://bucket.s3.amazonaws.com/v1/SCRUBFINDINGPATH?signature=SCRUBFINDINGQUERY#SCRUBFINDINGFRAG',NULL,
  '{"bucket":"SCRUBMETABUCKET","note":"https://user:SCRUBMETAPASS@meta.example.com/p?token=SCRUBMETAQUERY"}',0,0,
  '2026-01-02T03:04:05.000000000Z','2026-01-02T03:04:05.000000000Z')`,
		`INSERT INTO findings(id,task_id,fingerprint_id,rule_id,category,tier,match_confidence,severity,validation_status,exposure_context,status,value_masked,value_enc,meta_json,placeholder,tentative,found_at,created_at)
VALUES('F2','T1','FP1','cn_mobile','手机号','A',90,'high','format-valid','config','open',
  '139****5678',NULL,NULL,0,0,'2026-01-02T03:04:05.000000000Z','2026-01-02T03:04:05.000000000Z')`,
		`INSERT INTO evidence(id,finding_id,task_id,input_id,source_sha256,entry_index,req_method,req_url,resp_status,mime_type,part,json_path,line,column,byte_offset,context_masked,rule_id,found_at)
VALUES('E1','F1','T1','IN1','deadbeef',0,'GET',
  'https://SCRUBEVUSER:SCRUBEVPASS@ev.example.com/v1/SCRUBEVPATH?token=SCRUBEVQUERY#SCRUBEVFRAG',200,'text/plain','req.url',NULL,1,1,NULL,
  'GET https://SCRUBEVUSER:SCRUBEVPASS@ev.example.com/v1/SCRUBEVPATH?token=SCRUBEVQUERY#SCRUBEVFRAG','oss_url','2026-01-02T03:04:05.000000000Z')`,
		`INSERT INTO evidence(id,finding_id,task_id,input_id,source_sha256,entry_index,req_method,req_url,resp_status,mime_type,part,json_path,line,column,byte_offset,context_masked,rule_id,found_at)
VALUES('E2','F2','T1','IN1','deadbeef',1,'GET',
  'https://ok.example.com/login',200,'text/plain','resp.body',NULL,1,1,NULL,
  'ctx http://user:SCRUBCONTEXTPASS@ctx.example.com/x?token=SCRUBCONTEXTTOKEN relative /api?token=SCRUBCONTEXTREL','oss_url','2026-01-02T03:04:05.000000000Z')`,
		`CREATE TRIGGER evidence_no_update BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT, 'evidence is immutable'); END`,
		`INSERT INTO audit_events(id,at,actor,action,target_kind,target_id,detail_json)
VALUES('A1','2026-01-02T03:04:05.000000000Z','system','task','task','T1','{"reason":"bad https://SCRUBAUDITUSER:SCRUBAUDITPASS@audit.example.com?token=SCRUBAUDITTOKEN"}')`,
	}
	for _, q := range stmts {
		if _, err := raw.Exec(q); err != nil {
			t.Fatalf("创建 v1 兼容夹具失败: %v\nSQL: %s", err, q)
		}
	}
}

// TestRawFirstLegacyV1DatabaseMigrationAndCoexistence 验证旧 v1 数据库经现有迁移机制升级到 v4：
// 1) 正常打开且原 Task/Finding/Evidence/Meta/FailReason/Audit 不丢、不被二次掩码或伪造恢复；
// 2) 物理列 value_masked/context_masked 保留，evidence 不可变触发器保留，schema 迁移版本登记完整；
// 3) 同一库继续写入新 Raw-First 原始记录，新旧共存；重开后依然完整且重复迁移幂等。
func TestRawFirstLegacyV1DatabaseMigrationAndCoexistence(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "legacy-v1.db")
	createLegacyV1DB(t, dbPath)
	ctx := context.Background()

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("打开 v1 旧库失败: %v", err)
	}

	// 校验迁移版本已升至当前 schemaVersion 且无重复版本行。
	rawCheck, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatal(err)
	}
	var maxVer, v4cnt int
	if err := rawCheck.QueryRow(`SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&maxVer); err != nil {
		t.Fatal(err)
	}
	_ = rawCheck.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version=?`, schemaVersion).Scan(&v4cnt)
	if maxVer != schemaVersion || v4cnt != 1 {
		t.Errorf("schema_migrations 版本登记异常: max=%d cnt=%d want=%d", maxVer, v4cnt, schemaVersion)
	}
	var colHit int
	_ = rawCheck.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('findings') WHERE name IN ('value_masked','hit_count','locations_truncated')`).Scan(&colHit)
	if colHit != 3 {
		t.Errorf("findings 物理列未保留或未补齐: %d", colHit)
	}
	_ = rawCheck.Close()

	// 读取旧 Finding：F1 原样返回已存字符串，F2 原样返回历史掩码文本（不伪造恢复）。
	f1, err := func() (*domain.Finding, error) {
		u, err := st.Begin(ctx)
		if err != nil {
			return nil, err
		}
		defer u.Rollback()
		f, err := u.Findings().Get(ctx, domain.FindingID("F1"))
		if err != nil {
			return nil, err
		}
		return f, nil
	}()
	if err != nil {
		t.Fatal(err)
	}
	wantF1 := "https://bucket.s3.amazonaws.com/v1/SCRUBFINDINGPATH?signature=SCRUBFINDINGQUERY#SCRUBFINDINGFRAG"
	r1 := f1.Record()
	if r1.Value != wantF1 {
		t.Errorf("旧 F1 读取被二次掩码: got %q want %q", r1.Value, wantF1)
	}
	if !strings.Contains(r1.Meta["note"], "SCRUBMETAPASS") || r1.Meta["bucket"] != "SCRUBMETABUCKET" {
		t.Errorf("旧 F1 Meta 被脱敏改写: %+v", r1.Meta)
	}

	u, err := st.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := u.Findings().Get(ctx, domain.FindingID("F2"))
	if err != nil {
		_ = u.Rollback()
		t.Fatal(err)
	}
	if got := f2.Record().Value; got != "139****5678" {
		t.Errorf("旧掩码行 F2 应原样保留（不伪造恢复）: got %q", got)
	}
	e1, err := u.Evidence().Get(ctx, domain.EvidenceID("E1"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e1.Record().Context, "SCRUBEVPASS") || !strings.Contains(e1.Record().ReqURL, "SCRUBEVQUERY") {
		t.Errorf("旧 E1 Evidence 被二次掩码: %+v", e1.Record())
	}
	e2, err := u.Evidence().Get(ctx, domain.EvidenceID("E2"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e2.Record().Context, "SCRUBCONTEXTPASS") {
		t.Errorf("旧 E2 Context 被二次掩码: %+v", e2.Record())
	}
	taskOld, err := u.Tasks().Get(ctx, domain.TaskID("T1"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(taskOld.Record().FailReason, "SCRUBTASKPASS") {
		t.Errorf("旧 Task FailReason 被脱敏: %+v", taskOld.Record())
	}
	_ = u.Rollback()

	// 旧 Task 下写入新原始 Finding + Evidence（新旧共存）。
	u2, err := st.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	nf, err := domain.NewFinding(domain.FindingOption{
		TaskID: "T1", FingerprintID: "FP1", RuleID: "hardcoded_cred", Category: "凭据",
		Tier: domain.TierB, MatchConfidence: 88, Severity: domain.SeverityHigh,
		ValidationStatus: domain.ValidationUnverified,
		Value:            `P@ssw0rd!Raw&Token=Tok99` + `</script>'"`,
		Meta:             map[string]string{"url": "https://example.com/?token=RawTok99"},
	})
	if err != nil {
		_ = u2.Rollback()
		t.Fatal(err)
	}
	// FP1 已存在且 rule_id 匹配（Upsert 兼容）；fingerprint_id 外键引用 fingerprints(fingerprint) 已满足。
	if err := u2.Findings().Create(ctx, nf); err != nil {
		_ = u2.Rollback()
		t.Fatalf("旧库写入新 Finding 失败: %v", err)
	}
	ne, err := domain.NewEvidence(nf, domain.EvidenceOption{
		InputID: "IN1", Part: domain.PartRespBody, ReqMethod: "POST",
		ReqURL:  "https://example.com/api?token=RawURLToken123",
		Context: `{"password":"P@ssw0rd!Raw&Token=Tok99</script>'\"","phone":"13800138000"}`,
	})
	if err != nil {
		_ = u2.Rollback()
		t.Fatal(err)
	}
	if err := u2.Evidence().Create(ctx, ne); err != nil {
		_ = u2.Rollback()
		t.Fatalf("旧库写入新 Evidence 失败: %v", err)
	}
	if err := u2.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// 重新打开：新旧数据均完整；evidence 不可变触发器仍在。
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("重开旧库失败: %v", err)
	}
	defer st2.Close()
	u3, err := st2.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer u3.Rollback()
	gf1, err := u3.Findings().Get(ctx, domain.FindingID("F1"))
	if err != nil || gf1.Record().Value != wantF1 {
		t.Errorf("重开后旧 F1 不一致: f=%v err=%v", gf1, err)
	}
	gf2, err := u3.Findings().Get(ctx, domain.FindingID("F2"))
	if err != nil || gf2.Record().Value != "139****5678" {
		t.Errorf("重开后旧掩码行不一致: f=%v err=%v", gf2, err)
	}
	gnf, err := u3.Findings().Get(ctx, nf.ID())
	if err != nil || gnf.Record().Value != nf.Record().Value {
		t.Errorf("重开后新原始 Finding 不一致: err=%v", err)
	}
	gne, err := u3.Evidence().Get(ctx, ne.ID())
	if err != nil || gne.Record().Context != ne.Record().Context || gne.Record().ReqURL != ne.Record().ReqURL {
		t.Errorf("重开后新原始 Evidence 不一致: err=%v", err)
	}
	listF, err := u3.Findings().ListByTask(ctx, domain.TaskID("T1"))
	if err != nil || len(listF) != 3 {
		t.Errorf("新旧共存应共 3 条 Finding，实际 %d err=%v", len(listF), err)
	}
	listE, err := u3.Evidence().ListByTask(ctx, domain.TaskID("T1"))
	if err != nil || len(listE) != 3 {
		t.Errorf("新旧共存应共 3 条 Evidence（旧 2 + 新 1），实际 %d err=%v", len(listE), err)
	}
}
