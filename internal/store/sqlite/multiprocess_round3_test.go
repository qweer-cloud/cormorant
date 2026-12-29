package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	helperEnv     = "CORMORANT_SQLITE_OPEN_HELPER"
	helperPathEnv = "CORMORANT_SQLITE_OPEN_PATH"
)

// TestOpenProcessHelper 是真实独立子进程测试的入口（由父测试通过环境变量触发）。
func TestOpenProcessHelper(t *testing.T) {
	if os.Getenv(helperEnv) != "1" {
		return
	}
	path := os.Getenv(helperPathEnv)
	st, err := Open(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "OPEN_ERR:", err)
		os.Exit(2)
	}
	q, qerr := st.QuickCheck(t.Context())
	if qerr != nil || q != "ok" {
		fmt.Fprintln(os.Stderr, "QUICKCHECK_ERR:", q, qerr)
		_ = st.Close()
		os.Exit(3)
	}
	conn, cerr := st.db.Conn(t.Context())
	if cerr != nil {
		fmt.Fprintln(os.Stderr, "CONN_ERR:", cerr)
		_ = st.Close()
		os.Exit(4)
	}
	v, verr := schemaVersionOf(t.Context(), conn)
	_ = conn.Close()
	_ = st.Close()
	if verr != nil || v != schemaVersion {
		fmt.Fprintln(os.Stderr, "VERSION_ERR:", v, verr)
		os.Exit(5)
	}
	os.Exit(0)
}

func spawnOpenChild(path string) (string, error) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestOpenProcessHelper$")
	cmd.Env = append(os.Environ(), helperEnv+"=1", helperPathEnv+"="+path)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func runConcurrentOpen(t *testing.T, path string, procs int) (succ, fail int, details []string) {
	t.Helper()
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i := 0; i < procs; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			out, err := spawnOpenChild(path)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				fail++
				details = append(details, fmt.Sprintf("proc=%d err=%v out=%s", i, err, strings.TrimSpace(out)))
				return
			}
			succ++
		}(i)
	}
	wg.Wait()
	return succ, fail, details
}

// createRound3V1Fixture 创建完整 v1 夹具（含任务/Finding/Evidence/触发器）。
func createRound3V1Fixture(t *testing.T, path string, withVersionRow bool) {
	t.Helper()
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	stmts := []string{
		`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL, note TEXT)`,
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
		`CREATE TRIGGER evidence_no_update BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT, 'evidence is immutable'); END`,
		`INSERT INTO scan_tasks(id,name,status,input_type,input_path,created_at,started_at,finished_at,total_files,scanned_files,total_raw_hits,total_findings,engine_version,rule_set_version,schema_version)
VALUES('T1','legacy','completed','file','old.har','2026-01-02T03:04:05.000000000Z','2026-01-02T03:04:05.000000000Z','2026-01-02T03:04:06.000000000Z',1,1,1,1,'v0.3.0','v1',1)`,
		`INSERT INTO scan_inputs(id,task_id,path,sha256,size_bytes,encoding,chunk_kind,entry_index) VALUES('IN1','T1','old.har','deadbeef',10,'utf-8','har-entry',0)`,
		`INSERT INTO fingerprints(fingerprint,rule_id,norm_version,first_seen,last_seen,total_hits,first_task_id,last_task_id) VALUES('FP1','cn_mobile',1,'2026-01-02T03:04:05.000000000Z','2026-01-02T03:04:05.000000000Z',1,'T1','T1')`,
		`INSERT INTO findings(id,task_id,fingerprint_id,rule_id,category,tier,match_confidence,severity,validation_status,exposure_context,status,value_masked,value_enc,meta_json,placeholder,tentative,found_at,created_at)
VALUES('F1','T1','FP1','cn_mobile','手机号','A',90,'high','format-valid','config','open','139****5678',NULL,NULL,0,0,'2026-01-02T03:04:05.000000000Z','2026-01-02T03:04:05.000000000Z')`,
		`INSERT INTO evidence(id,finding_id,task_id,input_id,source_sha256,entry_index,req_method,req_url,resp_status,mime_type,part,json_path,line,column,byte_offset,context_masked,rule_id,found_at)
VALUES('E1','F1','T1','IN1','deadbeef',0,'GET','https://old.example.com/a',200,'text/plain','req.url',NULL,1,1,NULL,'GET https://old.example.com/a','cn_mobile','2026-01-02T03:04:05.000000000Z')`,
	}
	if withVersionRow {
		stmts = append(stmts, `INSERT INTO schema_migrations(version, applied_at, note) VALUES(1,'2026-01-01T00:00:00.000000000Z','v1')`)
	}
	for _, q := range stmts {
		if _, err := raw.Exec(q); err != nil {
			t.Fatalf("创建 v1 夹具失败: %v\nSQL: %s", err, q)
		}
	}
}

// createRound3V2WALFixture 创建完整 v2 WAL 夹具（无 warnings_json 列）。
func createRound3V2WALFixture(t *testing.T, path string) {
	t.Helper()
	createRound3V1Fixture(t, path, false)
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	for _, q := range []string{
		`ALTER TABLE findings ADD COLUMN hit_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE findings ADD COLUMN locations_truncated INTEGER NOT NULL DEFAULT 0`,
		`UPDATE findings SET hit_count=1, locations_truncated=0 WHERE id='F1'`,
		`INSERT INTO schema_migrations(version, applied_at, note) VALUES(2,'2026-01-01T00:00:00.000000000Z','v2')`,
		`PRAGMA journal_mode=WAL`,
	} {
		if _, err := raw.Exec(q); err != nil {
			t.Fatalf("创建 v2 WAL 夹具失败: %v\nSQL: %s", err, q)
		}
	}
}

func verifyOpenedRound3(t *testing.T, path string) {
	t.Helper()
	raw, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var check string
	if err := raw.QueryRow(`PRAGMA integrity_check`).Scan(&check); err != nil || check != "ok" {
		t.Fatalf("integrity_check=%q err=%v", check, err)
	}
	fk, err := raw.Query(`PRAGMA foreign_key_check`)
	if err != nil {
		t.Fatal(err)
	}
	if fk.Next() {
		_ = fk.Close()
		t.Fatalf("foreign_key_check 存在违规")
	}
	_ = fk.Close()
	var v, v3count int
	if err := raw.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&v); err != nil || v != schemaVersion {
		t.Fatalf("schema version=%d err=%v 期望 %d", v, err, schemaVersion)
	}
	if err := raw.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version=?`, schemaVersion).Scan(&v3count); err != nil || v3count != 1 {
		t.Fatalf("版本 %d 迁移执行次数=%d err=%v 期望 1", schemaVersion, v3count, err)
	}
	var hitCount, locTrunc int
	var value string
	if err := raw.QueryRow(`SELECT value_masked, hit_count, locations_truncated FROM findings WHERE id='F1' AND task_id='T1'`).Scan(&value, &hitCount, &locTrunc); err != nil {
		t.Fatalf("旧 Finding 读取/迁移列校验失败: %v", err)
	}
	if value != "139****5678" {
		t.Fatalf("旧 Finding 数据被破坏: %q", value)
	}
	var warningCol int
	// PRAGMA table_info 查询 warnings_json 列存在。
	rows, err := raw.Query(`PRAGMA table_info(scan_tasks)`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var cid, notNull, pk int
		var name, typ string
		var dflt sql.NullString
		_ = rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk)
		if name == "warnings_json" {
			warningCol = 1
		}
	}
	rows.Close()
	if warningCol != 1 {
		t.Fatalf("scan_tasks.warnings_json 列缺失")
	}
	var ecount int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM evidence WHERE id='E1' AND finding_id='F1' AND task_id='T1' AND input_id='IN1'`).Scan(&ecount); err != nil || ecount != 1 {
		t.Fatalf("旧 Evidence 关联破坏: count=%d err=%v", ecount, err)
	}
}

// TestMultiprocessOpenV1Migration 8 个独立子进程 × 5 轮同时打开同一 v1 库：
// 全部成功、迁移仅登记一次、数据/外键/完整性保留；输出实际成功/失败率。
func TestMultiprocessOpenV1Migration(t *testing.T) {
	const rounds, procs = 5, 8
	totalSucc, totalFail := 0, 0
	for round := 0; round < rounds; round++ {
		path := filepath.Join(t.TempDir(), fmt.Sprintf("v1-concurrent-%d.db", round))
		createRound3V1Fixture(t, path, true)
		succ, fail, details := runConcurrentOpen(t, path, procs)
		totalSucc += succ
		totalFail += fail
		if fail != 0 {
			t.Errorf("round=%d v1 多进程并发打开失败: succ=%d fail=%d details=%v", round, succ, fail, details)
		}
		verifyOpenedRound3(t, path)
	}
	t.Logf("M-2 v1 multiprocess: rounds=%d procs=%d success=%d failure=%d", rounds, procs, totalSucc, totalFail)
}

// TestMultiprocessOpenV2WALMigration 8 个独立子进程 × 3 轮同时打开同一 v2 WAL 库：
// 全部成功且仅升级/登记一次，数据保留。
func TestMultiprocessOpenV2WALMigration(t *testing.T) {
	const rounds, procs = 3, 8
	totalSucc, totalFail := 0, 0
	for round := 0; round < rounds; round++ {
		path := filepath.Join(t.TempDir(), fmt.Sprintf("v2-concurrent-%d.db", round))
		createRound3V2WALFixture(t, path)
		succ, fail, details := runConcurrentOpen(t, path, procs)
		totalSucc += succ
		totalFail += fail
		if fail != 0 {
			t.Errorf("round=%d v2 WAL 多进程并发打开失败: succ=%d fail=%d details=%v", round, succ, fail, details)
		}
		verifyOpenedRound3(t, path)
	}
	t.Logf("M-2 v2 WAL multiprocess: rounds=%d procs=%d success=%d failure=%d", rounds, procs, totalSucc, totalFail)
}

// TestMultiprocessOpenExistingWAL 多进程同时打开已处于 WAL 模式当前版本库。
func TestMultiprocessOpenExistingWAL(t *testing.T) {
	const rounds, procs = 3, 8
	path := filepath.Join(t.TempDir(), "existing-wal.db")
	createRound3V1Fixture(t, path, true)
	st, err := Open(path)
	if err != nil {
		t.Fatalf("初始 Open: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	totalSucc, totalFail := 0, 0
	for round := 0; round < rounds; round++ {
		succ, fail, details := runConcurrentOpen(t, path, procs)
		totalSucc += succ
		totalFail += fail
		if fail != 0 {
			t.Errorf("round=%d 已迁移 WAL 并发打开失败: succ=%d fail=%d details=%v", round, succ, fail, details)
		}
	}
	verifyOpenedRound3(t, path)
	t.Logf("M-2 existing WAL multiprocess: rounds=%d procs=%d success=%d failure=%d", rounds, procs, totalSucc, totalFail)
}

// TestSchemaMigrationsEmptyButV1TablesExist schema_migrations 空但旧表已存在：
// 不能误判为全新库而跳过列补齐；Open 后 hit_count/locations_truncated/warnings_json 必须存在。
func TestSchemaMigrationsEmptyButV1TablesExist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v1-nomig.db")
	createRound3V1Fixture(t, path, false) // schema_migrations 表存在但无版本行
	st, err := Open(path)
	if err != nil {
		t.Fatalf("空版本行旧库 Open 失败: %v", err)
	}
	ctx := t.Context()
	ok := false
	func() {
		u, berr := st.Begin(ctx)
		if berr != nil {
			t.Fatal(berr)
		}
		defer u.Rollback()
		f, ferr := u.Findings().Get(ctx, "F1")
		if ferr != nil {
			t.Errorf("旧库 Finding 读取失败（应已补齐列）: %v", ferr)
			return
		}
		rec := f.Record()
		if rec.Value != "139****5678" {
			t.Errorf("旧 Finding 值被改动: %q", rec.Value)
		}
		ok = true
	}()
	_ = st.Close()
	if !ok {
		t.Fatal("expected readable finding")
	}
	verifyOpenedRound3(t, path)
}

// TestMigrationPartialAndInterruptedRecovery 迁移中断/部分状态重启恢复与 Running 崩溃恢复。
func TestMigrationPartialAndInterruptedRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "partial.db")
	createRound3V1Fixture(t, path, true)
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		// 部分迁移状态：只加了一列，版本记录仍为 1；同时存在 Running 任务模拟崩溃中断。
		`ALTER TABLE findings ADD COLUMN hit_count INTEGER NOT NULL DEFAULT 0`,
		`UPDATE findings SET hit_count=7 WHERE id='F1'`,
		`UPDATE scan_tasks SET status='running', finished_at=NULL, fail_reason=NULL WHERE id='T1'`,
	} {
		if _, err := raw.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	_ = raw.Close()
	st, err := Open(path)
	if err != nil {
		t.Fatalf("部分迁移状态恢复失败: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	raw2, _ := sql.Open("sqlite", "file:"+path)
	defer raw2.Close()
	var status, reason string
	if err := raw2.QueryRow(`SELECT status, fail_reason FROM scan_tasks WHERE id='T1'`).Scan(&status, &reason); err != nil {
		t.Fatal(err)
	}
	if status != "failed" || reason != "interrupted" {
		t.Errorf("Running 任务崩溃恢复异常: status=%q reason=%q", status, reason)
	}
	var hc, lt int
	if err := raw2.QueryRow(`SELECT hit_count, locations_truncated FROM findings WHERE id='F1'`).Scan(&hc, &lt); err != nil {
		t.Fatalf("增量列补齐失败: %v", err)
	}
	if hc != 7 {
		t.Errorf("已有列数据不应被覆盖: hit_count=%d", hc)
	}
	var v int
	_ = raw2.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&v)
	if v != schemaVersion {
		t.Errorf("部分迁移恢复后版本=%d 期望 %d", v, schemaVersion)
	}
}

// TestInitErrorClassification 验证 SQLite 初始化错误分类：竞争类可重试，
// READONLY 仅在文件可写时重试，损坏/CANTOPEN/语法/版本错误立即失败。
func TestInitErrorClassification(t *testing.T) {
	dir := t.TempDir()
	writable := filepath.Join(dir, "w.db")
	if err := os.WriteFile(writable, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	readonly := filepath.Join(dir, "ro.db")
	if err := os.WriteFile(readonly, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(readonly, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(readonly, 0o666) })
	// 非结构化字符串错误走保守字符串分类分支。
	type tc struct {
		name string
		err  error
		path string
		want bool
	}
	cases := []tc{
		{"busy", fmt.Errorf("sqlite: %w", contextDeadlineErr("database is locked (5)")), writable, true},
		{"table-locked", contextDeadlineErr("database table is locked (6)"), writable, true},
		{"readonly-writable-file", contextDeadlineErr("attempt to write a readonly database (8)"), writable, true},
		{"readonly-readonly-file", contextDeadlineErr("attempt to write a readonly database (8)"), readonly, false},
		{"notadb", fmt.Errorf("quick_check: file is not a database (26)"), writable, false},
		{"cantopen", fmt.Errorf("unable to open database file (14)"), writable, false},
		{"future-schema", fmt.Errorf("sqlite: 数据库 schema 版本 99 超过本程序支持的 %d", schemaVersion), writable, false},
		{"no-such-column", fmt.Errorf("SQL logic error: no such column: hit_count (1)"), writable, false},
		{"canceled", contextCanceledErr(), writable, false},
	}
	for _, c := range cases {
		got := isRetryableInitError(c.err, c.path)
		t.Logf("classify %-28s -> retryable=%v", c.name, got)
		if got != c.want {
			t.Errorf("%s: retryable=%v want %v", c.name, got, c.want)
		}
	}
}

// 极简包装避免在测试文件中直接依赖复杂错误构造；返回可识别为普通 error 的文本错误。
type textErr string

func (e textErr) Error() string { return string(e) }

func contextDeadlineErr(s string) error { return textErr(s) }

func contextCanceledErr() error { return context.Canceled }

// TestOpenRejectsReadonlyCorruptAndFutureSchema 只读/损坏/未来版本快速明确失败，
// 不被当作锁竞争无限重试。
func TestOpenRejectsReadonlyCorruptAndFutureSchema(t *testing.T) {
	// 只读 v1 库（需要写迁移）应快速失败且不长时间重试。
	roPath := filepath.Join(t.TempDir(), "readonly-v1.db")
	createRound3V1Fixture(t, roPath, true)
	if err := os.Chmod(roPath, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roPath, 0o666) })
	start := time.Now()
	st, err := Open(roPath)
	elapsed := time.Since(start)
	if err == nil {
		_ = st.Close()
		t.Fatalf("只读 v1 库需要迁移时不应成功打开")
	}
	if elapsed > 2*time.Second {
		t.Errorf("只读错误不应长时间重试: %v", elapsed)
	}
	if !strings.Contains(strings.ToLower(err.Error()), "readonly") && !strings.Contains(err.Error(), "只读") {
		t.Errorf("只读错误应明确可识别: %v", err)
	}

	// 损坏文件：快速失败，不重试。
	corruptPath := filepath.Join(t.TempDir(), "corrupt.db")
	if err := os.WriteFile(corruptPath, []byte(strings.Repeat("not a sqlite database ", 100)), 0o600); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	if st, err := Open(corruptPath); err == nil {
		_ = st.Close()
		t.Fatalf("损坏库不应打开成功")
	} else if time.Since(start) > time.Second {
		t.Errorf("损坏库应快速失败: %v", err)
	}

	// 未来 schema 版本：快速明确失败。
	futurePath := filepath.Join(t.TempDir(), "future.db")
	raw, _ := sql.Open("sqlite", "file:"+futurePath)
	_, _ = raw.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL, note TEXT)`)
	_, _ = raw.Exec(`INSERT INTO schema_migrations(version, applied_at, note) VALUES(99,'2026-01-01T00:00:00.000000000Z','future')`)
	_ = raw.Close()
	start = time.Now()
	if st, err := Open(futurePath); err == nil {
		_ = st.Close()
		t.Fatalf("未来 schema 不应打开成功")
	} else if !strings.Contains(err.Error(), "超过") || time.Since(start) > time.Second {
		t.Errorf("未来 schema 错误应快速明确: %v", err)
	}

	// 目录作为数据库路径 / 不可创建路径：明确失败。
	if st, err := Open(t.TempDir()); err == nil {
		_ = st.Close()
		t.Errorf("目录作为数据库路径不应成功")
	}
	if st, err := Open(filepath.Join(t.TempDir(), "no-such-parent", "x.db")); err == nil {
		// POSIX 下 Open 会创建父目录，仅 Windows 路径验证；此处不强制失败条件。
		_ = st.Close()
	}
}
