package sqlite

import (
	"context"
	"database/sql"
	"path/filepath"
	"sync"
	"testing"

	"cormorant/internal/domain"
)

// TestMigrateV1ToV2PreservesDataAndAddsFindingStats 旧 v1 数据库升级到 v2：
// 仅 ADD COLUMN，既有 Finding 数据保留；hit_count/locations_truncated 默认 0，
// 新写入的 Finding 统计列可正确落库读取；重复打开幂等且版本登记为 2。
func TestMigrateV1ToV2PreservesDataAndAddsFindingStats(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "cormorant.db")
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	v1 := []string{
		`CREATE TABLE schema_migrations (
  version     INTEGER PRIMARY KEY,
  applied_at   TEXT NOT NULL,
  note        TEXT
)`,
		`INSERT INTO schema_migrations(version, applied_at, note)
VALUES(1, '2026-01-01T00:00:00.000000000Z', 'p1.2 initial schema (v1)')`,
		`CREATE TABLE scan_tasks (
  id         TEXT PRIMARY KEY,
  status     TEXT NOT NULL,
  fail_reason TEXT,
  finished_at TEXT
)`,
		`INSERT INTO scan_tasks(id, status) VALUES('t1', 'completed')`,
		`CREATE TABLE fingerprints (
  fingerprint TEXT PRIMARY KEY
)`,
		`INSERT INTO fingerprints(fingerprint) VALUES('fp1')`,
		// v1 findings：不含 hit_count / locations_truncated。
		`CREATE TABLE findings (
  id                TEXT PRIMARY KEY,
  task_id           TEXT NOT NULL,
  fingerprint_id    TEXT NOT NULL,
  rule_id           TEXT NOT NULL,
  category          TEXT,
  tier              TEXT NOT NULL,
  match_confidence  INTEGER NOT NULL,
  severity          TEXT NOT NULL,
  validation_status TEXT NOT NULL,
  exposure_context  TEXT,
  status            TEXT NOT NULL,
  value_masked      TEXT NOT NULL,
  value_enc         BLOB,
  meta_json         TEXT,
  placeholder       INTEGER NOT NULL DEFAULT 0,
  tentative         INTEGER NOT NULL DEFAULT 0,
  found_at          TEXT NOT NULL,
  created_at        TEXT NOT NULL
)`,
		`INSERT INTO findings(
  id,task_id,fingerprint_id,rule_id,category,tier,match_confidence,severity,
  validation_status,exposure_context,status,value_masked,value_enc,meta_json,
  placeholder,tentative,found_at,created_at)
VALUES('f1','t1','fp1','cn_mobile','personal','A',90,'high','format-valid','public',
  'open','139****5678',NULL,NULL,0,0,
  '2026-01-02T03:04:05.000000000Z','2026-01-02T03:04:05.000000000Z')`,
	}
	for _, q := range v1 {
		if _, err := raw.Exec(q); err != nil {
			t.Fatalf("创建 v1 夹具失败: %v\nSQL: %s", err, q)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := Open(path)
	if err != nil {
		t.Fatalf("Open(v1) 应自动迁移到 v2: %v", err)
	}
	defer st.Close()

	conn, err := st.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	v, err := schemaVersionOf(ctx, conn)
	_ = conn.Close()
	if err != nil || v != schemaVersion {
		t.Fatalf("迁移后 schema 版本=%d err=%v，期望 %d", v, err, schemaVersion)
	}

	u, err := st.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	old, err := u.Findings().Get(ctx, domain.FindingID("f1"))
	if err != nil {
		_ = u.Rollback()
		t.Fatalf("旧 Finding 应保留: %v", err)
	}
	rec := old.Record()
	if rec.Value != "139****5678" || rec.RuleID != "cn_mobile" ||
		rec.HitCount != 0 || rec.LocationsTruncated {
		_ = u.Rollback()
		t.Fatalf("旧行迁移后字段异常: %+v", rec)
	}

	nf, err := domain.NewFinding(domain.FindingOption{
		TaskID:             domain.TaskID("t1"),
		FingerprintID:      domain.FingerprintValue("fp1"),
		RuleID:             "cn_mobile",
		Category:           "personal",
		Tier:               domain.TierA,
		MatchConfidence:    90,
		Severity:           domain.SeverityHigh,
		ValidationStatus:   domain.ValidationFormatValid,
		ExposureContext:    domain.ExposurePublicResponse,
		Value:              "139****5678",
		HitCount:           7,
		LocationsTruncated: true,
	})
	if err != nil {
		_ = u.Rollback()
		t.Fatal(err)
	}
	if err := u.Findings().Create(ctx, nf); err != nil {
		_ = u.Rollback()
		t.Fatalf("v2 新 Finding 写入失败: %v", err)
	}
	got, err := u.Findings().Get(ctx, nf.ID())
	if err != nil {
		_ = u.Rollback()
		t.Fatal(err)
	}
	if g := got.Record(); g.HitCount != 7 || !g.LocationsTruncated {
		_ = u.Rollback()
		t.Fatalf("新统计列读取不一致: hit_count=%d truncated=%v", g.HitCount, g.LocationsTruncated)
	}
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}

	// 再次打开：版本已达 v2，迁移幂等跳过，数据仍在。
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(path)
	if err != nil {
		t.Fatalf("重复打开 v2 数据库失败: %v", err)
	}
	defer st2.Close()
	u2, err := st2.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer u2.Rollback()
	if got2, err := u2.Findings().Get(ctx, nf.ID()); err != nil || got2.Record().HitCount != 7 || !got2.Record().LocationsTruncated {
		t.Fatalf("重复打开后统计列丢失: %+v err=%v", got2, err)
	}
}

// TestConcurrentOpenV1Migration 两个连接同时 Open 同一 v1 数据库：
// 迁移必须串行化/锁等待，双方均成功且只执行一次迁移，schema 版本与数据一致。
func TestConcurrentOpenV1Migration(t *testing.T) {
	for iter := 0; iter < 5; iter++ {
		path := filepath.Join(t.TempDir(), "v1-concurrent.db")
		raw, err := sql.Open("sqlite", "file:"+path)
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{
			`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL, note TEXT)`,
			`INSERT INTO schema_migrations(version, applied_at, note) VALUES(1, '2026-01-01T00:00:00.000000000Z', 'v1')`,
			`CREATE TABLE scan_tasks (id TEXT PRIMARY KEY, status TEXT NOT NULL, fail_reason TEXT, finished_at TEXT)`,
			`INSERT INTO scan_tasks(id, status) VALUES('t1','completed')`,
			`CREATE TABLE fingerprints (fingerprint TEXT PRIMARY KEY)`,
			`INSERT INTO fingerprints(fingerprint) VALUES('fp1')`,
			`CREATE TABLE findings (
  id TEXT PRIMARY KEY, task_id TEXT NOT NULL, fingerprint_id TEXT NOT NULL,
  rule_id TEXT NOT NULL, category TEXT, tier TEXT NOT NULL, match_confidence INTEGER NOT NULL,
  severity TEXT NOT NULL, validation_status TEXT NOT NULL, exposure_context TEXT,
  status TEXT NOT NULL, value_masked TEXT NOT NULL, value_enc BLOB, meta_json TEXT,
  placeholder INTEGER NOT NULL DEFAULT 0, tentative INTEGER NOT NULL DEFAULT 0,
  found_at TEXT NOT NULL, created_at TEXT NOT NULL)`,
			`INSERT INTO findings(id,task_id,fingerprint_id,rule_id,category,tier,match_confidence,severity,
  validation_status,exposure_context,status,value_masked,value_enc,meta_json,placeholder,tentative,found_at,created_at)
VALUES('f1','t1','fp1','cn_mobile','personal','A',90,'high','format-valid','public','open','139****5678',NULL,NULL,0,0,
  '2026-01-02T03:04:05.000000000Z','2026-01-02T03:04:05.000000000Z')`,
		} {
			if _, err := raw.Exec(q); err != nil {
				t.Fatalf("iter=%d 创建 v1 夹具失败: %v", iter, err)
			}
		}
		_ = raw.Close()

		start := make(chan struct{})
		var wg sync.WaitGroup
		errs := make([]error, 2)
		stores := make([]*Store, 2)
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				stores[i], errs[i] = Open(path)
			}(i)
		}
		close(start)
		wg.Wait()
		for i, st := range stores {
			if st != nil {
				_ = st.Close()
			}
			if errs[i] != nil {
				t.Fatalf("iter=%d opener=%d 并发打开失败: %v", iter, i, errs[i])
			}
		}

		st, err := Open(path)
		if err != nil {
			t.Fatalf("iter=%d 重新打开失败: %v", iter, err)
		}
		conn, err := st.db.Conn(context.Background())
		if err != nil {
			_ = st.Close()
			t.Fatal(err)
		}
		v, verr := schemaVersionOf(context.Background(), conn)
		_ = conn.Close()
		if verr != nil || v != schemaVersion {
			_ = st.Close()
			t.Fatalf("iter=%d schema version=%d err=%v，期望 %d", iter, v, verr, schemaVersion)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		// 数据完整性与外键一致性。
		db, err := sql.Open("sqlite", "file:"+path)
		if err != nil {
			t.Fatal(err)
		}
		var check string
		if err := db.QueryRow("PRAGMA integrity_check").Scan(&check); err != nil || check != "ok" {
			_ = db.Close()
			t.Fatalf("iter=%d integrity_check=%q err=%v", iter, check, err)
		}
		rows, err := db.Query("PRAGMA foreign_key_check")
		if err != nil {
			_ = db.Close()
			t.Fatal(err)
		}
		if rows.Next() {
			_ = rows.Close()
			_ = db.Close()
			t.Fatalf("iter=%d foreign_key_check 存在违规", iter)
		}
		_ = rows.Close()
		var masked string
		if err := db.QueryRow("SELECT value_masked FROM findings WHERE id='f1'").Scan(&masked); err != nil || masked != "139****5678" {
			_ = db.Close()
			t.Fatalf("iter=%d 旧数据未保留: masked=%q err=%v", iter, masked, err)
		}
		_ = db.Close()
	}
}
