package sqlite

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"cormorant/internal/domain"
)

// 注册表观察去重 + task 删除后行与状态保留、原始值清空。
func TestRegistryObserveAndTaskDelete(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "c.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	key := domain.ComputeDedupKey("aws_key", "file:c:/work/a.txt", "AKIAEXAMPLE")
	obs := domain.RegistryObservation{
		Key: key, RuleID: "aws_key", SourceID: "file:c:/work/a.txt", Value: "AKIAEXAMPLE",
		Severity: domain.SeverityHigh, EvidenceRef: "file:c:/work/a.txt",
		TaskID: "t1", FindingID: "f1", SeenAt: time.Now(),
	}
	u, err := st.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	task, err := domain.NewScanTask(domain.ScanTaskOption{
		Name: "t", InputType: domain.InputTypeFile, InputPath: "a.txt",
		EngineVersion: "v", RuleSetVersion: "v",
	})
	if err != nil {
		t.Fatal(err)
	}
	// 用真实任务 ID 观察，删除后验证清理。
	obs.TaskID = task.ID()
	if err := u.Tasks().Create(ctx, task); err != nil {
		t.Fatal(err)
	}
	if err := u.Registry().Observe(ctx, obs); err != nil {
		t.Fatal(err)
	}
	// 同一 Finding 重复观察不计数；新 Finding 观察计数 +1，不新增行。
	if err := u.Registry().Observe(ctx, obs); err != nil {
		t.Fatal(err)
	}
	obs2 := obs
	obs2.FindingID = "f2"
	obs2.SeenAt = obs.SeenAt.Add(time.Hour)
	if err := u.Registry().Observe(ctx, obs2); err != nil {
		t.Fatal(err)
	}
	rec, err := u.Registry().Get(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if rec.SeenCount != 2 || !rec.LastSeen.After(rec.FirstSeen) {
		t.Errorf("观察计数/时间异常: %+v", rec)
	}
	// 标记后删任务：状态保留，原始值清空。
	rec.HumanVerdict = domain.VerdictConfirmed
	if err := u.Registry().Save(ctx, *rec); err != nil {
		t.Fatal(err)
	}
	if err := u.Tasks().Delete(ctx, task.ID()); err != nil {
		t.Fatal(err)
	}
	rec, err = u.Registry().Get(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if rec.HumanVerdict != domain.VerdictConfirmed || rec.Value != "" || rec.EvidenceRef != "" {
		t.Errorf("删任务后注册表异常: %+v", rec)
	}
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}
}

// 旧库（v5，无注册表）读写打开自动迁移到 v6：旧数据保留、注册表为空；
// 迁移后只读打开可用（只读不迁移，旧版本库须先读写打开，与既有语义一致）。
func TestRegistryMigrationFromLegacyDB(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "legacy.db")
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL, note TEXT)`,
		`INSERT INTO schema_migrations VALUES(5, '2026-01-01T00:00:00.000000000Z', 'v5')`,
		`CREATE TABLE scan_tasks (id TEXT PRIMARY KEY, status TEXT NOT NULL)`,
		`INSERT INTO scan_tasks VALUES('t-old', 'completed')`,
	} {
		if _, err := raw.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	// 只读不迁移：旧版本库只读打开被拒（既有语义）。
	if _, err := OpenReadOnly(path); err == nil {
		t.Fatal("只读打开旧版本库应被拒")
	}
	st, err := Open(path)
	if err != nil {
		t.Fatalf("读写打开旧库应自动迁移: %v", err)
	}
	u, err := st.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	list, err := u.Registry().List(ctx, domain.RegistryFilter{})
	if err != nil || len(list) != 0 {
		t.Errorf("迁移后注册表应为空: %v %d", err, len(list))
	}
	if err := u.Rollback(); err != nil {
		t.Fatal(err)
	}
	// 事务外查旧行（连接池单连接，事务内直查 st.db 会死锁）。
	var oldTasks int
	if err := st.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM scan_tasks WHERE id='t-old'`).Scan(&oldTasks); err != nil || oldTasks != 1 {
		t.Errorf("旧任务行应保留: %v %d", err, oldTasks)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	// 迁移后只读打开可用，双状态筛选无命中不报错。
	ro, err := OpenReadOnly(path)
	if err != nil {
		t.Fatalf("迁移后只读打开: %v", err)
	}
	defer ro.Close()
	u, err = ro.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Rollback()
	fs, err := u.Findings().List(ctx, domain.FindingFilter{
		Verdicts: []domain.Verdict{domain.VerdictConfirmed},
	})
	if err != nil || len(fs) != 0 {
		t.Errorf("双状态筛选应为空: %v %d", err, len(fs))
	}
}
