package sqlite_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/store/sqlite"
)

// 八个 Repository 的 CRUD 覆盖。
func TestSQLiteBasicCRUD(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	u := begin(t, s)

	task := mustTask(t, "t1")
	if err := u.Tasks().Create(ctx, task); err != nil {
		t.Fatal(err)
	}
	gotTask, err := u.Tasks().Get(ctx, task.ID())
	if err != nil {
		t.Fatal(err)
	}
	if gotTask.Record().Name != "t1" {
		t.Errorf("task name = %q", gotTask.Record().Name)
	}

	in := mustInput(t, task.ID())
	if err := u.Inputs().Create(ctx, in); err != nil {
		t.Fatal(err)
	}
	if _, err := u.Inputs().Get(ctx, in.ID()); err != nil {
		t.Fatal(err)
	}

	seedFP(t, u, "aabbccdd00112233", "hardcoded_cred", task.ID())
	f := mustFinding(t, task.ID(), "aabbccdd00112233", "hardcoded_cred")
	if err := u.Findings().Create(ctx, f); err != nil {
		t.Fatal(err)
	}
	ev := mustEvidence(t, f)
	if err := u.Evidence().Create(ctx, ev); err != nil {
		t.Fatal(err)
	}
	if _, err := u.Evidence().Get(ctx, ev.ID()); err != nil {
		t.Fatal(err)
	}

	fp := mustFP(t, "ffeeddccbbaa9988", "hardcoded_cred", task.ID())
	if err := u.Fingerprints().Upsert(ctx, fp); err != nil {
		t.Fatal(err)
	}
	if _, err := u.Fingerprints().Get(ctx, fp.Value()); err != nil {
		t.Fatal(err)
	}

	as := mustAsset(t)
	if err := u.Assets().Create(ctx, as); err != nil {
		t.Fatal(err)
	}
	rel := mustRel(t, domain.EntityFinding, string(f.ID()), domain.EntityAsset, string(as.ID()), ev.ID())
	if err := u.Relationships().Create(ctx, rel); err != nil {
		t.Fatal(err)
	}
	au := mustAudit(t, domain.AuditTaskCreated)
	if err := u.Audit().Create(ctx, au); err != nil {
		t.Fatal(err)
	}

	if err := u.Findings().UpdateStatus(ctx, f.ID(), domain.FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	gotF, _ := u.Findings().Get(ctx, f.ID())
	if gotF.Status() != domain.FindingConfirmed {
		t.Errorf("status = %s", gotF.Status())
	}
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestSQLiteTaskOwnershipAndFK(t *testing.T) {
	ctx := context.Background()
	u := begin(t, openStore(t))

	// 孤儿 finding（任务不存在）
	orphan := mustFinding(t, "NOSUCHTASK", "fp1", "r")
	if err := u.Findings().Create(ctx, orphan); !errors.Is(err, domain.ErrOwnershipMismatch) {
		t.Errorf("孤儿 Finding 应 ErrOwnershipMismatch: %v", err)
	}
	// 悬空 fingerprint（F1 对齐）
	task := mustTask(t, "t")
	_ = u.Tasks().Create(ctx, task)
	dangling := mustFinding(t, task.ID(), "nosuchfp", "r")
	if err := u.Findings().Create(ctx, dangling); !errors.Is(err, domain.ErrOwnershipMismatch) {
		t.Errorf("悬空 FingerprintID 应 ErrOwnershipMismatch: %v", err)
	}
	// 合法
	seedFP(t, u, "hasfp", "r", task.ID())
	ok := mustFinding(t, task.ID(), "hasfp", "r")
	if err := u.Findings().Create(ctx, ok); err != nil {
		t.Fatal(err)
	}
	// Evidence 指向未入库 finding
	ghost := mustFinding(t, task.ID(), "hasfp", "r")
	evG := mustEvidence(t, ghost)
	if err := u.Evidence().Create(ctx, evG); !errors.Is(err, domain.ErrOwnershipMismatch) {
		t.Errorf("未入库 Finding 的 Evidence 应拒绝: %v", err)
	}
	// Input 孤儿
	if err := u.Inputs().Create(ctx, mustInput(t, "NOTASK")); !errors.Is(err, domain.ErrOwnershipMismatch) {
		t.Errorf("孤儿 Input 应拒绝: %v", err)
	}
	// Evidence 不可变（UPDATE 触发器）
	f := ok
	ev := mustEvidence(t, f)
	if err := u.Evidence().Create(ctx, ev); err != nil {
		t.Fatal(err)
	}
	if err := sqlite.ExecRaw(u, `UPDATE evidence SET context_masked='hack' WHERE id=?`, string(ev.ID())); err == nil {
		t.Error("Evidence UPDATE 必须被触发器拒绝")
	}
}

func TestSQLiteFindingFilters(t *testing.T) {
	ctx := context.Background()
	u := begin(t, openStore(t))
	tA := mustTask(t, "A")
	tB := mustTask(t, "B")
	_ = u.Tasks().Create(ctx, tA)
	_ = u.Tasks().Create(ctx, tB)

	seedFP(t, u, "fp1", "rule_x", tA.ID())
	seedFP(t, u, "fp2", "rule_y", tB.ID())
	f1 := mustFinding(t, tA.ID(), "fp1", "rule_x")
	f2 := mustFinding(t, tB.ID(), "fp2", "rule_y")
	_ = u.Findings().Create(ctx, f1)
	_ = u.Findings().Create(ctx, f2)
	_ = u.Findings().UpdateStatus(ctx, f2.ID(), domain.FindingResolved)

	listA, _ := u.Findings().List(ctx, domain.FindingFilter{TaskID: tA.ID()})
	if len(listA) != 1 || listA[0].ID() != f1.ID() {
		t.Errorf("TaskID 过滤失败: %d", len(listA))
	}
	listR, _ := u.Findings().List(ctx, domain.FindingFilter{RuleIDs: []string{"rule_y"}})
	if len(listR) != 1 || listR[0].ID() != f2.ID() {
		t.Error("RuleIDs 过滤失败")
	}
	listS, _ := u.Findings().List(ctx, domain.FindingFilter{Statuses: []domain.FindingStatus{domain.FindingResolved}})
	if len(listS) != 1 {
		t.Error("Statuses 过滤失败")
	}
	listC, _ := u.Findings().List(ctx, domain.FindingFilter{MinConfidence: 95})
	if len(listC) != 0 {
		t.Error("MinConfidence 过滤失败")
	}
	all, _ := u.Findings().List(ctx, domain.FindingFilter{})
	if len(all) != 2 {
		t.Fatalf("应有 2 个 finding，实际 %d", len(all))
	}
	limited, _ := u.Findings().List(ctx, domain.FindingFilter{Limit: 1})
	if len(limited) != 1 {
		t.Error("Limit 分页失败")
	}
}

func TestSQLiteFingerprintPointers(t *testing.T) {
	ctx := context.Background()
	u := begin(t, openStore(t))
	taskA := mustTask(t, "A")
	taskB := mustTask(t, "B")
	_ = u.Tasks().Create(ctx, taskA)
	_ = u.Tasks().Create(ctx, taskB)

	fp := mustFP(t, "abc123abc123abc1", "r", taskA.ID())
	_ = u.Fingerprints().Upsert(ctx, fp)
	_ = fp.RecordHit(time.Now(), taskB.ID())
	_ = u.Fingerprints().Upsert(ctx, fp)

	got, _ := u.Fingerprints().Get(ctx, fp.Value())
	if got.Record().LastTaskID != taskB.ID() {
		t.Error("last_task_id 应更新")
	}
	if got.Record().FirstTaskID != taskA.ID() {
		t.Error("first_task_id 不应被改写")
	}
	if got.Record().TotalHits != 2 {
		t.Errorf("total_hits = %d", got.Record().TotalHits)
	}

	_ = u.Fingerprints().ClearTaskPointers(ctx, taskA.ID())
	got2, _ := u.Fingerprints().Get(ctx, fp.Value())
	if got2.Record().FirstTaskID != "" {
		t.Error("first_task_id 应被置空")
	}
	if got2.Record().LastTaskID != taskB.ID() {
		t.Error("last_task_id 指向 taskB 的不应清空")
	}
}

func TestSQLiteAuditRetention(t *testing.T) {
	ctx := context.Background()
	u := begin(t, openStore(t))
	_ = u.Audit().Create(ctx, mustAudit(t, domain.AuditTaskCreated))
	old := mustAudit(t, domain.AuditTaskStatusChanged)
	_ = u.Audit().Create(ctx, old)

	n, err := u.Audit().Prune(ctx, time.Now().Add(time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("Prune = %d, %v", n, err)
	}
	_ = u.Audit().Create(ctx, mustAudit(t, domain.AuditTaskRemoved))
	list, _ := u.Audit().List(ctx, domain.AuditFilter{})
	if len(list) != 1 {
		t.Errorf("Prune 后应剩 1 条，实际 %d", len(list))
	}
}

func TestSQLiteRelationshipEndpoints(t *testing.T) {
	ctx := context.Background()
	u := begin(t, openStore(t))
	task := mustTask(t, "t")
	_ = u.Tasks().Create(ctx, task)
	seedFP(t, u, "fp", "r", task.ID())
	f := mustFinding(t, task.ID(), "fp", "r")
	_ = u.Findings().Create(ctx, f)
	ev := mustEvidence(t, f)
	_ = u.Evidence().Create(ctx, ev)

	// 端点不存在
	bad := mustRel(t, domain.EntityAsset, "NOASSET", domain.EntityTask, string(task.ID()), ev.ID())
	if err := u.Relationships().Create(ctx, bad); !errors.Is(err, domain.ErrOwnershipMismatch) {
		t.Errorf("端点不存在应拒绝: %v", err)
	}
	// evidence_ref 不存在
	badEv := mustRel(t, domain.EntityTask, string(task.ID()), domain.EntityFinding, string(f.ID()), "NOEV")
	if err := u.Relationships().Create(ctx, badEv); !errors.Is(err, domain.ErrOwnershipMismatch) {
		t.Errorf("evidence_ref 不存在应拒绝: %v", err)
	}
	// 合法
	as := mustAsset(t)
	_ = u.Assets().Create(ctx, as)
	ok := mustRel(t, domain.EntityFinding, string(f.ID()), domain.EntityAsset, string(as.ID()), ev.ID())
	if err := u.Relationships().Create(ctx, ok); err != nil {
		t.Fatal(err)
	}
	list, err := u.Relationships().ListByEntity(ctx, domain.EntityFinding, string(f.ID()))
	if err != nil || len(list) != 1 {
		t.Errorf("ListByEntity = %d, %v", len(list), err)
	}
}

// 事务结束拒绝操作；重复 Commit 拒绝。
func TestSQLiteClosedTxn(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	u := begin(t, s)
	task := mustTask(t, "t")
	_ = u.Tasks().Create(ctx, task)
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := u.Commit(); !errors.Is(err, sqlite.ErrTxnClosed) {
		t.Errorf("重复 Commit 应 ErrTxnClosed: %v", err)
	}
	if err := u.Tasks().Create(ctx, mustTask(t, "x")); !errors.Is(err, sqlite.ErrTxnClosed) {
		t.Error("Commit 后 Create 应拒绝")
	}
	if _, err := u.Tasks().List(ctx, domain.TaskFilter{}); !errors.Is(err, sqlite.ErrTxnClosed) {
		t.Error("Commit 后 List 应拒绝")
	}
}
