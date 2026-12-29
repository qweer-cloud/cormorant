package memory_test

import (
	"context"
	"errors"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/store/memory"
)

// task rm 完整级联：inputs/findings/evidence 删除，任务删除。
func TestDeleteFullCascade(t *testing.T) {
	ctx := context.Background()
	s := newStore()
	u := begin(t, s)

	task := mustTask(t, "victim")
	other := mustTask(t, "survivor")
	_ = u.Tasks().Create(ctx, task)
	_ = u.Tasks().Create(ctx, other)

	in := mustInput(t, task.ID())
	_ = u.Inputs().Create(ctx, in)
	seedFP(t, u, "fpV", "r", task.ID())
	f := mustFinding(t, task.ID(), "fpV", "r")
	_ = u.Findings().Create(ctx, f)
	ev := mustEvidence(t, f)
	_ = u.Evidence().Create(ctx, ev)

	seedFP(t, u, "fpO", "r", other.ID())
	fOther := mustFinding(t, other.ID(), "fpO", "r")
	_ = u.Findings().Create(ctx, fOther)
	evOther := mustEvidence(t, fOther)
	_ = u.Evidence().Create(ctx, evOther)

	if err := u.Tasks().Delete(ctx, task.ID()); err != nil {
		t.Fatal(err)
	}

	if _, err := u.Tasks().Get(ctx, task.ID()); !errors.Is(err, domain.ErrNotFound) {
		t.Error("任务应被删除")
	}
	if _, err := u.Inputs().Get(ctx, in.ID()); !errors.Is(err, domain.ErrNotFound) {
		t.Error("Input 应级联删除")
	}
	if _, err := u.Findings().Get(ctx, f.ID()); !errors.Is(err, domain.ErrNotFound) {
		t.Error("Finding 应级联删除")
	}
	if _, err := u.Evidence().Get(ctx, ev.ID()); !errors.Is(err, domain.ErrNotFound) {
		t.Error("Evidence 应级联删除")
	}
	// 他任务数据不受影响
	if _, err := u.Findings().Get(ctx, fOther.ID()); err != nil {
		t.Error("他任务 Finding 不受影响")
	}
	if _, err := u.Evidence().Get(ctx, evOther.ID()); err != nil {
		t.Error("他任务 Evidence 不受影响")
	}
}

// Relationship 双端点清理边界：asset→task / task→asset / finding→task 必删；
// 无关关系保留。
func TestDeleteRelationshipBothEndpoints(t *testing.T) {
	ctx := context.Background()
	s := newStore()
	u := begin(t, s)

	taskA := mustTask(t, "A")
	taskB := mustTask(t, "B")
	_ = u.Tasks().Create(ctx, taskA)
	_ = u.Tasks().Create(ctx, taskB)

	seedFP(t, u, "fpA", "r", taskA.ID())
	fA := mustFinding(t, taskA.ID(), "fpA", "r")
	_ = u.Findings().Create(ctx, fA)
	evA := mustEvidence(t, fA)
	_ = u.Evidence().Create(ctx, evA)

	seedFP(t, u, "fpB", "r", taskB.ID())
	fB := mustFinding(t, taskB.ID(), "fpB", "r")
	_ = u.Findings().Create(ctx, fB)
	evB := mustEvidence(t, fB)
	_ = u.Evidence().Create(ctx, evB)

	as1 := mustAsset(t) // asset 端点
	_ = u.Assets().Create(ctx, as1)
	as2 := mustAsset(t)
	_ = u.Assets().Create(ctx, as2)
	as3 := mustAsset(t)
	_ = u.Assets().Create(ctx, as3)
	as4 := mustAsset(t)
	_ = u.Assets().Create(ctx, as4)
	fpKeep := mustFP(t, "fp-keep", "r", taskB.ID())
	_ = u.Fingerprints().Upsert(ctx, fpKeep)

	rAssetToTask := mustRel(t, domain.EntityAsset, string(as1.ID()), domain.EntityTask, string(taskA.ID()), evA.ID())
	rTaskToAsset := mustRel(t, domain.EntityTask, string(taskA.ID()), domain.EntityAsset, string(as2.ID()), evA.ID())
	rFindingToTask := mustRel(t, domain.EntityFinding, string(fA.ID()), domain.EntityTask, string(taskA.ID()), evA.ID())
	rKept := mustRel(t, domain.EntityAsset, string(as3.ID()), domain.EntityFingerprint, string(fpKeep.Value()), evB.ID())
	rKeptFinding := mustRel(t, domain.EntityFinding, string(fB.ID()), domain.EntityAsset, string(as4.ID()), evB.ID())

	for _, rel := range []*domain.Relationship{rAssetToTask, rTaskToAsset, rFindingToTask, rKept, rKeptFinding} {
		if err := u.Relationships().Create(ctx, rel); err != nil {
			t.Fatal(err)
		}
	}

	if err := u.Tasks().Delete(ctx, taskA.ID()); err != nil {
		t.Fatal(err)
	}

	for _, id := range []domain.RelationshipID{rAssetToTask.ID(), rTaskToAsset.ID(), rFindingToTask.ID()} {
		if _, err := u.Relationships().Get(ctx, id); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("关系 %s 引用被删任务/发现，必须清理", id)
		}
	}
	for _, id := range []domain.RelationshipID{rKept.ID(), rKeptFinding.ID()} {
		if _, err := u.Relationships().Get(ctx, id); err != nil {
			t.Errorf("关系 %s 两端实体存活且证据在，必须保留: %v", id, err)
		}
	}
}

// 审计责任唯一：Delete 写恰好一条 purged + 一条 removed；PurgeForTask 不写审计。
func TestDeleteAuditContract(t *testing.T) {
	ctx := context.Background()
	s := newStore()
	u := begin(t, s)

	task := mustTask(t, "t")
	_ = u.Tasks().Create(ctx, task)
	seedFP(t, u, "fp", "r", task.ID())
	f := mustFinding(t, task.ID(), "fp", "r")
	_ = u.Findings().Create(ctx, f)
	ev := mustEvidence(t, f)
	_ = u.Evidence().Create(ctx, ev)
	as := mustAsset(t)
	_ = u.Assets().Create(ctx, as)

	// 两条关系 → purged 审计仍恰好一条
	for i := 0; i < 2; i++ {
		rel := mustRel(t, domain.EntityFinding, string(f.ID()), domain.EntityAsset, string(as.ID()), ev.ID())
		_ = u.Relationships().Create(ctx, rel)
	}

	if err := u.Tasks().Delete(ctx, task.ID()); err != nil {
		t.Fatal(err)
	}
	if n := countAudit(t, u, domain.AuditTaskRemoved); n != 1 {
		t.Errorf("task.removed 应恰好 1 条，实际 %d", n)
	}
	if n := countAudit(t, u, domain.AuditRelationshipPurged); n != 1 {
		t.Errorf("relationship.purged 应恰好 1 条，实际 %d", n)
	}
	// AuditEvent 不随 task 删除（上面审计仍在）
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}

	// PurgeForTask 单独调用不写审计
	u2 := begin(t, s)
	task2 := mustTask(t, "t2")
	_ = u2.Tasks().Create(ctx, task2)
	rel2 := mustRel(t, domain.EntityTask, string(task2.ID()), domain.EntityAsset, string(as.ID()), "EVSOME")
	// EVSOME 不存在 → Create 拒绝；换一条合法的
	_ = rel2
	seedFP(t, u2, "fp2", "r", task2.ID())
	f2 := mustFinding(t, task2.ID(), "fp2", "r")
	_ = u2.Findings().Create(ctx, f2)
	ev2 := mustEvidence(t, f2)
	_ = u2.Evidence().Create(ctx, ev2)
	relOK := mustRel(t, domain.EntityTask, string(task2.ID()), domain.EntityAsset, string(as.ID()), ev2.ID())
	_ = u2.Relationships().Create(ctx, relOK)

	n, err := u2.Relationships().PurgeForTask(ctx, task2.ID())
	if err != nil || n != 1 {
		t.Fatalf("PurgeForTask = %d, %v", n, err)
	}
	// 只统计本任务相关的审计（避免把前一事务已提交的审计算进来）
	relPurged, _ := u2.Audit().List(ctx, domain.AuditFilter{
		Actions: []domain.AuditAction{domain.AuditRelationshipPurged}, TargetID: string(task2.ID()),
	})
	taskRemoved, _ := u2.Audit().List(ctx, domain.AuditFilter{
		Actions: []domain.AuditAction{domain.AuditTaskRemoved}, TargetID: string(task2.ID()),
	})
	if len(relPurged) != 0 {
		t.Error("PurgeForTask 不得写审计")
	}
	if len(taskRemoved) != 0 {
		t.Error("PurgeForTask 不得写 task.removed")
	}
	// 任务仍在（Purge 不删任务）
	if _, err := u2.Tasks().Get(ctx, task2.ID()); err != nil {
		t.Error("PurgeForTask 不应删除任务")
	}
	_ = u2.Rollback()
}

// 无关系被清理时 Delete 仍写一条 purged（count=0）与一条 removed——契约固定为恰好各一条。
func TestDeleteAuditAlwaysTwo(t *testing.T) {
	ctx := context.Background()
	u := begin(t, newStore())
	task := mustTask(t, "lonely")
	_ = u.Tasks().Create(ctx, task)

	if err := u.Tasks().Delete(ctx, task.ID()); err != nil {
		t.Fatal(err)
	}
	if n := countAudit(t, u, domain.AuditRelationshipPurged); n != 1 {
		t.Errorf("无关系时仍应写恰好 1 条 purged，实际 %d", n)
	}
	if n := countAudit(t, u, domain.AuditTaskRemoved); n != 1 {
		t.Errorf("应写恰好 1 条 removed，实际 %d", n)
	}
}

// Fingerprint 指针随 task rm 置空，行本身保留。
func TestDeleteClearsFingerprintPointers(t *testing.T) {
	ctx := context.Background()
	u := begin(t, newStore())
	task := mustTask(t, "t")
	_ = u.Tasks().Create(ctx, task)
	fp := mustFP(t, "ffffeeee00001111", "r", task.ID())
	_ = u.Fingerprints().Upsert(ctx, fp)

	if err := u.Tasks().Delete(ctx, task.ID()); err != nil {
		t.Fatal(err)
	}
	got, err := u.Fingerprints().Get(ctx, fp.Value())
	if err != nil {
		t.Fatal("指纹行应保留")
	}
	if got.Record().FirstTaskID != "" || got.Record().LastTaskID != "" {
		t.Error("指纹任务指针应被置空")
	}
}

// Delete 不存在的任务 → ErrNotFound。
func TestDeleteMissingTask(t *testing.T) {
	u := begin(t, newStore())
	if err := u.Tasks().Delete(context.Background(), "NOSUCH"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("删除不存在任务应 ErrNotFound: %v", err)
	}
}

// Delete 失败（对已结束事务）不产生任何变更。
func TestDeleteOnClosedTxn(t *testing.T) {
	ctx := context.Background()
	s := newStore()
	u := begin(t, s)
	task := mustTask(t, "t")
	_ = u.Tasks().Create(ctx, task)
	_ = u.Commit()

	if err := u.Tasks().Delete(ctx, task.ID()); !errors.Is(err, memory.ErrTxnClosed) {
		t.Errorf("已结束事务 Delete 应拒绝: %v", err)
	}
	u2 := begin(t, s)
	if _, err := u2.Tasks().Get(ctx, task.ID()); err != nil {
		t.Error("失败的 Delete 不得产生变更")
	}
	_ = u2.Rollback()
}
