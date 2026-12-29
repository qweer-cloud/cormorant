package sqlite_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/store/sqlite"
	msqlite "modernc.org/sqlite"
)

func TestSQLiteDeleteFullCascade(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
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
	if _, err := u.Findings().Get(ctx, fOther.ID()); err != nil {
		t.Error("他任务 Finding 不受影响")
	}
	if _, err := u.Evidence().Get(ctx, evOther.ID()); err != nil {
		t.Error("他任务 Evidence 不受影响")
	}
}

func TestSQLiteDeleteRelationshipBothEndpoints(t *testing.T) {
	ctx := context.Background()
	u := begin(t, openStore(t))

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

	as1 := mustAsset(t)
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

func TestSQLiteDeleteAuditContract(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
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
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}

	// PurgeForTask 不写审计
	u2 := begin(t, s)
	task2 := mustTask(t, "t2")
	_ = u2.Tasks().Create(ctx, task2)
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
	relPurged, _ := u2.Audit().List(ctx, domain.AuditFilter{
		Actions: []domain.AuditAction{domain.AuditRelationshipPurged}, TargetID: string(task2.ID()),
	})
	taskRemoved, _ := u2.Audit().List(ctx, domain.AuditFilter{
		Actions: []domain.AuditAction{domain.AuditTaskRemoved}, TargetID: string(task2.ID()),
	})
	if len(relPurged) != 0 || len(taskRemoved) != 0 {
		t.Error("PurgeForTask 不得写审计")
	}
	_ = u2.Rollback()
}

func TestSQLiteDeleteAuditAlwaysTwo(t *testing.T) {
	ctx := context.Background()
	u := begin(t, openStore(t))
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

func TestSQLiteDeleteClearsFingerprintPointers(t *testing.T) {
	ctx := context.Background()
	u := begin(t, openStore(t))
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

func TestSQLiteDeleteMissingTask(t *testing.T) {
	u := begin(t, openStore(t))
	if err := u.Tasks().Delete(context.Background(), "NOSUCH"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("删除不存在任务应 ErrNotFound: %v", err)
	}
}

// 四阶段故障注入 + Rollback 后零部分提交。
func TestSQLiteDeleteFaultInjectionRollback(t *testing.T) {
	stages := []string{
		sqlite.DeleteFailAfterCascade,
		sqlite.DeleteFailAfterPurge,
		sqlite.DeleteFailAfterFingerprint,
		sqlite.DeleteFailAfterAuditPurged,
	}
	for _, st := range stages {
		t.Run(st, func(t *testing.T) {
			ctx := context.Background()
			s := openStore(t)
			u := begin(t, s)
			fx := setupDeleteFixture(t, u)
			if err := u.Commit(); err != nil {
				t.Fatal(err)
			}

			u2 := begin(t, s)
			restore := sqlite.SetDeleteFailPoint(func(stage string) error {
				if stage == st {
					return fmt.Errorf("injected failure at %s", stage)
				}
				return nil
			})
			err := u2.Tasks().Delete(ctx, fx.task.ID())
			restore()
			if err == nil {
				t.Fatal("注入故障时 Delete 必须返回错误")
			}
			if err := u2.Rollback(); err != nil {
				t.Fatal(err)
			}

			u3 := begin(t, s)
			assertFixtureIntact(t, u3, fx)
			_ = u3.Rollback()
		})
	}
}

// 误 Commit 兜底：语句级原子（SAVEPOINT），失败的 Delete 不得留下部分删除。
func TestSQLiteDeleteStatementAtomicOnMistakenCommit(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	u := begin(t, s)
	fx := setupDeleteFixture(t, u)
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}

	u2 := begin(t, s)
	restore := sqlite.SetDeleteFailPoint(func(stage string) error {
		if stage == sqlite.DeleteFailAfterCascade {
			return errors.New("injected")
		}
		return nil
	})
	err := u2.Tasks().Delete(ctx, fx.task.ID())
	restore()
	if err == nil {
		t.Fatal("注入故障时 Delete 必须返回错误")
	}
	// 违约场景：不 Rollback 直接 Commit——SAVEPOINT 已回滚 Delete，fixture 必须完好。
	if err := u2.Commit(); err != nil {
		t.Fatal(err)
	}
	u3 := begin(t, s)
	assertFixtureIntact(t, u3, fx)
	_ = u3.Rollback()
}

// Delete 失败后 Rollback：同事务其他写入整体丢弃；fixture 保留。
func TestSQLiteDeleteFaultRollbackDiscardsOtherWork(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	u := begin(t, s)
	fx := setupDeleteFixture(t, u)
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}

	u2 := begin(t, s)
	keep := mustTask(t, "keep")
	if err := u2.Tasks().Create(ctx, keep); err != nil {
		t.Fatal(err)
	}
	restore := sqlite.SetDeleteFailPoint(func(stage string) error {
		if stage == sqlite.DeleteFailAfterPurge {
			return errors.New("injected")
		}
		return nil
	})
	err := u2.Tasks().Delete(ctx, fx.task.ID())
	restore()
	if err == nil {
		t.Fatal("注入故障时 Delete 必须返回错误")
	}
	if err := u2.Rollback(); err != nil {
		t.Fatal(err)
	}
	u3 := begin(t, s)
	if _, err := u3.Tasks().Get(ctx, keep.ID()); !errors.Is(err, domain.ErrNotFound) {
		t.Error("Rollback 后 keep 任务应随事务整体丢弃")
	}
	assertFixtureIntact(t, u3, fx)
	_ = u3.Rollback()
}

// TestSQLiteDeleteQueryErrorNotSwallowed S3：查询错误不得吞成 ErrNotFound。
// ctx 取消时 Delete 必须返回 ctx 错误语义，只有真正"无此行"才 ErrNotFound。
func TestSQLiteDeleteQueryErrorNotSwallowed(t *testing.T) {
	s := openStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	u, err := s.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Rollback()
	cancel()

	err = u.Tasks().Delete(ctx, "ANY")
	if err == nil {
		t.Fatal("ctx 取消后 Delete 必须报错")
	}
	if errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("查询失败不得吞成 ErrNotFound: %v", err)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("必须返回 ctx 错误语义: %v", err)
	}
}

// TestSQLiteDeleteQueryErrorDeadlineExceeded S3 补测：DeadlineExceeded 同样透传。
func TestSQLiteDeleteQueryErrorDeadlineExceeded(t *testing.T) {
	s := openStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	u, err := s.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Rollback()
	<-ctx.Done() // 确定性等待截止时刻

	err = u.Tasks().Delete(ctx, "ANY")
	if err == nil {
		t.Fatal("截止后 Delete 必须报错")
	}
	if errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("超时不得吞成 ErrNotFound: %v", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("必须透传 DeadlineExceeded: %v", err)
	}
}

// ——— F1：SAVEPOINT 清理失败 → 丢弃连接，误 Commit 无法提交部分删除 ———

// TestDeleteSavepointCleanupFailureBlocksMistakenCommit
// 确定性故障注入：Delete 阶段失败 + SAVEPOINT 清理失败。
// 要求：① 原始 Delete 错误保留（不被清理错误覆盖）；② 误 Commit 必然失败；
// ③ 新事务中原 fixture 完整；④ Store 读写仍正常。
func TestDeleteSavepointCleanupFailureBlocksMistakenCommit(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	u := begin(t, s)
	fx := setupDeleteFixture(t, u)
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}

	u2 := begin(t, s)
	restore := sqlite.SetDeleteFailPoint(func(stage string) error {
		switch stage {
		case sqlite.DeleteFailAfterCascade:
			return errors.New("injected-delete-fail")
		case sqlite.DeleteFailSavepointCleanup:
			return errors.New("injected-cleanup-fail")
		}
		return nil
	})
	err := u2.Tasks().Delete(ctx, fx.task.ID())
	restore()
	if err == nil {
		t.Fatal("注入故障时 Delete 必须返回错误")
	}
	// ① 原始错误保留，不得被清理错误覆盖
	if !strings.Contains(err.Error(), "injected-delete-fail") {
		t.Fatalf("原始 Delete 错误必须保留: %v", err)
	}
	if strings.Contains(err.Error(), "injected-cleanup-fail") {
		t.Fatalf("清理错误不得覆盖原始错误: %v", err)
	}

	// ② 误 Commit：连接已丢弃，提交必然失败，部分删除无法落库
	cerr := u2.Commit()
	if cerr == nil {
		t.Fatal("清理失败丢弃连接后，误 Commit 必须失败")
	}
	if !errors.Is(cerr, sqlite.ErrConnDiscarded) {
		t.Fatalf("误 Commit 应返回 ErrConnDiscarded: %v", cerr)
	}

	// ③ 新事务验证原始数据完整
	u3 := begin(t, s)
	assertFixtureIntact(t, u3, fx)
	_ = u3.Rollback()

	// ④ Store 仍能正常读写闭环
	u4 := begin(t, s)
	keep := mustTask(t, "after-discard")
	if err := u4.Tasks().Create(ctx, keep); err != nil {
		t.Fatal(err)
	}
	if err := u4.Commit(); err != nil {
		t.Fatal(err)
	}
	u5 := begin(t, s)
	defer u5.Rollback()
	if _, err := u5.Tasks().Get(ctx, keep.ID()); err != nil {
		t.Fatalf("Store 应仍能正常读写: %v", err)
	}
}

// TestDeleteCleanupFailureUnitSemantics 连接丢弃后的 UnitOfWork 行为契约：
// 仓储操作拒绝（ErrConnDiscarded）、Rollback 幂等成功（不再触碰失效连接）。
func TestDeleteCleanupFailureUnitSemantics(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	u := begin(t, s)
	fx := setupDeleteFixture(t, u)
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}

	u2 := begin(t, s)
	restore := sqlite.SetDeleteFailPoint(func(stage string) error {
		if stage == sqlite.DeleteFailAfterCascade || stage == sqlite.DeleteFailSavepointCleanup {
			return errors.New("injected")
		}
		return nil
	})
	err := u2.Tasks().Delete(ctx, fx.task.ID())
	restore()
	if err == nil {
		t.Fatal("注入故障时 Delete 必须返回错误")
	}

	// 丢弃后仓储操作必须拒绝，不得触碰失效连接
	if _, err := u2.Tasks().Get(ctx, fx.task.ID()); !errors.Is(err, sqlite.ErrConnDiscarded) {
		t.Fatalf("丢弃后仓储操作应返回 ErrConnDiscarded: %v", err)
	}
	// Rollback 幂等成功（fail-stop 调用方正常收尾）
	if err := u2.Rollback(); err != nil {
		t.Fatalf("丢弃后 Rollback 应幂等成功: %v", err)
	}
	// 重复 Rollback → ErrTxnClosed
	if err := u2.Rollback(); !errors.Is(err, sqlite.ErrTxnClosed) {
		t.Fatalf("事务结束后 Rollback 应返回 ErrTxnClosed: %v", err)
	}

	// Store 可继续使用
	u3 := begin(t, s)
	assertFixtureIntact(t, u3, fx)
	_ = u3.Rollback()
}

// TestDeleteSuccessDoesNotDiscardConn 正常成功路径不得误丢弃连接：
// Delete+Commit 后连接干净回池，后续事务复用正常。
func TestDeleteSuccessDoesNotDiscardConn(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	u := begin(t, s)
	fx := setupDeleteFixture(t, u)
	if err := u.Tasks().Delete(ctx, fx.task.ID()); err != nil {
		t.Fatal(err)
	}
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}

	st := s.DBStats()
	if st.OpenConnections == 0 {
		t.Fatalf("成功路径连接应正常回池而非丢弃: Open=%d Idle=%d", st.OpenConnections, st.Idle)
	}

	// 后续事务正常，且被删任务确实消失
	u2 := begin(t, s)
	defer u2.Rollback()
	if _, err := u2.Tasks().Get(ctx, fx.task.ID()); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("成功 Delete 后任务应消失: %v", err)
	}
	keep := mustTask(t, "post-success")
	if err := u2.Tasks().Create(ctx, keep); err != nil {
		t.Fatal(err)
	}
}

// ——— F2：FK 错误映射保留哨兵 + 底层 SQLite 错误 ———

// TestMapErrFKPreservesSentinelAndSQLiteError FK 违规时 errors.Is 识别
// ErrOwnershipMismatch，errors.As 提取 *sqlite.Error。
func TestMapErrFKPreservesSentinelAndSQLiteError(t *testing.T) {
	s := openStore(t)
	u := begin(t, s)
	defer u.Rollback()

	// 立即 FK 检查下插入孤儿行 → 真实 FK 违规
	err := sqlite.ExecRaw(u,
		`INSERT INTO findings(id,task_id,fingerprint_id,rule_id,tier,match_confidence,severity,validation_status,status,value_masked,found_at,created_at)
		 VALUES('f-fk-test','no-such-task','no-such-fp','r','A',90,'high','checksum-valid','open','a***b','2026-01-01T00:00:00.000000000Z','2026-01-01T00:00:00.000000000Z')`)
	if err == nil {
		t.Fatal("FK 违规必须报错")
	}
	if !errors.Is(err, domain.ErrOwnershipMismatch) {
		t.Fatalf("errors.Is 必须识别 ErrOwnershipMismatch: %v", err)
	}
	var se *msqlite.Error
	if !errors.As(err, &se) {
		t.Fatalf("errors.As 必须提取底层 sqlite.Error: %v", err)
	}
	if se == nil {
		t.Fatal("提取的 sqlite.Error 不得为 nil")
	}
}
