package memory_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/store/memory"
)

// ---- F1：Finding 创建必须引用已存在的 Fingerprint ----

// TestFindingCreateRequiresFingerprint 与 SQLite 外键
// findings.fingerprint_id → fingerprints 对齐：悬空引用必须拒绝。
func TestFindingCreateRequiresFingerprint(t *testing.T) {
	ctx := context.Background()
	u := begin(t, newStore())
	task := mustTask(t, "t")
	if err := u.Tasks().Create(ctx, task); err != nil {
		t.Fatal(err)
	}

	orphan := mustFinding(t, task.ID(), "nosuchfp", "r")
	if err := u.Findings().Create(ctx, orphan); !errors.Is(err, domain.ErrOwnershipMismatch) {
		t.Fatalf("不存在的 FingerprintID 应拒绝: %v", err)
	}

	seedFP(t, u, "hasfp", "r", task.ID())
	ok := mustFinding(t, task.ID(), "hasfp", "r")
	if err := u.Findings().Create(ctx, ok); err != nil {
		t.Fatalf("指纹存在时应放行: %v", err)
	}
}

// ---- F2：UnitOfWork 并发边界 ----

// TestUnitConcurrentOpsSerialized 同一 UnitOfWork 上并发写操作安全：
// 内部串行化，不 panic、不丢写入（旧实现并发写 map 可崩溃/损坏）。
func TestUnitConcurrentOpsSerialized(t *testing.T) {
	ctx := context.Background()
	s := newStore()
	u := begin(t, s)

	const n = 8
	tasks := make([]*domain.ScanTask, n)
	for i := range tasks {
		tasks[i] = mustTask(t, fmt.Sprintf("c%d", i))
	}
	errCh := make(chan error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(tk *domain.ScanTask) {
			defer wg.Done()
			errCh <- u.Tasks().Create(ctx, tk)
		}(tasks[i])
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("并发 Create 失败: %v", err)
		}
	}
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}
	u2 := begin(t, s)
	list, err := u2.Tasks().List(ctx, domain.TaskFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != n {
		t.Errorf("应提交 %d 个任务，实际 %d", n, len(list))
	}
	_ = u2.Rollback()
}

// TestCommitExcludesInflightOp Commit 与仓储操作互斥：
// 操作持锁期间 Commit 必须等待（TOCTOU 窗口关闭的直接验证），
// 释放后 Commit 才能完成，其后一切操作被拒。
func TestCommitExcludesInflightOp(t *testing.T) {
	s := newStore()
	u := begin(t, s)

	// 模拟一个"已过活跃性检查、尚未完成"的仓储操作。
	release := memory.LockUnitOfWork(u)
	done := make(chan error, 1)
	go func() { done <- u.Commit() }()

	select {
	case err := <-done:
		release()
		t.Fatalf("Commit 与仓储操作必须互斥，却提前完成: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// 提交后操作必须被拒绝，且不触碰已提交数据。
	if err := u.Tasks().Create(context.Background(), mustTask(t, "late")); !errors.Is(err, memory.ErrTxnClosed) {
		t.Errorf("Commit 后 Create 应拒绝: %v", err)
	}
}

// TestRollbackExcludesInflightOp Rollback 与仓储操作互斥（同上边界）。
func TestRollbackExcludesInflightOp(t *testing.T) {
	s := newStore()
	u := begin(t, s)

	release := memory.LockUnitOfWork(u)
	done := make(chan error, 1)
	go func() { done <- u.Rollback() }()

	select {
	case err := <-done:
		release()
		t.Fatalf("Rollback 与仓储操作必须互斥，却提前完成: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// ---- F3：Delete 故障注入与原子性 ----

// deleteFixture 一套完整的可删任务数据。
type deleteFixture struct {
	task  *domain.ScanTask
	in    *domain.ScanInput
	f     *domain.Finding
	ev    *domain.Evidence
	rel   *domain.Relationship
	fp    *domain.Fingerprint
	asset *domain.Asset
}

func setupDeleteFixture(t *testing.T, u domain.UnitOfWork) *deleteFixture {
	t.Helper()
	ctx := context.Background()
	task := mustTask(t, "victim")
	if err := u.Tasks().Create(ctx, task); err != nil {
		t.Fatal(err)
	}
	in := mustInput(t, task.ID())
	if err := u.Inputs().Create(ctx, in); err != nil {
		t.Fatal(err)
	}
	seedFP(t, u, "fpfix", "r", task.ID())
	f := mustFinding(t, task.ID(), "fpfix", "r")
	if err := u.Findings().Create(ctx, f); err != nil {
		t.Fatal(err)
	}
	ev := mustEvidence(t, f)
	if err := u.Evidence().Create(ctx, ev); err != nil {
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
	fp, err := u.Fingerprints().Get(ctx, domain.FingerprintValue("fpfix"))
	if err != nil {
		t.Fatal(err)
	}
	return &deleteFixture{task: task, in: in, f: f, ev: ev, rel: rel, fp: fp, asset: as}
}

// assertFixtureIntact 断言 fixture 整体原样保留（删除零生效）。
func assertFixtureIntact(t *testing.T, u domain.UnitOfWork, fx *deleteFixture) {
	t.Helper()
	ctx := context.Background()
	if _, err := u.Tasks().Get(ctx, fx.task.ID()); err != nil {
		t.Errorf("task 应保留: %v", err)
	}
	if _, err := u.Inputs().Get(ctx, fx.in.ID()); err != nil {
		t.Errorf("input 应保留: %v", err)
	}
	if _, err := u.Findings().Get(ctx, fx.f.ID()); err != nil {
		t.Errorf("finding 应保留: %v", err)
	}
	if _, err := u.Evidence().Get(ctx, fx.ev.ID()); err != nil {
		t.Errorf("evidence 应保留: %v", err)
	}
	if _, err := u.Relationships().Get(ctx, fx.rel.ID()); err != nil {
		t.Errorf("relationship 应保留: %v", err)
	}
	got, err := u.Fingerprints().Get(ctx, fx.fp.Value())
	if err != nil {
		t.Errorf("fingerprint 行应保留: %v", err)
	} else if got.Record().FirstTaskID != fx.task.ID() {
		t.Errorf("指纹 first_task_id 不应被改动: %q", got.Record().FirstTaskID)
	}
	if n := countAudit(t, u, domain.AuditRelationshipPurged); n != 0 {
		t.Errorf("不得写 relationship.purged 审计，实际 %d", n)
	}
	if n := countAudit(t, u, domain.AuditTaskRemoved); n != 0 {
		t.Errorf("不得写 task.removed 审计，实际 %d", n)
	}
}

// TestDeleteFaultInjectionRollback 真实故障注入（非"写完再 Rollback"代替）：
// 分别在级联删除 / Relationship 清理 / Fingerprint 更新 / AuditEvent 写入
// 四个阶段后注入错误，Delete 必须返回错误；按约定 Rollback 后
// committed 中不得存在任何部分提交。
func TestDeleteFaultInjectionRollback(t *testing.T) {
	stages := []struct {
		name string
	}{
		{memory.DeleteFailAfterCascade},
		{memory.DeleteFailAfterPurge},
		{memory.DeleteFailAfterFingerprint},
		{memory.DeleteFailAfterAuditPurged},
	}
	for _, st := range stages {
		t.Run(st.name, func(t *testing.T) {
			ctx := context.Background()
			s := newStore()
			u := begin(t, s)
			fx := setupDeleteFixture(t, u)
			if err := u.Commit(); err != nil {
				t.Fatal(err)
			}

			u2 := begin(t, s)
			restore := memory.SetDeleteFailPoint(func(stage string) error {
				if stage == st.name {
					return fmt.Errorf("injected failure at %s", stage)
				}
				return nil
			})
			err := u2.Tasks().Delete(ctx, fx.task.ID())
			restore()
			if err == nil {
				t.Fatal("注入故障时 Delete 必须返回错误")
			}
			// 契约：错误返回后必须 Rollback（fail-stop，不得 Commit）。
			if err := u2.Rollback(); err != nil {
				t.Fatal(err)
			}

			u3 := begin(t, s)
			assertFixtureIntact(t, u3, fx)
			_ = u3.Rollback()
		})
	}
}

// TestDeleteStatementAtomicOnMistakenCommit 语句级原子兜底：
// 即使调用方违反约定（错误后不 Rollback 而 Commit），
// Delete 的部分修改也不得进入 committed。
func TestDeleteStatementAtomicOnMistakenCommit(t *testing.T) {
	ctx := context.Background()
	s := newStore()
	u := begin(t, s)
	fx := setupDeleteFixture(t, u)
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}

	u2 := begin(t, s)
	restore := memory.SetDeleteFailPoint(func(stage string) error {
		if stage == memory.DeleteFailAfterCascade {
			return errors.New("injected")
		}
		return nil
	})
	err := u2.Tasks().Delete(ctx, fx.task.ID())
	restore()
	if err == nil {
		t.Fatal("注入故障时 Delete 必须返回错误")
	}
	// 违约场景：不 Rollback 直接 Commit——Delete 仍须零生效。
	if err := u2.Commit(); err != nil {
		t.Fatal(err)
	}

	u3 := begin(t, s)
	assertFixtureIntact(t, u3, fx)
	_ = u3.Rollback()
}

// TestDeleteFaultInjectionKeepsOtherTxnWork 事务级语义确认：
// Delete 失败只否决 Delete 自身；同事务此前的其他写入仍在工作副本中，
// 回滚则事务内全部写入（含其他操作）整体丢弃——与"错误后必须 Rollback"约定一致。
func TestDeleteFaultInjectionKeepsOtherTxnWork(t *testing.T) {
	ctx := context.Background()
	s := newStore()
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
	restore := memory.SetDeleteFailPoint(func(stage string) error {
		if stage == memory.DeleteFailAfterPurge {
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
	// keep 是失败事务内的写入：回滚后必须整体丢弃。
	if _, err := u3.Tasks().Get(ctx, keep.ID()); !errors.Is(err, domain.ErrNotFound) {
		t.Error("Rollback 后 keep 任务应随事务整体丢弃")
	}
	// fixture 已提交且回滚保留：必须完整存活。
	assertFixtureIntact(t, u3, fx)
	_ = u3.Rollback()
}
