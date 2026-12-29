package sqlite_test

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/store/sqlite"
)

// Rollback 后修改不可见；已提交数据保留。
func TestSQLiteRollbackDiscards(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	u1 := begin(t, s)
	task := mustTask(t, "t")
	_ = u1.Tasks().Create(ctx, task)
	if err := u1.Commit(); err != nil {
		t.Fatal(err)
	}

	u2 := begin(t, s)
	task2 := mustTask(t, "t2")
	_ = u2.Tasks().Create(ctx, task2)
	if err := u2.Rollback(); err != nil {
		t.Fatal(err)
	}

	u3 := begin(t, s)
	if _, err := u3.Tasks().Get(ctx, task2.ID()); !errors.Is(err, domain.ErrNotFound) {
		t.Error("Rollback 后修改不得可见")
	}
	if _, err := u3.Tasks().Get(ctx, task.ID()); err != nil {
		t.Error("已提交数据应保留")
	}
	_ = u3.Rollback()
}

// Commit 后新事务可见。
func TestSQLiteCommitVisibility(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	u1 := begin(t, s)
	task := mustTask(t, "t")
	_ = u1.Tasks().Create(ctx, task)
	if err := u1.Commit(); err != nil {
		t.Fatal(err)
	}
	u2 := begin(t, s)
	if _, err := u2.Tasks().Get(ctx, task.ID()); err != nil {
		t.Errorf("Commit 后新事务应可见: %v", err)
	}
	_ = u2.Rollback()
}

// 同一 UnitOfWork 并发操作安全（互斥串行，不丢写入）。
func TestSQLiteUnitConcurrentOps(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	u := begin(t, s)

	const n = 8
	tasks := make([]*domain.ScanTask, n)
	for i := range tasks {
		tasks[i] = mustTask(t, "c"+string(rune('0'+i)))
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

// Commit 与进行中的仓储操作互斥。
func TestSQLiteCommitExcludesInflightOp(t *testing.T) {
	s := openStore(t)
	u := begin(t, s)

	release := sqlite.LockUnitOfWork(u)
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
	if err := u.Tasks().Create(context.Background(), mustTask(t, "late")); !errors.Is(err, sqlite.ErrTxnClosed) {
		t.Errorf("Commit 后 Create 应拒绝: %v", err)
	}
}

// 单写者：第二个 Begin 等待第一个结束。
func TestSQLiteConcurrentTxnSerialized(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	u1 := begin(t, s)
	taskA := mustTask(t, "A")
	_ = u1.Tasks().Create(ctx, taskA)

	done := make(chan domain.UnitOfWork, 1)
	go func() {
		u2, err := s.Begin(ctx)
		if err != nil {
			done <- nil
			return
		}
		done <- u2
	}()

	select {
	case <-done:
		t.Fatal("第二个事务不应在第一个未结束时取得槽位")
	case <-time.After(50 * time.Millisecond):
	}
	if err := u1.Commit(); err != nil {
		t.Fatal(err)
	}
	u2 := <-done
	if u2 == nil {
		t.Fatal("第二个事务应能开启")
	}
	taskB := mustTask(t, "B")
	_ = u2.Tasks().Create(ctx, taskB)
	if _, err := u2.Tasks().Get(ctx, taskA.ID()); err != nil {
		t.Error("串行事务应看到前序提交")
	}
	_ = u2.Commit()
	u3 := begin(t, s)
	if _, err := u3.Tasks().Get(ctx, taskA.ID()); err != nil {
		t.Error("taskA 应保留")
	}
	if _, err := u3.Tasks().Get(ctx, taskB.ID()); err != nil {
		t.Error("taskB 不应被静默覆盖")
	}
	_ = u3.Rollback()
}

// WAL 重启持久化：写入→Close→重新 Open→数据仍在。
func TestSQLiteWALPersistenceAcrossReopen(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "persist.db")

	s1, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	u := begin(t, s1)
	task := mustTask(t, "persist")
	_ = u.Tasks().Create(ctx, task)
	seedFP(t, u, "fpP", "r", task.ID())
	f := mustFinding(t, task.ID(), "fpP", "r")
	_ = u.Findings().Create(ctx, f)
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}

	s2, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	u2 := begin(t, s2)
	got, err := u2.Tasks().Get(ctx, task.ID())
	if err != nil {
		t.Fatalf("重开后任务应可见: %v", err)
	}
	if got.ID() != task.ID() {
		t.Error("任务 ID 不一致")
	}
	if _, err := u2.Findings().Get(ctx, f.ID()); err != nil {
		t.Errorf("重开后 Finding 应可见: %v", err)
	}
	_ = u2.Rollback()
}

// 崩溃恢复：running → failed(interrupted)。
func TestSQLiteRecoverInterrupted(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "recover.db")
	s1, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	u := begin(t, s1)
	task := mustTask(t, "crashy")
	_ = u.Tasks().Create(ctx, task)
	if err := task.Start(); err != nil {
		t.Fatal(err)
	}
	if err := u.Tasks().Save(ctx, task); err != nil {
		t.Fatal(err)
	}
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}
	_ = s1.Close()

	s2, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	u2 := begin(t, s2)
	got, err := u2.Tasks().Get(ctx, task.ID())
	if err != nil {
		t.Fatal(err)
	}
	if got.Status() != domain.TaskStatusFailed {
		t.Errorf("崩溃恢复后应为 failed，实际 %s", got.Status())
	}
	if got.FailReason() != domain.FailReasonInterrupted {
		t.Errorf("fail_reason = %q", got.FailReason())
	}
	_ = u2.Rollback()
}

// 数据库损坏 / 路径非法。
func TestSQLiteOpenErrors(t *testing.T) {
	if _, err := sqlite.Open(""); err == nil {
		t.Error("空路径应报错")
	}
	// 损坏文件：写入非 SQLite 内容
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.db")
	if err := writeJunk(path); err != nil {
		t.Fatal(err)
	}
	if _, err := sqlite.Open(path); err == nil {
		t.Error("损坏数据库应报错")
	}
}

// 事务异常退出：只 Rollback 不 Commit，无部分写入。
func TestSQLiteTxnFailureLeavesNoPartial(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	u := begin(t, s)
	task := mustTask(t, "t")
	_ = u.Tasks().Create(ctx, task)
	seedFP(t, u, "fp", "r", task.ID())
	f := mustFinding(t, task.ID(), "fp", "r")
	_ = u.Findings().Create(ctx, f)
	_ = u.Rollback()

	u2 := begin(t, s)
	if _, err := u2.Tasks().Get(ctx, task.ID()); !errors.Is(err, domain.ErrNotFound) {
		t.Error("失败事务不得留下部分写入")
	}
	_ = u2.Rollback()
}

// Evidence 只读：仓库无 Update；底层 UPDATE 被触发器拒绝。
func TestSQLiteEvidenceImmutable(t *testing.T) {
	ctx := context.Background()
	u := begin(t, openStore(t))
	task := mustTask(t, "t")
	_ = u.Tasks().Create(ctx, task)
	seedFP(t, u, "fp", "r", task.ID())
	f := mustFinding(t, task.ID(), "fp", "r")
	_ = u.Findings().Create(ctx, f)
	ev := mustEvidence(t, f)
	_ = u.Evidence().Create(ctx, ev)

	g1, _ := u.Evidence().Get(ctx, ev.ID())
	g2, _ := u.Evidence().Get(ctx, ev.ID())
	r1, r2 := g1.Record(), g2.Record()
	if r1.ID != r2.ID || r1.Context != r2.Context {
		t.Error("Evidence 快照应稳定")
	}
	err := sqlite.ExecRaw(u, `UPDATE evidence SET context_masked='x' WHERE id=?`, string(ev.ID()))
	if err == nil {
		t.Error("Evidence UPDATE 必须失败")
	}
}
