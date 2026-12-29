package sqlite_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/store/sqlite"
)

func TestOpenReadOnlyDoesNotMutateOrRecover(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "ro.db")

	st1, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st1.Close()
	if !st1.OwnsWriterLease() {
		t.Fatal("首个 Open 应持有写者租约")
	}

	task := mustTask(t, "ro-running")
	u := begin(t, st1)
	if err := u.Tasks().Create(ctx, task); err != nil {
		t.Fatal(err)
	}
	if err := task.Start(); err != nil {
		t.Fatal(err)
	}
	if err := u.Tasks().Save(ctx, task); err != nil {
		t.Fatal(err)
	}
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}

	ro, err := sqlite.OpenReadOnly(path)
	if err != nil {
		t.Fatalf("OpenReadOnly 失败: %v", err)
	}
	defer ro.Close()
	if ro.OwnsWriterLease() {
		t.Fatal("OpenReadOnly 不应持有写者租约")
	}
	if ro.Path() != path {
		t.Fatalf("OpenReadOnly Path 不一致: %s", ro.Path())
	}

	// 只读 Begin（普通 BEGIN 而非 BEGIN IMMEDIATE）可正常读取并 Commit。
	uRO, err := ro.Begin(ctx)
	if err != nil {
		t.Fatalf("OpenReadOnly Begin 失败: %v", err)
	}
	got, err := uRO.Tasks().Get(ctx, task.ID())
	if err != nil {
		t.Fatalf("只读事务 Get 失败: %v", err)
	}
	if got.Status() != domain.TaskStatusRunning {
		t.Fatalf("只读查询不得改变 running 状态: %s", got.Status())
	}
	if err := uRO.Commit(); err != nil {
		t.Fatalf("只读事务 Commit 失败: %v", err)
	}

	// 底层 mode=ro + query_only 必须拒绝任何写语句，且 Rollback 后连接仍可用。
	uW, err := ro.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	werr := uW.Tasks().Create(ctx, mustTask(t, "ro-illegal-write"))
	if werr == nil {
		_ = uW.Rollback()
		t.Fatal("OpenReadOnly 上执行写入必须被 SQLite 拒绝")
	}
	if err := uW.Rollback(); err != nil {
		t.Fatalf("写拒绝后 Rollback 失败: %v", err)
	}

	// 再读一次确认连接池未被污染。
	uRO2, err := ro.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got2, err := uRO2.Tasks().Get(ctx, task.ID())
	_ = uRO2.Rollback()
	if err != nil || got2.Status() != domain.TaskStatusRunning {
		t.Fatalf("写拒绝后再次只读查询失败: status=%v err=%v", got2, err)
	}

	// 通过原持有方确认任务仍是 running。
	u1, err := st1.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	g1, err := u1.Tasks().Get(ctx, task.ID())
	_ = u1.Rollback()
	if err != nil || g1.Status() != domain.TaskStatusRunning {
		t.Fatalf("原 Store 中任务状态被改变: status=%v err=%v", g1, err)
	}
}

func TestOpenReadOnlyErrorsAndNoCreate(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.db")
	_, err := sqlite.OpenReadOnly(missing)
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("不存在文件应返回包装 os.ErrNotExist 的错误，实际 %v", err)
	}
	if _, serr := os.Stat(missing); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("OpenReadOnly 不得创建新库文件: stat=%v", serr)
	}
	if _, err := sqlite.OpenReadOnly(dir); err == nil {
		t.Fatal("目录路径 OpenReadOnly 应失败")
	}
	if _, err := sqlite.OpenReadOnly(filepath.Join(dir, "bad?x.db")); err == nil {
		t.Fatal("包含 ? 的非法路径 OpenReadOnly 应失败")
	}
}

func TestWriterLeaseLifecycleAndCloseReleases(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "lease.db")

	st1, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	task := mustTask(t, "lease-orphan")
	u := begin(t, st1)
	if err := u.Tasks().Create(ctx, task); err != nil {
		t.Fatal(err)
	}
	if err := task.Start(); err != nil {
		t.Fatal(err)
	}
	if err := u.Tasks().Save(ctx, task); err != nil {
		t.Fatal(err)
	}
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}

	// st1 存活持有租约时，第二个 Open 不得获得租约、不得恢复 running 任务。
	st2, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if st2.OwnsWriterLease() {
		t.Fatal("st1 存活时 st2 不应持有写者租约")
	}
	if err := st2.Close(); err != nil {
		t.Fatal(err)
	}
	// st2 关闭不影响 st1 继续持有租约（防止误关共享锁句柄的 bug）。
	if !st1.OwnsWriterLease() {
		t.Fatal("st2 关闭后 st1 应仍持有写者租约")
	}
	if err := st1.Close(); err != nil {
		t.Fatal(err)
	}

	// st1 已退出（Close），但任务行残留 running：下一个 Open 获取租约并正常执行崩溃恢复。
	st3, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st3.Close()
	if !st3.OwnsWriterLease() {
		t.Fatal("st1 关闭后 st3 应重新获取写者租约")
	}
	u3 := begin(t, st3)
	g3, err := u3.Tasks().Get(ctx, task.ID())
	_ = u3.Rollback()
	if err != nil {
		t.Fatal(err)
	}
	if g3.Status() != domain.TaskStatusFailed || g3.FailReason() != domain.FailReasonInterrupted {
		t.Fatalf("租约释放后重开应恢复孤儿 running 为 failed(interrupted)，实际 %s(%s)", g3.Status(), g3.FailReason())
	}
	if err := st3.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".writer.lock"); err != nil {
		t.Fatalf("写者租约锁文件应保留不删除: %v", err)
	}
}

// 纯读快照：外部连接持 BEGIN IMMEDIATE 写锁（未提交改名）时，
// BeginReadOnly 仍能读旧快照；写事务仍被单写者/写锁约束不退化。
func TestBeginReadOnlyUnderExternalWriteLock(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "readlock.db")
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	task := mustTask(t, "before-lock")
	u := begin(t, st)
	if err := u.Tasks().Create(ctx, task); err != nil {
		t.Fatal(err)
	}
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}

	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetMaxOpenConns(1)
	if _, err := raw.Exec(`PRAGMA busy_timeout=5000`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`UPDATE scan_tasks SET name='uncommitted' WHERE id=?`, string(task.ID())); err != nil {
		t.Fatal(err)
	}

	// 外部写锁下只读快照：读到旧名，不阻塞到 busy_timeout。
	rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	ru, err := st.BeginReadOnly(rctx)
	if err != nil {
		cancel()
		t.Fatalf("外部写锁下 BeginReadOnly 失败: %v", err)
	}
	got, err := ru.Tasks().Get(rctx, task.ID())
	cancel()
	if err != nil {
		_ = ru.Rollback()
		t.Fatalf("外部写锁下只读 Get 失败: %v", err)
	}
	if got.Record().Name != "before-lock" {
		t.Fatalf("只读快照应读旧值，实际 %q", got.Record().Name)
	}
	// 只读单元写操作被 query_only 拒绝；Commit 失败关闭。
	if err := ru.Tasks().Create(ctx, mustTask(t, "illegal")); err == nil {
		t.Fatal("只读单元写入必须被拒绝")
	}
	if err := ru.Commit(); err == nil {
		t.Fatal("只读单元 Commit 必须失败关闭")
	}

	// 本进程写事务与只读快照并发：写 tx 持 BEGIN IMMEDIATE 时读仍可用。
	if _, err := raw.Exec(`ROLLBACK`); err != nil {
		t.Fatal(err)
	}
	wu := begin(t, st)
	ru2, err := st.BeginReadOnly(ctx)
	if err != nil {
		_ = wu.Rollback()
		t.Fatalf("写事务活跃时 BeginReadOnly 失败: %v", err)
	}
	if _, err := ru2.Tasks().List(ctx, domain.TaskFilter{}); err != nil {
		_ = ru2.Rollback()
		_ = wu.Rollback()
		t.Fatalf("写事务活跃时只读 List 失败: %v", err)
	}
	if err := ru2.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := wu.Rollback(); err != nil {
		t.Fatal(err)
	}
	// 读后写路径仍可用（连接池未被 query_only 污染）。
	u2 := begin(t, st)
	if err := u2.Tasks().Create(ctx, mustTask(t, "after-read")); err != nil {
		_ = u2.Rollback()
		t.Fatalf("只读后写入失败: %v", err)
	}
	if err := u2.Commit(); err != nil {
		t.Fatal(err)
	}
}
