package sqlite_test

import (
	"context"
	"errors"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/store/sqlite"
)

// S1 回归：事务收尾（COMMIT/ROLLBACK）不依赖业务 Context，
// 失败的收尾绝不把带残留事务的连接归还连接池。
// 修复前实测：业务 ctx 取消后 ROLLBACK 失败、脏连接回池 → Begin 5/5 永久失败。

// TestSQLiteCtxCancelRollbackRecovers 业务 ctx 取消后 Rollback 必须成功收尾，
// 且连接池继续可用、写入不落库。
func TestSQLiteCtxCancelRollbackRecovers(t *testing.T) {
	s := openStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	u, err := s.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	task := mustTask(t, "doomed")
	if err := u.Tasks().Create(ctx, task); err != nil {
		t.Fatal(err)
	}
	cancel()

	// ROLLBACK 用独立清理 ctx，不得随业务 ctx 一起失败。
	if err := u.Rollback(); err != nil {
		t.Fatalf("ctx 取消后 Rollback 必须成功并干净收尾: %v", err)
	}

	assertPoolUsable(t, s)
	assertNotCommitted(t, s, task.ID())
}

// TestSQLiteCtxCancelCommitDoomed 业务 ctx 取消后事务 doomed：
// Commit 返回 ctx 错误（与 database/sql Tx 语义一致）、不落库、连接不污染。
func TestSQLiteCtxCancelCommitDoomed(t *testing.T) {
	s := openStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	u, err := s.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	task := mustTask(t, "doomed")
	if err := u.Tasks().Create(ctx, task); err != nil {
		t.Fatal(err)
	}
	cancel()

	err = u.Commit()
	if err == nil {
		t.Fatal("ctx 取消后 Commit 必须返回错误（doomed 事务不可提交）")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("错误必须携带 ctx 语义: %v", err)
	}

	assertPoolUsable(t, s)
	assertNotCommitted(t, s, task.ID())
}

// TestSQLiteRollbackFailureDiscardsConn ROLLBACK 语句真实失败时连接必须丢弃。
// 制造方式：先在连接上执行 ROLLBACK（外部终止事务），再调 Rollback()——
// SQLite 返回真实错误 "cannot rollback - no transaction is active"。
func TestSQLiteRollbackFailureDiscardsConn(t *testing.T) {
	s := openStore(t)
	u, err := s.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	task := mustTask(t, "t")
	if err := u.Tasks().Create(context.Background(), task); err != nil {
		t.Fatal(err)
	}
	// 外部终止事务，制造真实的 ROLLBACK 失败。
	if err := sqlite.ExecRaw(u, "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	if err := u.Rollback(); err == nil {
		t.Fatal("无事务可回滚时 Rollback 必须报错")
	}

	// 坏连接不得回池：池中不应残留任何连接。
	st := s.DBStats()
	if st.OpenConnections != 0 {
		t.Fatalf("ROLLBACK 失败后连接不得回池: OpenConnections=%d Idle=%d", st.OpenConnections, st.Idle)
	}

	assertPoolUsable(t, s)
}

// TestSQLiteCommitFailureDiscardsConn COMMIT 与兜底 ROLLBACK 双失败时连接丢弃。
// 制造方式：外部 ROLLBACK 终止事务后调 Commit()——
// COMMIT 失败且兜底 ROLLBACK 也失败，连接状态不可信 → 丢弃。
func TestSQLiteCommitFailureDiscardsConn(t *testing.T) {
	s := openStore(t)
	u, err := s.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	task := mustTask(t, "t")
	if err := u.Tasks().Create(context.Background(), task); err != nil {
		t.Fatal(err)
	}
	if err := sqlite.ExecRaw(u, "ROLLBACK"); err != nil {
		t.Fatal(err)
	}

	err = u.Commit()
	if err == nil {
		t.Fatal("无事务时 Commit 必须报错")
	}

	st := s.DBStats()
	if st.OpenConnections != 0 {
		t.Fatalf("收尾双失败后连接不得回池: OpenConnections=%d Idle=%d", st.OpenConnections, st.Idle)
	}

	assertPoolUsable(t, s)
	assertNotCommitted(t, s, task.ID())
}

// TestSQLiteCommitFailureRollsBackAndRecovers COMMIT 真实失败（延迟外键在
// 提交时触发）但兜底 ROLLBACK 成功 → 连接干净回池、数据不落库、Store 可继续用。
func TestSQLiteCommitFailureRollsBackAndRecovers(t *testing.T) {
	s := openStore(t)
	u, err := s.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// 延迟外键：孤儿行可在事务内写入，COMMIT 时才违反 FK。
	if err := sqlite.ExecRaw(u, "PRAGMA defer_foreign_keys=1"); err != nil {
		t.Fatal(err)
	}
	if err := sqlite.ExecRaw(u,
		`INSERT INTO findings(id,task_id,fingerprint_id,rule_id,tier,match_confidence,severity,validation_status,status,value_masked,found_at,created_at)
		 VALUES('f-orphan','no-such-task','no-such-fp','r','A',90,'high','checksum-valid','open','a***b','2026-01-01T00:00:00.000000000Z','2026-01-01T00:00:00.000000000Z')`); err != nil {
		t.Fatal(err)
	}

	err = u.Commit()
	if err == nil {
		t.Fatal("延迟外键违规时 Commit 必须失败")
	}
	// F-ERRMAP：FK 失败映射 ErrOwnershipMismatch（原审查已确认的映射策略）。
	if !errors.Is(err, domain.ErrOwnershipMismatch) {
		t.Fatalf("FK 违规应映射 domain 错误: %v", err)
	}

	// 兜底 ROLLBACK 成功 → 连接干净回池（OpenConnections=1 且 Idle=1）。
	st := s.DBStats()
	if st.OpenConnections != 1 || st.Idle != 1 {
		t.Fatalf("ROLLBACK 成功后连接应干净回池: OpenConnections=%d Idle=%d", st.OpenConnections, st.Idle)
	}

	assertPoolUsable(t, s)

	// 孤儿行绝不落库。
	u2, err := s.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer u2.Rollback()
	if _, err := u2.Findings().Get(context.Background(), domain.FindingID("f-orphan")); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("未提交的孤儿行不得可见: %v", err)
	}
}

// assertPoolUsable 连续 Begin/Rollback 五次，验证 Store 未被脏连接打砖（S1 复现场景）。
func assertPoolUsable(t *testing.T, s *sqlite.Store) {
	t.Helper()
	for i := 0; i < 5; i++ {
		u, err := s.Begin(context.Background())
		if err != nil {
			t.Fatalf("第 %d 次 Begin 失败（坏连接回池回归）: %v", i+1, err)
		}
		if err := u.Rollback(); err != nil {
			t.Fatalf("第 %d 次 Rollback 失败: %v", i+1, err)
		}
	}
}

// assertNotCommitted 验证事务写入未落库。
func assertNotCommitted(t *testing.T, s *sqlite.Store, id domain.TaskID) {
	t.Helper()
	u, err := s.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer u.Rollback()
	if _, err := u.Tasks().Get(context.Background(), id); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("未提交数据不得可见: %v", err)
	}
}
