package sqlite_test

import (
	"context"
	"errors"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/store/memory"
	"cormorant/internal/store/sqlite"
)

// 契约一致性：对同一组业务场景，Memory 与 SQLite 的可观测结果一致。
// 注意：本文件是「双后端对照」，不是用 memory 结果证明 sqlite 正确；
// sqlite 自身的正确性由 store/delete/txn 等测试独立覆盖。

func bothStores(t *testing.T) (*sqlite.Store, *memory.Store) {
	t.Helper()
	ms := memory.New()
	ss := openStore(t)
	return ss, ms
}

func TestContractFindingRequiresFingerprint(t *testing.T) {
	ctx := context.Background()
	ss, ms := bothStores(t)

	check := func(t *testing.T, s domain.Store) {
		u, err := s.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		task := mustTask(t, "t")
		if err := u.Tasks().Create(ctx, task); err != nil {
			t.Fatal(err)
		}
		orphan := mustFinding(t, task.ID(), "nosuchfp", "r")
		if err := u.Findings().Create(ctx, orphan); !errors.Is(err, domain.ErrOwnershipMismatch) {
			t.Errorf("悬空 fingerprint 应 ErrOwnershipMismatch: %v", err)
		}
		seedFP(t, u, "hasfp", "r", task.ID())
		ok := mustFinding(t, task.ID(), "hasfp", "r")
		if err := u.Findings().Create(ctx, ok); err != nil {
			t.Errorf("指纹存在应放行: %v", err)
		}
		_ = u.Rollback()
	}
	t.Run("sqlite", func(t *testing.T) { check(t, ss) })
	t.Run("memory", func(t *testing.T) { check(t, ms) })
}

func TestContractDeleteCascadeAndAudit(t *testing.T) {
	ctx := context.Background()
	ss, ms := bothStores(t)

	check := func(t *testing.T, s domain.Store) {
		u, err := s.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		fx := setupDeleteFixture(t, u)
		if err := u.Tasks().Delete(ctx, fx.task.ID()); err != nil {
			t.Fatal(err)
		}
		if _, err := u.Tasks().Get(ctx, fx.task.ID()); !errors.Is(err, domain.ErrNotFound) {
			t.Error("任务应删除")
		}
		if _, err := u.Findings().Get(ctx, fx.f.ID()); !errors.Is(err, domain.ErrNotFound) {
			t.Error("Finding 应级联")
		}
		if _, err := u.Evidence().Get(ctx, fx.ev.ID()); !errors.Is(err, domain.ErrNotFound) {
			t.Error("Evidence 应级联")
		}
		if _, err := u.Relationships().Get(ctx, fx.rel.ID()); !errors.Is(err, domain.ErrNotFound) {
			t.Error("关系应清理")
		}
		got, err := u.Fingerprints().Get(ctx, fx.fp.Value())
		if err != nil {
			t.Error("指纹行应保留")
		} else if got.Record().FirstTaskID != "" {
			t.Error("指纹指针应置空")
		}
		if n := countAudit(t, u, domain.AuditTaskRemoved); n != 1 {
			t.Errorf("task.removed = %d", n)
		}
		if n := countAudit(t, u, domain.AuditRelationshipPurged); n != 1 {
			t.Errorf("relationship.purged = %d", n)
		}
		_ = u.Rollback()
	}
	t.Run("sqlite", func(t *testing.T) { check(t, ss) })
	t.Run("memory", func(t *testing.T) { check(t, ms) })
}

func TestContractClosedTxnRejects(t *testing.T) {
	ctx := context.Background()
	ss, ms := bothStores(t)

	check := func(t *testing.T, s domain.Store) {
		u, err := s.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := u.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := u.Tasks().Create(ctx, mustTask(t, "x")); err == nil {
			t.Error("结束后 Create 应拒绝")
		} else if !errors.Is(err, memory.ErrTxnClosed) && !errors.Is(err, sqlite.ErrTxnClosed) {
			t.Errorf("错误类型不一致: %v", err)
		}
	}
	t.Run("sqlite", func(t *testing.T) { check(t, ss) })
	t.Run("memory", func(t *testing.T) { check(t, ms) })
}

func TestContractOwnershipMismatch(t *testing.T) {
	ctx := context.Background()
	ss, ms := bothStores(t)

	check := func(t *testing.T, s domain.Store) {
		u, err := s.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		orphan := mustFinding(t, "NOTASK", "fp", "r")
		if err := u.Findings().Create(ctx, orphan); !errors.Is(err, domain.ErrOwnershipMismatch) {
			t.Errorf("孤儿 Finding: %v", err)
		}
		_ = u.Rollback()
	}
	t.Run("sqlite", func(t *testing.T) { check(t, ss) })
	t.Run("memory", func(t *testing.T) { check(t, ms) })
}
