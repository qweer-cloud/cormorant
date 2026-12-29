package memory_test

import (
	"context"
	"errors"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/store/memory"
)

// C-11：已取消 ctx Begin/操作确定性失败；事务 ctx 取消 Commit 不提交。
func TestCancelledContextMemory(t *testing.T) {
	s := memory.New()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Begin(ctx); err == nil {
		t.Fatal("已取消 ctx Begin 应失败")
	}
	u, err := s.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Tasks().Create(ctx, mustTask(t, "x")); err == nil {
		t.Fatal("已取消 ctx 操作应失败")
	}
	_ = u.Rollback()

	ctx2, cancel2 := context.WithCancel(context.Background())
	u2, err := s.Begin(ctx2)
	if err != nil {
		t.Fatal(err)
	}
	task := mustTask(t, "y")
	if err := u2.Tasks().Create(context.Background(), task); err != nil {
		t.Fatal(err)
	}
	cancel2()
	if err := u2.Commit(); err == nil {
		t.Fatal("事务 ctx 取消后 Commit 应失败")
	}
	u3, _ := s.Begin(context.Background())
	if _, err := u3.Tasks().Get(context.Background(), task.ID()); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("取消事务不应提交: %v", err)
	}
	_ = u3.Rollback()
}

// C-12/C-15：与 sqlite 一致的碰撞/校验语义。
func TestContractHardeningMemory(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	u, _ := s.Begin(ctx)
	task := mustTask(t, "c")
	_ = u.Tasks().Create(ctx, task)
	seedFP(t, u, "fp1", "rule-a", task.ID())
	if err := u.Fingerprints().Upsert(ctx, mustFP(t, "fp1", "rule-b", task.ID())); !errors.Is(err, memory.ErrFingerprintCollision) {
		t.Fatalf("碰撞应拒绝: %v", err)
	}
	f := mustFinding(t, task.ID(), "fp1", "rule-a")
	_ = u.Findings().Create(ctx, f)
	ev, _ := domain.NewEvidence(f, domain.EvidenceOption{
		Part: domain.PartText, Context: "c", RuleID: "rule-a", InputID: "no-input",
	})
	if err := u.Evidence().Create(ctx, ev); !errors.Is(err, domain.ErrOwnershipMismatch) {
		t.Fatalf("evidence input 不存在应拒绝: %v", err)
	}
	a, _ := domain.NewAsset(domain.AssetOption{
		Type: domain.AssetHost, NormalizedIdentifier: "x.example.com", FingerprintID: "no-fp",
	})
	if err := u.Assets().Create(ctx, a); !errors.Is(err, domain.ErrOwnershipMismatch) {
		t.Fatalf("asset fingerprint 不存在应拒绝: %v", err)
	}
	many := make([]string, 1001)
	for i := range many {
		many[i] = "r"
	}
	if _, err := u.Findings().List(ctx, domain.FindingFilter{RuleIDs: many}); err == nil {
		t.Fatal("过滤项超上限应拒绝")
	}
	_ = u.Rollback()
}

// C-04：memory key 绑定与指纹迁移与 sqlite 一致。
func TestKeyBindingMigrateMemory(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	if err := s.BindFingerprintKeys(ctx, "key-1", nil); err != nil {
		t.Fatal(err)
	}
	u, _ := s.Begin(ctx)
	task := mustTask(t, "k")
	_ = u.Tasks().Create(ctx, task)
	seedFP(t, u, "old-fp", "r", task.ID())
	f := mustFinding(t, task.ID(), "old-fp", "r")
	_ = u.Findings().Create(ctx, f)
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := s.BindFingerprintKeys(ctx, "key-x", nil); !errors.Is(err, memory.ErrKeyMismatch) {
		t.Fatalf("未知钥应拒绝: %v", err)
	}
	if err := s.BindFingerprintKeys(ctx, "key-2", []string{"key-1"}); err != nil {
		t.Fatal(err)
	}
	u2, _ := s.Begin(ctx)
	mig := u2.(interface {
		MigrateFingerprint(context.Context, domain.FingerprintValue, domain.FingerprintValue) error
	})
	if err := mig.MigrateFingerprint(ctx, "old-fp", "new-fp"); err != nil {
		t.Fatal(err)
	}
	if err := u2.Commit(); err != nil {
		t.Fatal(err)
	}
	stats, _ := s.FingerprintKeyStats(ctx)
	if stats["key-2"] != 1 || stats["key-1"] != 0 {
		t.Fatalf("stats=%v", stats)
	}
}
