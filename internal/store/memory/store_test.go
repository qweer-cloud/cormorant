package memory_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/store/memory"
)

// 八个 Repository 的基本创建、查询与更新。
func TestStoreBasicCRUD(t *testing.T) {
	ctx := context.Background()
	s := newStore()
	u := begin(t, s)

	task := mustTask(t, "t1")
	if err := u.Tasks().Create(ctx, task); err != nil {
		t.Fatal(err)
	}
	if _, err := u.Tasks().Get(ctx, task.ID()); err != nil {
		t.Fatal(err)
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

	// UpdateStatus
	if err := u.Findings().UpdateStatus(ctx, f.ID(), domain.FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	got, _ := u.Findings().Get(ctx, f.ID())
	if got.Status() != domain.FindingConfirmed {
		t.Errorf("status = %s", got.Status())
	}

	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}
}

// 任务归属约束：Finding/Input 必须挂在已有任务上。
func TestStoreTaskOwnership(t *testing.T) {
	ctx := context.Background()
	u := begin(t, newStore())

	orphan := mustFinding(t, "NOSUCHTASK", "fp1", "r")
	if err := u.Findings().Create(ctx, orphan); !errors.Is(err, domain.ErrOwnershipMismatch) {
		t.Errorf("孤儿 Finding 应拒绝: %v", err)
	}
	in := mustInput(t, "NOSUCHTASK")
	if err := u.Inputs().Create(ctx, in); !errors.Is(err, domain.ErrOwnershipMismatch) {
		t.Errorf("孤儿 Input 应拒绝: %v", err)
	}
}

// Finding/Evidence 关联完整性：Evidence 归属 Finding 且 task 一致。
func TestStoreEvidenceIntegrity(t *testing.T) {
	ctx := context.Background()
	u := begin(t, newStore())

	taskA := mustTask(t, "a")
	taskB := mustTask(t, "b")
	_ = u.Tasks().Create(ctx, taskA)
	_ = u.Tasks().Create(ctx, taskB)

	seedFP(t, u, "fpA", "r", taskA.ID())
	fA := mustFinding(t, taskA.ID(), "fpA", "r")
	_ = u.Findings().Create(ctx, fA)

	// Evidence 指向不存在的 finding
	ev, _ := domain.NewEvidence(fA, domain.EvidenceOption{Part: domain.PartText, Context: "x"})
	// 篡改归属：用另一任务的 finding 构造的证据再改不了（构造即绑定），
	// 这里验证 store 层：伪造 record 路径——用 fA 的证据 Create 后检查归属即可。
	if err := u.Evidence().Create(ctx, ev); err != nil {
		t.Fatal(err)
	}

	// 不存在 finding 的证据：直接构造非法（无法通过 NewEvidence），store 再校验
	fGhost := mustFinding(t, taskA.ID(), "fpG", "r") // 未入库
	evG := mustEvidence(t, fGhost)
	if err := u.Evidence().Create(ctx, evG); !errors.Is(err, domain.ErrOwnershipMismatch) {
		t.Errorf("未入库 Finding 的 Evidence 应拒绝: %v", err)
	}
}

// Evidence 不可变：无 Update 接口，Create 后快照稳定。
func TestStoreEvidenceImmutable(t *testing.T) {
	ctx := context.Background()
	u := begin(t, newStore())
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
	if r1.ID != r2.ID || r1.Context != r2.Context || r1.FindingID != r2.FindingID {
		t.Error("Evidence 快照应稳定")
	}
}

// 查询结果与 Store 内部隔离：改返回实体不影响库内。
func TestStoreQueryIsolation(t *testing.T) {
	ctx := context.Background()
	u := begin(t, newStore())
	task := mustTask(t, "t")
	_ = u.Tasks().Create(ctx, task)
	seedFP(t, u, "fp", "r", task.ID())
	f := mustFinding(t, task.ID(), "fp", "r")
	_ = u.Findings().Create(ctx, f)

	got, _ := u.Findings().Get(ctx, f.ID())
	_ = got.SetStatus(domain.FindingFalsePositive)

	again, _ := u.Findings().Get(ctx, f.ID())
	if again.Status() != domain.FindingOpen {
		t.Error("外部 SetStatus 不得污染 Store 内部状态")
	}

	// Record 快照 Meta 隔离
	seedFP(t, u, "fp2", "r2", task.ID())
	f2 := mustFinding(t, task.ID(), "fp2", "r2")
	_ = u.Findings().Create(ctx, f2)
	got2, _ := u.Findings().Get(ctx, f2.ID())
	rec := got2.Record()
	if rec.Meta == nil {
		rec.Meta = map[string]string{}
	}
	rec.Meta["hack"] = "1"
	again2, _ := u.Findings().Get(ctx, f2.ID())
	if _, ok := again2.Record().Meta["hack"]; ok {
		t.Error("Record Meta 不得反向污染")
	}
}

// Commit 后数据对新事务可见。
func TestCommitVisibility(t *testing.T) {
	ctx := context.Background()
	s := newStore()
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

// Rollback 后修改不可见。
func TestRollbackDiscards(t *testing.T) {
	ctx := context.Background()
	s := newStore()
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

// 事务中途失败：未 Commit 的批量写入整体消失（等价 Rollback）。
func TestTxnFailureLeavesNoPartial(t *testing.T) {
	ctx := context.Background()
	s := newStore()
	u := begin(t, s)
	task := mustTask(t, "t")
	_ = u.Tasks().Create(ctx, task)
	seedFP(t, u, "fp", "r", task.ID())
	f := mustFinding(t, task.ID(), "fp", "r")
	_ = u.Findings().Create(ctx, f)
	// 模拟中途失败 → Rollback
	_ = u.Rollback()

	u2 := begin(t, s)
	if _, err := u2.Tasks().Get(ctx, task.ID()); !errors.Is(err, domain.ErrNotFound) {
		t.Error("失败事务不得留下部分写入")
	}
	_ = u2.Rollback()
}

// Commit 失败（已结束再 Commit）不能留下部分写入，且数据已在首次 Commit 提交。
func TestDoubleCommitRejected(t *testing.T) {
	ctx := context.Background()
	s := newStore()
	u := begin(t, s)
	task := mustTask(t, "t")
	_ = u.Tasks().Create(ctx, task)
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := u.Commit(); !errors.Is(err, memory.ErrTxnClosed) {
		t.Errorf("重复 Commit 应拒绝: %v", err)
	}
	if err := u.Rollback(); !errors.Is(err, memory.ErrTxnClosed) {
		t.Errorf("Commit 后 Rollback 应拒绝: %v", err)
	}
	// 首次 Commit 的数据完好
	u2 := begin(t, s)
	if _, err := u2.Tasks().Get(ctx, task.ID()); err != nil {
		t.Error("首次 Commit 数据应完好")
	}
	_ = u2.Rollback()
}

// 事务结束后不能继续操作。
func TestClosedTxnRejectsOps(t *testing.T) {
	ctx := context.Background()
	u := begin(t, newStore())
	_ = u.Commit()

	if _, err := u.Tasks().List(ctx, domain.TaskFilter{}); !errors.Is(err, memory.ErrTxnClosed) {
		t.Error("已结束事务 List 应拒绝")
	}
	if err := u.Tasks().Create(ctx, mustTask(t, "x")); !errors.Is(err, memory.ErrTxnClosed) {
		t.Error("已结束事务 Create 应拒绝")
	}
	if _, err := u.Findings().List(ctx, domain.FindingFilter{}); !errors.Is(err, memory.ErrTxnClosed) {
		t.Error("已结束事务 Findings.List 应拒绝")
	}
}

// 并发事务串行化：第二个 Begin 等待第一个结束，不静默覆盖。
func TestConcurrentTxnSerialized(t *testing.T) {
	ctx := context.Background()
	s := newStore()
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

	// u2 应阻塞；稍等后提交 u1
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
	// u2 能看到 u1 的提交，且自己的写入不被覆盖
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

// 并发读写：多个 goroutine 同时读+写不 panic、不数据竞争（配合 -race）。
func TestConcurrentReadWrite(t *testing.T) {
	ctx := context.Background()
	s := newStore()
	// 预置一条
	u0 := begin(t, s)
	task := mustTask(t, "seed")
	_ = u0.Tasks().Create(ctx, task)
	_ = u0.Commit()

	errCh := make(chan error, 8)
	for i := 0; i < 4; i++ {
		go func(n int) {
			u, err := s.Begin(ctx)
			if err != nil {
				errCh <- err
				return
			}
			tk := mustTask(t, "c")
			if err := u.Tasks().Create(ctx, tk); err != nil {
				errCh <- err
				_ = u.Rollback()
				return
			}
			if _, err := u.Tasks().Get(ctx, task.ID()); err != nil {
				errCh <- err
				_ = u.Rollback()
				return
			}
			errCh <- u.Commit()
		}(i)
	}
	for i := 0; i < 4; i++ {
		if err := <-errCh; err != nil {
			t.Errorf("并发读写失败: %v", err)
		}
	}
	u1 := begin(t, s)
	list, err := u1.Tasks().List(ctx, domain.TaskFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 5 {
		t.Errorf("应有 5 个任务（1 预置+4 并发），实际 %d", len(list))
	}
	_ = u1.Rollback()
}

// 分页、过滤、排序边界。
func TestStoreFilterPageSort(t *testing.T) {
	ctx := context.Background()
	u := begin(t, newStore())

	// 3 个任务，不同创建时间（NewScanTask 内部 time.Now，用 Save 改不了 createdAt）
	for i := 0; i < 3; i++ {
		_ = u.Tasks().Create(ctx, mustTask(t, "t"))
	}

	// Finding 过滤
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

	// TaskID 过滤
	listA, _ := u.Findings().List(ctx, domain.FindingFilter{TaskID: tA.ID()})
	if len(listA) != 1 || listA[0].ID() != f1.ID() {
		t.Errorf("TaskID 过滤失败: %d", len(listA))
	}
	// RuleIDs 过滤
	listR, _ := u.Findings().List(ctx, domain.FindingFilter{RuleIDs: []string{"rule_y"}})
	if len(listR) != 1 || listR[0].ID() != f2.ID() {
		t.Error("RuleIDs 过滤失败")
	}
	// Statuses 过滤
	listS, _ := u.Findings().List(ctx, domain.FindingFilter{Statuses: []domain.FindingStatus{domain.FindingResolved}})
	if len(listS) != 1 {
		t.Error("Statuses 过滤失败")
	}
	// MinConfidence 过滤（f1/f2 都是 90）
	listC, _ := u.Findings().List(ctx, domain.FindingFilter{MinConfidence: 95})
	if len(listC) != 0 {
		t.Error("MinConfidence 过滤失败")
	}
	// Limit 分页
	all, _ := u.Findings().List(ctx, domain.FindingFilter{})
	if len(all) != 2 {
		t.Fatalf("应有 2 个 finding，实际 %d", len(all))
	}
	limited, _ := u.Findings().List(ctx, domain.FindingFilter{Limit: 1})
	if len(limited) != 1 {
		t.Error("Limit 分页失败")
	}
	// Task List 按创建时间倒序
	tasks, _ := u.Tasks().List(ctx, domain.TaskFilter{Limit: 2})
	if len(tasks) != 2 {
		t.Errorf("Task Limit=2，实际 %d", len(tasks))
	}
	// Statuses 过滤任务
	running := mustTask(t, "R")
	_ = u.Tasks().Create(ctx, running)
	_ = running.Start()
	_ = u.Tasks().Save(ctx, running)
	pend, _ := u.Tasks().List(ctx, domain.TaskFilter{Statuses: []domain.TaskStatus{domain.TaskStatusPending}})
	for _, p := range pend {
		if p.Status() != domain.TaskStatusPending {
			t.Error("任务状态过滤失败")
		}
	}
}

// Fingerprint 任务指针更新（RecordHit + ClearTaskPointers）。
func TestFingerprintPointers(t *testing.T) {
	ctx := context.Background()
	u := begin(t, newStore())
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

	// 清理 taskA 指针
	_ = u.Fingerprints().ClearTaskPointers(ctx, taskA.ID())
	got2, _ := u.Fingerprints().Get(ctx, fp.Value())
	if got2.Record().FirstTaskID != "" {
		t.Error("first_task_id 应被置空")
	}
	if got2.Record().LastTaskID != taskB.ID() {
		t.Error("last_task_id 指向 taskB 的不应清空")
	}
}

// AuditEvent 保留与数量正确性、Prune。
func TestAuditRetention(t *testing.T) {
	ctx := context.Background()
	u := begin(t, newStore())
	_ = u.Audit().Create(ctx, mustAudit(t, domain.AuditTaskCreated))
	old := mustAudit(t, domain.AuditTaskStatusChanged)
	_ = u.Audit().Create(ctx, old)

	// Prune 删除 before 之前的
	n, err := u.Audit().Prune(ctx, time.Now().Add(time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("Prune = %d, %v", n, err)
	}
	// 保留规则：Prune 是唯一瘦身入口
	_ = u.Audit().Create(ctx, mustAudit(t, domain.AuditTaskRemoved))
	list, _ := u.Audit().List(ctx, domain.AuditFilter{})
	if len(list) != 1 {
		t.Errorf("Prune 后应剩 1 条，实际 %d", len(list))
	}
}
