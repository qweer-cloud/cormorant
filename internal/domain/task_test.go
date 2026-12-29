package domain_test

import (
	"errors"
	"testing"
	"time"

	"cormorant/internal/domain"
)

func mustTask(t *testing.T) *domain.ScanTask {
	t.Helper()
	task, err := domain.NewScanTask(domain.ScanTaskOption{
		Name:           "unit",
		InputType:      domain.InputTypeDirectory,
		InputPath:      "/tmp/target",
		EngineVersion:  "v0.3.0",
		RuleSetVersion: "v1",
		SchemaVersion:  1,
		TotalFiles:     3,
	})
	if err != nil {
		t.Fatalf("NewScanTask: %v", err)
	}
	return task
}

// 验收 1：ScanTask 创建及字段约束。
func TestScanTaskCreation(t *testing.T) {
	task := mustTask(t)
	rec := task.Record()

	if rec.ID == "" {
		t.Fatal("id 必填")
	}
	if len(rec.ID) != 26 {
		t.Errorf("id 应为 26 字符 ULID，实际 %d: %q", len(rec.ID), rec.ID)
	}
	if rec.Status != domain.TaskStatusPending {
		t.Errorf("初始状态应为 pending，实际 %s", rec.Status)
	}
	if rec.CreatedAt.IsZero() {
		t.Error("created_at 必须记录（创建时刻）")
	}
	if rec.StartedAt != nil {
		t.Error("pending 不得有 started_at（实际开始时间为空，B2）")
	}
	if rec.FinishedAt != nil {
		t.Error("非终态不得有 finished_at")
	}
	if rec.FailReason != "" {
		t.Error("非终态不得有 fail_reason")
	}
	if rec.EngineVersion != "v0.3.0" || rec.RuleSetVersion != "v1" {
		t.Error("元数据字段丢失")
	}
	if rec.TotalFiles != 3 {
		t.Errorf("total_files = %d", rec.TotalFiles)
	}
}

func TestScanTaskCreationValidation(t *testing.T) {
	cases := []struct {
		name string
		opt  domain.ScanTaskOption
	}{
		{"未知 input_type", domain.ScanTaskOption{InputType: "weird", EngineVersion: "v", RuleSetVersion: "v"}},
		{"engine_version 缺失", domain.ScanTaskOption{InputType: domain.InputTypeFile, RuleSetVersion: "v"}},
		{"rule_set_version 缺失", domain.ScanTaskOption{InputType: domain.InputTypeFile, EngineVersion: "v"}},
		{"total_files 为负", domain.ScanTaskOption{InputType: domain.InputTypeFile, EngineVersion: "v", RuleSetVersion: "v", TotalFiles: -1}},
	}
	for _, c := range cases {
		if _, err := domain.NewScanTask(c.opt); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Errorf("%s: 期望 ErrInvalidArgument，实际 %v", c.name, err)
		}
	}
}

// 验收 2：全部合法状态转换。
func TestScanTaskLegalTransitions(t *testing.T) {
	t.Run("Running→Completed", func(t *testing.T) {
		task := mustTask(t)
		if err := task.Start(); err != nil {
			t.Fatal(err)
		}
		if err := task.Complete(); err != nil {
			t.Fatal(err)
		}
		rec := task.Record()
		if rec.Status != domain.TaskStatusCompleted {
			t.Errorf("status = %s", rec.Status)
		}
		if rec.FinishedAt == nil {
			t.Error("终态必须有 finished_at")
		}
		if rec.FailReason != "" {
			t.Errorf("completed 不应有 fail_reason: %q", rec.FailReason)
		}
	})

	t.Run("Running→Failed", func(t *testing.T) {
		task := mustTask(t)
		_ = task.Start()
		if err := task.Fail("disk error"); err != nil {
			t.Fatal(err)
		}
		rec := task.Record()
		if rec.Status != domain.TaskStatusFailed {
			t.Errorf("status = %s", rec.Status)
		}
		if rec.FailReason != "disk error" {
			t.Errorf("fail_reason = %q", rec.FailReason)
		}
		if rec.FinishedAt == nil {
			t.Error("终态必须有 finished_at")
		}
	})

	t.Run("Running→Cancelled", func(t *testing.T) {
		task := mustTask(t)
		_ = task.Start()
		if err := task.Cancel("user abort"); err != nil {
			t.Fatal(err)
		}
		rec := task.Record()
		if rec.Status != domain.TaskStatusCancelled {
			t.Errorf("status = %s", rec.Status)
		}
		if rec.FailReason != "user abort" {
			t.Errorf("fail_reason = %q", rec.FailReason)
		}
	})

	// P1.3-G1：排队取消（从未启动）。
	t.Run("Pending→Cancelled", func(t *testing.T) {
		task := mustTask(t)
		if err := task.Cancel("user abort before start"); err != nil {
			t.Fatal(err)
		}
		rec := task.Record()
		if rec.Status != domain.TaskStatusCancelled {
			t.Errorf("status = %s", rec.Status)
		}
		if rec.FailReason != "user abort before start" {
			t.Errorf("fail_reason = %q", rec.FailReason)
		}
		if rec.StartedAt != nil {
			t.Error("排队取消不得有 started_at（从未实际开始）")
		}
		if rec.FinishedAt == nil {
			t.Error("终态必须有 finished_at")
		}
		// FromRecord 往返必须可恢复排队取消。
		restored, err := domain.ScanTaskFromRecord(rec)
		if err != nil {
			t.Fatalf("排队取消 FromRecord: %v", err)
		}
		if restored.Status() != domain.TaskStatusCancelled {
			t.Errorf("round-trip status = %s", restored.Status())
		}
	})

	t.Run("Pending→Failed(interrupted) 崩溃残留", func(t *testing.T) {
		task := mustTask(t)
		if err := task.MarkInterrupted(); err != nil {
			t.Fatal(err)
		}
		rec := task.Record()
		if rec.Status != domain.TaskStatusFailed || rec.FailReason != domain.FailReasonInterrupted {
			t.Errorf("期望 Failed(interrupted)，实际 %s(%q)", rec.Status, rec.FailReason)
		}
		if rec.StartedAt != nil {
			t.Error("pending 残留从未启动，不得伪造 started_at")
		}
		if rec.FinishedAt == nil {
			t.Error("终态必须有 finished_at")
		}
		if _, err := domain.ScanTaskFromRecord(rec); err != nil {
			t.Fatalf("pending interrupted FromRecord: %v", err)
		}
	})

	t.Run("Running→Failed(interrupted)", func(t *testing.T) {
		task := mustTask(t)
		_ = task.Start()
		if err := task.MarkInterrupted(); err != nil {
			t.Fatal(err)
		}
		rec := task.Record()
		if rec.Status != domain.TaskStatusFailed {
			t.Errorf("status = %s", rec.Status)
		}
		if rec.FailReason != domain.FailReasonInterrupted {
			t.Errorf("fail_reason = %q，期望 interrupted", rec.FailReason)
		}
	})
}

// 验收 3：非法状态转换拒绝。
func TestScanTaskIllegalTransitions(t *testing.T) {
	illegal := []struct {
		name string
		act  func(*domain.ScanTask) error
	}{
		{"Pending→Completed", func(t *domain.ScanTask) error { return t.Complete() }},
		{"Pending→Failed", func(t *domain.ScanTask) error { return t.Fail("x") }},
		{"Running→Running", func(t *domain.ScanTask) error { return t.Start() }},
	}
	for _, c := range illegal {
		task := mustTask(t)
		if c.name == "Running→Running" {
			_ = task.Start()
		}
		if err := c.act(task); !errors.Is(err, domain.ErrInvalidTransition) {
			t.Errorf("%s: 期望 ErrInvalidTransition，实际 %v", c.name, err)
		}
	}
	// Pending→Cancelled 自 P1.3-G1 起合法，不再列入非法表。
}

// 验收 4：终态任务不可重新启动/再转换。
func TestScanTaskTerminalFrozen(t *testing.T) {
	terminals := []struct {
		name   string
		finish func(*domain.ScanTask) error
	}{
		{"completed", func(t *domain.ScanTask) error { return t.Complete() }},
		{"failed", func(t *domain.ScanTask) error { return t.Fail("boom") }},
		{"cancelled", func(t *domain.ScanTask) error { return t.Cancel("stop") }},
		{"interrupted", func(t *domain.ScanTask) error { return t.MarkInterrupted() }},
	}
	restarts := []struct {
		name string
		act  func(*domain.ScanTask) error
	}{
		{"Start", func(t *domain.ScanTask) error { return t.Start() }},
		{"Complete", func(t *domain.ScanTask) error { return t.Complete() }},
		{"Fail", func(t *domain.ScanTask) error { return t.Fail("x") }},
		{"Cancel", func(t *domain.ScanTask) error { return t.Cancel("x") }},
		{"MarkInterrupted", func(t *domain.ScanTask) error { return t.MarkInterrupted() }},
	}
	for _, term := range terminals {
		for _, rs := range restarts {
			task := mustTask(t)
			_ = task.Start()
			if err := term.finish(task); err != nil {
				t.Fatalf("%s 终态构造失败: %v", term.name, err)
			}
			if err := rs.act(task); !errors.Is(err, domain.ErrInvalidTransition) {
				t.Errorf("终态 %s 后 %s: 期望 ErrInvalidTransition，实际 %v", term.name, rs.name, err)
			}
		}
	}
}

// 验收 5：任务失败和取消语义（原因必填；进度冻结）。
func TestScanTaskFailCancelSemantics(t *testing.T) {
	t.Run("Fail 原因必填", func(t *testing.T) {
		task := mustTask(t)
		_ = task.Start()
		if err := task.Fail(""); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Errorf("期望 ErrInvalidArgument，实际 %v", err)
		}
		if task.Status() != domain.TaskStatusRunning {
			t.Error("失败的转换不得改变状态")
		}
	})

	t.Run("Cancel 原因必填", func(t *testing.T) {
		task := mustTask(t)
		_ = task.Start()
		if err := task.Cancel(""); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Errorf("期望 ErrInvalidArgument，实际 %v", err)
		}
	})

	t.Run("进度仅 Running 可更新", func(t *testing.T) {
		task := mustTask(t)
		if err := task.RecordProgress(1, 2, 3); !errors.Is(err, domain.ErrInvalidTransition) {
			t.Errorf("Pending 更新进度应拒绝: %v", err)
		}
		_ = task.Start()
		if err := task.RecordProgress(2, 10, 4); err != nil {
			t.Fatalf("Running 更新进度: %v", err)
		}
		_ = task.Cancel("stop")
		if err := task.RecordProgress(3, 11, 5); !errors.Is(err, domain.ErrInvalidTransition) {
			t.Errorf("终态更新进度应拒绝: %v", err)
		}
		rec := task.Record()
		if rec.ScannedFiles != 2 || rec.TotalRawHits != 10 || rec.TotalFindings != 4 {
			t.Errorf("终态进度应保留最后快照: %+v", rec)
		}
	})
}

// Record 快照往返：ScanTaskFromRecord 校验生命周期一致性。
func TestScanTaskRecordRoundTrip(t *testing.T) {
	task := mustTask(t)
	_ = task.Start()
	_ = task.RecordProgress(5, 7, 1)
	if err := task.Complete(); err != nil {
		t.Fatal(err)
	}
	rec := task.Record()
	restored, err := domain.ScanTaskFromRecord(rec)
	if err != nil {
		t.Fatalf("FromRecord: %v", err)
	}
	got := restored.Record()
	if !recordEqual(got, rec) {
		t.Errorf("往返不一致:\n got %+v\nwant %+v", got, rec)
	}
}

func recordEqual(a, b domain.ScanTaskRecord) bool {
	if !a.CreatedAt.Equal(b.CreatedAt) {
		return false
	}
	if !ptrTimeEqual(a.StartedAt, b.StartedAt) {
		return false
	}
	if !ptrTimeEqual(a.FinishedAt, b.FinishedAt) {
		return false
	}
	return a.ID == b.ID && a.Status == b.Status && a.FailReason == b.FailReason &&
		a.ScannedFiles == b.ScannedFiles && a.TotalRawHits == b.TotalRawHits &&
		a.TotalFindings == b.TotalFindings
}

func ptrTimeEqual(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}

func TestScanTaskFromRecordIntegrity(t *testing.T) {
	base := mustTask(t).Record()

	badTerminal := base
	badTerminal.Status = domain.TaskStatusCompleted
	badTerminal.FinishedAt = nil
	if _, err := domain.ScanTaskFromRecord(badTerminal); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Error("终态缺 finished_at 应拒绝")
	}

	badReason := base
	badReason.Status = domain.TaskStatusFailed
	now := time.Now()
	badReason.FinishedAt = &now
	badReason.FailReason = ""
	if _, err := domain.ScanTaskFromRecord(badReason); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Error("failed 缺 fail_reason 应拒绝")
	}

	badUnfinished := base
	badUnfinished.FinishedAt = &now
	if _, err := domain.ScanTaskFromRecord(badUnfinished); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Error("非终态带 finished_at 应拒绝")
	}

	badStatus := base
	badStatus.Status = "zombie"
	if _, err := domain.ScanTaskFromRecord(badStatus); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Error("未知状态应拒绝")
	}

	// B7：负数进度/统计拒绝
	badNeg := base
	badNeg.ScannedFiles = -1
	if _, err := domain.ScanTaskFromRecord(badNeg); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Error("负数 scanned_files 应拒绝")
	}

	// B2：时间一致性
	pendingWithStart := base
	pendingWithStart.StartedAt = &now
	if _, err := domain.ScanTaskFromRecord(pendingWithStart); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Error("pending 带 started_at 应拒绝")
	}

	runningNoStart := base
	runningNoStart.Status = domain.TaskStatusRunning
	if _, err := domain.ScanTaskFromRecord(runningNoStart); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Error("running 缺 started_at 应拒绝")
	}

	termNoStart := base
	termNoStart.Status = domain.TaskStatusCompleted
	fin := now
	termNoStart.FinishedAt = &fin
	if _, err := domain.ScanTaskFromRecord(termNoStart); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Error("completed 缺 started_at 应拒绝")
	}

	// P1.3-G1：排队取消（Cancelled 无 started_at）合法，且必须带原因与 finished_at。
	pendingCancel := base
	pendingCancel.Status = domain.TaskStatusCancelled
	pendingCancel.StartedAt = nil
	cancelledAt := now
	pendingCancel.FinishedAt = &cancelledAt
	pendingCancel.FailReason = "user abort before start"
	if _, err := domain.ScanTaskFromRecord(pendingCancel); err != nil {
		t.Errorf("排队取消 FromRecord 应放行: %v", err)
	}
	pendingCancelNoReason := pendingCancel
	pendingCancelNoReason.FailReason = ""
	if _, err := domain.ScanTaskFromRecord(pendingCancelNoReason); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Error("cancelled 缺 fail_reason 应拒绝")
	}
	// Failed 仍必须有 started_at（只能来自 Running）。
	failedNoStart := base
	failedNoStart.Status = domain.TaskStatusFailed
	failedNoStart.FinishedAt = &fin
	failedNoStart.FailReason = "x"
	if _, err := domain.ScanTaskFromRecord(failedNoStart); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Error("failed 缺 started_at 应拒绝")
	}

	startBeforeCreate := base
	startBeforeCreate.Status = domain.TaskStatusRunning
	early := time.Now().Add(-time.Hour)
	startBeforeCreate.StartedAt = &early
	if _, err := domain.ScanTaskFromRecord(startBeforeCreate); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Error("started_at 早于 created_at 应拒绝")
	}

	finishBeforeStart := base
	finishBeforeStart.Status = domain.TaskStatusCompleted
	start := time.Now()
	end := start.Add(-time.Minute)
	finishBeforeStart.StartedAt = &start
	finishBeforeStart.FinishedAt = &end
	if _, err := domain.ScanTaskFromRecord(finishBeforeStart); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Error("finished_at 早于 started_at 应拒绝")
	}

	badNoCreate := base
	badNoCreate.CreatedAt = time.Time{}
	if _, err := domain.ScanTaskFromRecord(badNoCreate); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Error("缺 created_at 应拒绝")
	}
}

// B2：三个时间字段完整生命周期。
func TestScanTaskTimeLifecycle(t *testing.T) {
	task := mustTask(t)
	if task.CreatedAt().IsZero() {
		t.Error("CreatedAt 应已设置")
	}
	if task.StartedAt() != nil {
		t.Error("Pending 时 StartedAt 应为 nil")
	}
	if task.FinishedAt() != nil {
		t.Error("Pending 时 FinishedAt 应为 nil")
	}

	// Start 置 startedAt
	if err := task.Start(); err != nil {
		t.Fatal(err)
	}
	if task.StartedAt() == nil {
		t.Fatal("Start() 后 StartedAt 必须置位")
	}
	if task.FinishedAt() != nil {
		t.Error("Running 时 FinishedAt 仍应为 nil")
	}
	if task.StartedAt().Before(task.CreatedAt()) {
		t.Error("started_at 不得早于 created_at")
	}
	startSnap := *task.StartedAt()

	// Complete 置 finishedAt，startedAt 不改写
	if err := task.Complete(); err != nil {
		t.Fatal(err)
	}
	if task.FinishedAt() == nil {
		t.Fatal("终态必须有 FinishedAt")
	}
	if !task.StartedAt().Equal(startSnap) {
		t.Error("started_at 不得被终态转换改写")
	}
	if task.FinishedAt().Before(*task.StartedAt()) {
		t.Error("finished_at 不得早于 started_at")
	}
	finSnap := *task.FinishedAt()

	// 终态不能重复设置时间
	if err := task.Complete(); !errors.Is(err, domain.ErrInvalidTransition) {
		t.Error("终态重复转换应拒绝")
	}
	if !task.FinishedAt().Equal(finSnap) {
		t.Error("失败的转换不得改写 finished_at")
	}
}

// B2：非法状态转换不修改任何时间字段。
func TestScanTaskIllegalTransitionLeavesTimesUntouched(t *testing.T) {
	task := mustTask(t)
	created := task.CreatedAt()
	before := task.Record()

	// Pending → Completed 非法
	if err := task.Complete(); !errors.Is(err, domain.ErrInvalidTransition) {
		t.Fatalf("期望 ErrInvalidTransition: %v", err)
	}
	after := task.Record()
	if !after.CreatedAt.Equal(created) || after.StartedAt != nil || after.FinishedAt != nil {
		t.Errorf("非法转换不得修改时间: %+v → %+v", before, after)
	}

	// Pending → Fail 非法，同样不动时间
	if err := task.Fail("x"); !errors.Is(err, domain.ErrInvalidTransition) {
		t.Fatalf("期望 ErrInvalidTransition: %v", err)
	}
	if task.Record().StartedAt != nil || task.Record().FinishedAt != nil {
		t.Error("非法转换不得引入时间")
	}
}
