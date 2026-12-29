package service_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/service"
	"cormorant/internal/store/memory"
)

// ===== N1：Cancel 返回值与终态一致 =====

// N1-a：用户 Context 在 Cancel 前已取消 → 返回错误，任务状态不变。
func TestN1CancelCtxCancelledBeforeAccept(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		_, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "a", Text: "password=n1secret"}})
		if err != nil {
			t.Fatal(err)
		}

		cancelledCtx, cancel := context.WithCancel(ctx)
		cancel() // 先取消 ctx

		cerr := s.Cancel(cancelledCtx, dto.ID, "user cancel")
		if !errors.Is(cerr, context.Canceled) {
			t.Fatalf("期望 context.Canceled，实际 %v", cerr)
		}

		detail, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if detail.Status != domain.TaskStatusPending {
			t.Errorf("ctx 在接受前取消不应改变状态，实际 %s", detail.Status)
		}
	})
}

// N1-b：Cancel 终态事务失败 → 返回错误，任务状态不变；扫描继续后终态为 Completed/Failed。
func TestN1CancelTerminalWriteFailure(t *testing.T) {
	// Pending 任务：Cancel 写终态失败后状态必须保持 Pending。
	inner := memory.New()
	fs := newFaultStore(inner)
	s, err := service.New(fs, mustFP(t), service.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
	_, err = s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "a", Text: "password=x"}})
	if err != nil {
		t.Fatal(err)
	}

	fs.failTerminalSave.Store(true)
	cerr := s.Cancel(ctx, dto.ID, "should fail")
	if !errors.Is(cerr, errInjected) {
		t.Fatalf("期望 errInjected，实际 %v", cerr)
	}
	detail, _ := s.GetTask(ctx, dto.ID)
	if detail.Status != domain.TaskStatusPending {
		t.Errorf("终态写入失败后状态应保持 Pending，实际 %s", detail.Status)
	}

	// 关闭故障后重试 Cancel 应成功。
	fs.failTerminalSave.Store(false)
	if err := s.Cancel(ctx, dto.ID, "retry cancel"); err != nil {
		t.Fatalf("重试 Cancel: %v", err)
	}
	detail, _ = s.GetTask(ctx, dto.ID)
	if detail.Status != domain.TaskStatusCancelled {
		t.Errorf("重试后应为 Cancelled，实际 %s", detail.Status)
	}
}

// N1-c：Cancel 与 execute 竞争 → 唯一终态，Cancel 返回值与最终状态一致。
func TestN1CancelVsExecuteRace(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		const reason = "n1-race-reason"
		for i := 0; i < 20; i++ {
			ctx := context.Background()
			dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
			_, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "r", Text: "password=RaceN1SecretXYZ"}})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.StartScan(ctx, dto.ID); err != nil {
				t.Fatal(err)
			}

			var wg sync.WaitGroup
			var cancelErr error
			wg.Add(1)
			go func() {
				defer wg.Done()
				cancelErr = s.Cancel(ctx, dto.ID, reason)
			}()
			wg.Wait()
			_ = s.Wait(ctx, dto.ID)

			detail, err := s.GetTask(ctx, dto.ID)
			if err != nil {
				t.Fatal(err)
			}
			// N1 核心断言：Cancel 返回值与最终状态一致。
			switch {
			case cancelErr == nil:
				if detail.Status != domain.TaskStatusCancelled {
					t.Errorf("round %d: Cancel nil 但状态 %s", i, detail.Status)
				}
				if detail.FailReason != reason {
					t.Errorf("round %d: 原因 %q != %q", i, detail.FailReason, reason)
				}
			case errors.Is(cancelErr, domain.ErrInvalidTransition):
				if detail.Status == domain.TaskStatusCancelled {
					t.Errorf("round %d: Cancel 报 ErrInvalidTransition 但状态 Cancelled", i)
				}
			default:
				t.Errorf("round %d: 意外 Cancel 错误 %v", i, cancelErr)
			}
		}
	})
}

// N1-d：Cancel 与 Complete 竞争（快扫描）→ 唯一终态。
func TestN1CancelVsCompleteRace(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		const reason = "n1-complete-race"
		for i := 0; i < 20; i++ {
			ctx := context.Background()
			dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
			_, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "q", Text: "password=QuickN1"}})
			if err != nil {
				t.Fatal(err)
			}

			var wg sync.WaitGroup
			var startErr, cancelErr error
			wg.Add(2)
			go func() {
				defer wg.Done()
				startErr = s.StartScan(ctx, dto.ID)
			}()
			go func() {
				defer wg.Done()
				cancelErr = s.Cancel(ctx, dto.ID, reason)
			}()
			wg.Wait()
			if startErr != nil && !errors.Is(startErr, domain.ErrInvalidTransition) {
				t.Fatalf("round %d: StartScan %v", i, startErr)
			}
			_ = s.Wait(ctx, dto.ID)

			detail, err := s.GetTask(ctx, dto.ID)
			if err != nil {
				t.Fatal(err)
			}
			if cancelErr == nil && detail.Status != domain.TaskStatusCancelled {
				t.Errorf("round %d: Cancel nil 但状态 %s", i, detail.Status)
			}
			if cancelErr != nil && detail.Status == domain.TaskStatusCancelled && errors.Is(cancelErr, domain.ErrInvalidTransition) {
				t.Errorf("round %d: Cancel 报 ErrInvalidTransition 但状态 Cancelled", i)
			}
			// 无论谁赢，终态必须已达成。
			if !detail.Status.IsTerminal() {
				t.Errorf("round %d: 非终态 %s", i, detail.Status)
			}
		}
	})
}

// N1-e：重复 Cancel 幂等。
func TestN1RepeatCancelIdempotent(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		_, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "a", Text: "password=x"}})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Cancel(ctx, dto.ID, "first"); err != nil {
			t.Fatalf("首次 Cancel: %v", err)
		}
		if err := s.Cancel(ctx, dto.ID, "second"); err != nil {
			t.Fatalf("重复 Cancel 应幂等 nil: %v", err)
		}
		detail, _ := s.GetTask(ctx, dto.ID)
		if detail.FailReason != "first" {
			t.Errorf("原因应保留首次值，实际 %q", detail.FailReason)
		}
	})
}

// N1-f：Cancel 接受后用户 Context 取消 → Cancel 仍返回 nil（systemTx 用 Background）。
func TestN1CancelAfterAcceptCtxCancelled(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		_, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "a", Text: "password=x"}})
		if err != nil {
			t.Fatal(err)
		}
		cctx, cancel := context.WithCancel(ctx)
		// 在 Cancel 执行中取消 ctx：systemTx 用 Background，不受影响。
		go func() {
			time.Sleep(time.Millisecond)
			cancel()
		}()
		// ctx 可能在入口检查前或后被取消，两种结果都合法：
		// - 入口前取消 → error（状态不变）
		// - 入口后取消 → nil（状态 Cancelled）
		cerr := s.Cancel(cctx, dto.ID, "late ctx cancel")
		detail, _ := s.GetTask(ctx, dto.ID)
		if cerr == nil && detail.Status != domain.TaskStatusCancelled {
			t.Errorf("Cancel nil 但状态 %s", detail.Status)
		}
		if cerr != nil && detail.Status == domain.TaskStatusCancelled {
			t.Errorf("Cancel 报错 %v 但状态 Cancelled", cerr)
		}
		if cerr == nil && detail.FailReason != "late ctx cancel" {
			t.Errorf("原因 %q", detail.FailReason)
		}
	})
}

// ===== N2：texts 生命周期 =====

// N2-a：同步屏障——loadChunks 即将读 texts 时并发 Cancel，不出现 ErrNoInputs。
func TestN2CancelDuringLoadTexts(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		_, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: "a", Text: "password=n2secret1"},
			{Path: "b", Text: "password=n2secret2"},
		})
		if err != nil {
			t.Fatal(err)
		}

		// 同步屏障：loadChunks 进入 text 分支时触发。
		loaded := make(chan struct{})
		var once sync.Once
		s.SetPreLoadHook(func() { once.Do(func() { close(loaded) }) })

		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		<-loaded // 等 loadChunks 即将读 texts

		// 此时并发 Cancel：Running 任务不应删除 texts（N2 核心）。
		if err := s.Cancel(ctx, dto.ID, "n2 cancel"); err != nil {
			// 可能已完成（极快扫描），ErrInvalidTransition 可接受
			if !errors.Is(err, domain.ErrInvalidTransition) {
				t.Fatalf("Cancel: %v", err)
			}
		}

		werr := s.Wait(ctx, dto.ID)
		// N2 核心断言：不出现 ErrNoInputs。
		if errors.Is(werr, service.ErrNoInputs) {
			t.Fatal("N2 违规: Wait 返回 ErrNoInputs（texts 被提前删除）")
		}
		detail, _ := s.GetTask(ctx, dto.ID)
		if !detail.Status.IsTerminal() {
			t.Errorf("非终态 %s", detail.Status)
		}

		// Worker 退出后 texts 必须清理。
		if n := s.TextPayloadCount(); n != 0 {
			t.Errorf("Worker 退出后 texts 应清零，实际 %d", n)
		}
	})
}

// N2-b：Running 取消后 texts 由 cleanupRun 清理（非 Cancel 提前删）。
func TestN2RunningCancelTextsCleanup(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		_, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "a", Text: "password=n2run"}})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		// Cancel Running 任务。
		_ = s.Cancel(ctx, dto.ID, "running cancel")
		_ = s.Wait(ctx, dto.ID)
		// Worker 退出后 texts 清理。
		if n := s.TextPayloadCount(); n != 0 {
			t.Errorf("texts 应清零，实际 %d", n)
		}
	})
}

// N2-c：Pending 取消仍正常清理 texts。
func TestN2PendingCancelCleansTexts(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		_, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "a", Text: "password=n2pending"}})
		if err != nil {
			t.Fatal(err)
		}
		if n := s.TextPayloadCount(); n != 1 {
			t.Fatalf("pre-cancel texts=%d", n)
		}
		if err := s.Cancel(ctx, dto.ID, "pending cancel"); err != nil {
			t.Fatal(err)
		}
		if n := s.TextPayloadCount(); n != 0 {
			t.Errorf("Pending 取消后 texts 应清零，实际 %d", n)
		}
	})
}

// ===== N3：重复 Path 输入计数 =====

// N3-a：两个同 Path 输入分别计数（TotalInputs=2, Processed=2）。
func TestN3DuplicatePathCounting(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		_, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: "same", Text: "password=n3first"},
			{Path: "same", Text: "password=n3second"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)

		detail, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if detail.Progress.TotalInputs != 2 {
			t.Errorf("TotalInputs=%d，期望 2", detail.Progress.TotalInputs)
		}
		if detail.Progress.Processed != 2 {
			t.Errorf("Processed=%d，期望 2", detail.Progress.Processed)
		}

		// 输入明细应有 2 条独立记录。
		inputs, err := s.ListInputs(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(inputs) != 2 {
			t.Errorf("输入明细 %d 条，期望 2", len(inputs))
		}
	})
}

// N3-b：三个同 Path 输入分别计数。
func TestN3MultipleSamePathCounting(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		_, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: "dup", Text: "password=aaa"},
			{Path: "dup", Text: "password=bbb"},
			{Path: "dup", Text: "password=ccc"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)

		detail, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if detail.Progress.TotalInputs != 3 {
			t.Errorf("TotalInputs=%d，期望 3", detail.Progress.TotalInputs)
		}
		if detail.Progress.Processed != 3 {
			t.Errorf("Processed=%d，期望 3", detail.Progress.Processed)
		}
	})
}

// N3-c：混合不同 Path + 重复 Path 的计数。
func TestN3MixedPathCounting(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		_, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: "a", Text: "password=mix1"},
			{Path: "b", Text: "password=mix2"},
			{Path: "a", Text: "password=mix3"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)

		detail, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if detail.Progress.TotalInputs != 3 {
			t.Errorf("TotalInputs=%d，期望 3", detail.Progress.TotalInputs)
		}
		if detail.Progress.Processed != 3 {
			t.Errorf("Processed=%d，期望 3", detail.Progress.Processed)
		}
	})
}
