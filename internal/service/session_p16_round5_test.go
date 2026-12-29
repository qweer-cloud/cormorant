package service_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/service"
)

// waitRunsCleared 等待运行句柄被清理（只用于在句柄已回收后验证 Wait 契约）。
func waitRunsCleared(t *testing.T, s *service.Service) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for s.RunCount() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("运行句柄未清理，RunCount=%d", s.RunCount())
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// TestWaitLateReflectsPersistedFailure 句柄回收后迟到的 Wait：
//   - 失败任务返回包含持久化失败原因的错误（不得误报成功）；
//   - 成功/取消任务返回 nil。
func TestWaitLateReflectsPersistedFailure(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()

		// 失败任务（不存在的文件）。
		bad := mustCreate(t, s, service.CreateTaskRequest{
			Name: "late-fail", InputType: domain.InputTypeFile, InputPath: filepathMissing(t),
		})
		if err := s.StartScan(ctx, bad.ID); err != nil {
			t.Fatal(err)
		}
		waitTaskTerminal(t, s, bad.ID)
		waitRunsCleared(t, s)
		werr := s.Wait(ctx, bad.ID)
		if werr == nil {
			t.Fatal("句柄回收后迟到的 Wait 对 Failed 任务不得返回 nil")
		}
		if !strings.Contains(werr.Error(), "读取") && !strings.Contains(werr.Error(), "失败") {
			t.Fatalf("Wait 错误应体现失败原因: %v", werr)
		}

		// 成功任务。
		good := mustCreate(t, s, service.CreateTaskRequest{Name: "late-ok", InputType: domain.InputTypeText})
		if _, err := s.AddInputs(ctx, good.ID, []service.InputSpec{{Path: "t", Text: "contact 13912345678"}}); err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, good.ID); err != nil {
			t.Fatal(err)
		}
		waitTaskTerminal(t, s, good.ID)
		waitRunsCleared(t, s)
		if err := s.Wait(ctx, good.ID); err != nil {
			t.Fatalf("Completed 任务迟到的 Wait 应返回 nil: %v", err)
		}

		// 取消的 Pending 任务。
		pending := mustCreate(t, s, service.CreateTaskRequest{Name: "late-cancel", InputType: domain.InputTypeText})
		if err := s.Cancel(ctx, pending.ID, "late cancel"); err != nil {
			t.Fatalf("Cancel Pending: %v", err)
		}
		if err := s.Wait(ctx, pending.ID); err != nil {
			t.Fatalf("Cancelled 任务 Wait 应返回 nil: %v", err)
		}
	})
}

// TestStartRunningEventNotEmittedAfterCancel 终态事件之后不得再出现过期的 Running 事件：
// 启动事务提交后、发出 Running 事件前 Cancel 已提交 Cancelled，则跳过 Running，
// 订阅者只看到 Cancelled（可能重复）终态事件。
func TestStartRunningEventNotEmittedAfterCancel(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{Name: "event-order", InputType: domain.InputTypeText})
		if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "t", Text: "contact 13912345678"}}); err != nil {
			t.Fatal(err)
		}
		evCh, unsub := s.Subscribe(dto.ID)
		defer unsub()

		committed := make(chan struct{})
		release := make(chan struct{})
		s.SetPostStartTxHook(func() {
			close(committed)
			<-release
		})
		t.Cleanup(func() { s.SetPostStartTxHook(nil) })

		startErr := make(chan error, 1)
		go func() { startErr <- s.StartScan(ctx, dto.ID) }()
		<-committed

		// 启动事务已提交 Running；此时 Cancel 抢先提交 Cancelled。
		if err := s.Cancel(ctx, dto.ID, "cancel before running event"); err != nil {
			t.Fatalf("Cancel: %v", err)
		}
		close(release)
		if err := <-startErr; err != nil {
			t.Fatalf("StartScan: %v", err)
		}
		waitRunsCleared(t, s)

		// 汇总事件：终态 Cancelled 之后不得出现任何非终态事件（尤其 Running）。
		var events []service.Event
		deadline := time.After(3 * time.Second)
		for {
			select {
			case ev, ok := <-evCh:
				if !ok {
					goto done
				}
				events = append(events, ev)
			case <-deadline:
				t.Fatal("订阅通道未关闭")
			}
		}
	done:
		seenTerminal := false
		for _, ev := range events {
			terminal := ev.Type == service.EventStatus && ev.Status.IsTerminal()
			if seenTerminal && !terminal {
				t.Errorf("终态事件后出现非终态事件: %+v（全部事件 %+v）", ev, events)
			}
			if ev.Type == service.EventStatus && ev.Status == domain.TaskStatusRunning {
				t.Errorf("Cancel 已提交后不得再发 Running 事件: %+v", events)
			}
			if terminal {
				seenTerminal = true
				if ev.Status != domain.TaskStatusCancelled || ev.FailReason != "cancel before running event" {
					t.Errorf("终态事件应为 Cancelled 且保留原因: %+v", ev)
				}
			}
		}
		if !seenTerminal {
			t.Fatal("未观察到 Cancelled 终态事件")
		}

		detail, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if detail.Status != domain.TaskStatusCancelled || detail.FailReason != "cancel before running event" {
			t.Fatalf("任务终态应为 Cancelled(原因保留): %s %q", detail.Status, detail.FailReason)
		}
	})
}
