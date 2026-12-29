package service_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/rule"
	"cormorant/internal/service"
	"cormorant/internal/store/memory"
)

// startSessionTimed 启动会话扫描并给出超时保护：用于验证 cancel 标记在异常路径后被
// 正确清理——若标记泄漏，同任务 StartScan 会永久等待，本函数会超时失败。
func startSessionTimed(t *testing.T, s *service.Service, taskID domain.TaskID) service.SessionID {
	t.Helper()
	type res struct {
		sid service.SessionID
		err error
	}
	ch := make(chan res, 1)
	go func() {
		sid, err := s.StartScanWithSession(context.Background(), taskID)
		ch <- res{sid, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("StartScanWithSession: %v", r.err)
		}
		return r.sid
	case <-time.After(5 * time.Second):
		t.Fatal("StartScanWithSession 被永久阻塞：canceling 标记未清理")
		return ""
	}
}

// waitTaskTerminal 等待任务进入终态（用于预期扫描失败、Wait 返回非 nil 错误的用例）。
func waitTaskTerminal(t *testing.T, s *service.Service, taskID domain.TaskID) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		d, err := s.GetTask(context.Background(), taskID)
		if err != nil {
			t.Fatal(err)
		}
		if d.Status.IsTerminal() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("任务未进入终态，当前 %s", d.Status)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// TestCancelNilMarkerCleanedOnHookPanic 无句柄 Cancel 在事务前钩子 panic：
// 标记必须经 defer 清理并关闭完成通道，后续同任务 StartScan 不得永久阻塞且仍可正常完成。
func TestCancelNilMarkerCleanedOnHookPanic(t *testing.T) {
	s := newMemService(t, service.Config{Rules: []*rule.Rule{secretRule()}})
	ctx := context.Background()
	dto := textTask(t, s, "SECRET111")

	s.SetPostCancelNilLookupHook(func() { panic("cancel-hook-boom") })
	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Fatal("钩子 panic 应向上传播（测试钩子语义）")
			}
		}()
		_ = s.Cancel(ctx, dto.ID, "panic-path")
	}()
	s.SetPostCancelNilLookupHook(nil)

	sid := startSessionTimed(t, s, dto.ID)
	waitDone(t, s, dto.ID)
	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusCompleted {
		t.Fatalf("panic 路径后任务应正常完成，实际 %s", detail.Status)
	}
	res, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{})
	if err != nil {
		t.Fatalf("SessionFindings: %v", err)
	}
	if res.State != service.SessionStateFilled || len(res.Findings) != 1 || res.Findings[0].Value != "SECRET111" {
		t.Fatalf("会话快照应完整: %+v", res)
	}
}

// TestCancelNilMarkerCleanedOnTxErrorAndCtxCancel 取消事务失败与用户 ctx 取消都必须
// 清理标记，且任务保持原状态，后续可正常启动扫描。
func TestCancelNilMarkerCleanedOnTxErrorAndCtxCancel(t *testing.T) {
	fs := newFaultStore(memory.New())
	s, err := service.New(fs, mustFP(t), service.Config{Rules: []*rule.Rule{secretRule()}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	dto := textTask(t, s, "SECRET222")

	// 1) 事务失败：返回错误、标记清理、任务仍 Pending。
	fs.failTerminalSave.Store(true)
	if err := s.Cancel(ctx, dto.ID, "tx-fail"); !errors.Is(err, errInjected) {
		t.Fatalf("取消事务失败应返回注入错误，实际 %v", err)
	}
	fs.failTerminalSave.Store(false)
	d, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d.Status != domain.TaskStatusPending {
		t.Fatalf("取消事务失败后任务应保持 Pending，实际 %s", d.Status)
	}

	// 2) 用户 ctx 已取消：不改变状态、不遗留标记。
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.Cancel(cctx, dto.ID, "ctx-cancel"); !errors.Is(err, context.Canceled) {
		t.Fatalf("已取消 ctx 应返回 context.Canceled，实际 %v", err)
	}

	// 3) 后续可正常启动并完成（证明标记已清理）。
	sid := startSessionTimed(t, s, dto.ID)
	waitDone(t, s, dto.ID)
	res, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{})
	if err != nil {
		t.Fatalf("SessionFindings: %v", err)
	}
	if res.State != service.SessionStateFilled || len(res.Findings) != 1 || res.Findings[0].Value != "SECRET222" {
		t.Fatalf("会话快照应完整: %+v", res)
	}
}

// TestCancelSemanticsConsistent 验证统一的 Cancel 返回语义：
//   - 重复/并发 Cancel 以及任务已 Cancelled 后的 Cancel 一律幂等 nil；
//   - 任务已是 Completed/Failed 时 Cancel 返回 ErrInvalidTransition 且状态不被改写；
//   - Cancel 成功后 Task 与 Session 同向（Cancelled/Cancelled，ScanComplete=false）。
func TestCancelSemanticsConsistent(t *testing.T) {
	ctx := context.Background()

	// A. 运行中并发重复 Cancel：全部成功（幂等），Task/Session 同向。
	entered := make(chan struct{})
	release := make(chan struct{})
	unblock := closeOnceFunc(release)
	t.Cleanup(unblock)
	s := newMemService(t, service.Config{Rules: []*rule.Rule{blockingRule(entered, release)}})
	dto := textTask(t, s, "SLEEP")
	sid, err := s.StartScanWithSession(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("扫描未进入阻塞规则")
	}
	// 第一次取消
	if err := s.Cancel(ctx, dto.ID, "first"); err != nil {
		t.Fatalf("首次 Cancel: %v", err)
	}
	// 重复/终态后取消（任务已 Cancelled）：幂等 nil，原因保留首次。
	for i := 0; i < 3; i++ {
		if err := s.Cancel(ctx, dto.ID, "again"); err != nil {
			t.Fatalf("重复 Cancel 应幂等 nil，实际 %v", err)
		}
	}
	waitCh := startWaitHoldingHandle(t, s, dto.ID)
	unblock()
	if err := <-waitCh; err != nil {
		t.Fatalf("取消后 Wait 应 nil，实际 %v", err)
	}
	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusCancelled || detail.FailReason != "first" {
		t.Fatalf("任务应为 Cancelled(first)，实际 %s(%q)", detail.Status, detail.FailReason)
	}
	res, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{})
	if err != nil {
		t.Fatalf("SessionFindings: %v", err)
	}
	if res.State != service.SessionStateCancelled || res.ScanComplete {
		t.Fatalf("取消胜出应 Session=Cancelled 且 ScanComplete=false，实际 %+v", res)
	}
	// 终态且句柄已清理后再次 Cancel：仍幂等 nil。
	if err := s.Cancel(ctx, dto.ID, "after-terminal"); err != nil {
		t.Fatalf("Cancelled 终态后 Cancel 应幂等 nil，实际 %v", err)
	}

	// B. 已完成任务：Cancel 返回 ErrInvalidTransition，状态与快照均不改写。
	s2 := newMemService(t, service.Config{Rules: []*rule.Rule{secretRule()}})
	d2 := textTask(t, s2, "SECRET333")
	sid2, err := s2.StartScanWithSession(ctx, d2.ID)
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, s2, d2.ID)
	if err := s2.Cancel(ctx, d2.ID, "late"); !errors.Is(err, domain.ErrInvalidTransition) {
		t.Fatalf("Completed 任务 Cancel 应 ErrInvalidTransition，实际 %v", err)
	}
	d, err := s2.GetTask(ctx, d2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d.Status != domain.TaskStatusCompleted {
		t.Fatalf("Cancel 拒绝后任务应保持 Completed，实际 %s", d.Status)
	}
	r2, err := s2.SessionFindings(ctx, d2.ID, sid2, service.SessionFindingsOption{})
	if err != nil {
		t.Fatalf("SessionFindings: %v", err)
	}
	if r2.State != service.SessionStateFilled || !r2.ScanComplete {
		t.Fatalf("会话应保持 Filled/ScanComplete: %+v", r2)
	}

	// C. 失败任务：Cancel 返回 ErrInvalidTransition，Session 保持 Failed。
	s3 := newMemService(t, service.Config{Rules: []*rule.Rule{testBadNormRule(nil, nil)}})
	d3 := textTask(t, s3, "TOKEN_secret")
	sid3, err := s3.StartScanWithSession(ctx, d3.ID)
	if err != nil {
		t.Fatal(err)
	}
	waitTaskTerminal(t, s3, d3.ID)
	if err := s3.Cancel(ctx, d3.ID, "late-fail"); !errors.Is(err, domain.ErrInvalidTransition) {
		t.Fatalf("Failed 任务 Cancel 应 ErrInvalidTransition，实际 %v", err)
	}
	d3d, err := s3.GetTask(ctx, d3.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d3d.Status != domain.TaskStatusFailed {
		t.Fatalf("任务应保持 Failed，实际 %s", d3d.Status)
	}
	// 指纹失败 fail-closed：会话无快照终态。
	if _, err := s3.SessionFindings(ctx, d3.ID, sid3, service.SessionFindingsOption{}); !errors.Is(err, service.ErrSessionNoSnapshot) {
		t.Fatalf("扫描失败且 col.Err()!=nil 应无快照，实际 %v", err)
	}
}

// TestTerminalClaimPanicConverges 终态收尾在写 Task 前 panic（持 phaseMu）：
// recover 后必须兜底写入 Failed、Session 收敛为无快照 Failed、Wait 返回 panic 错误，
// 后续 Cancel 被拒绝（任务已是 Failed），资源句柄被清理。
func TestTerminalClaimPanicConverges(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	unblock := closeOnceFunc(release)
	t.Cleanup(unblock)
	s := newMemService(t, service.Config{Rules: []*rule.Rule{secretRule(), blockingRule(entered, release)}})
	ctx := context.Background()
	dto := textTask(t, s, "SECRET111 SLEEP")

	s.SetPostTerminalClaimHook(func() { panic("claim-boom") })
	sid, err := s.StartScanWithSession(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("扫描未进入阻塞规则")
	}
	waitCh := startWaitHoldingHandle(t, s, dto.ID)
	unblock()

	werr := <-waitCh
	if werr == nil || !strings.Contains(werr.Error(), "终态收尾 panic") || !strings.Contains(werr.Error(), "claim-boom") {
		t.Fatalf("Wait 应返回终态收尾 panic 错误，实际 %v", werr)
	}
	s.SetPostTerminalClaimHook(nil)

	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusFailed || !strings.Contains(detail.FailReason, "claim-boom") {
		t.Fatalf("兜底终态应为 Failed(含 panic)，实际 %s(%q)", detail.Status, detail.FailReason)
	}
	if _, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{}); !errors.Is(err, service.ErrSessionNoSnapshot) {
		t.Fatalf("panic 后会话应收敛为无快照终态，实际 %v", err)
	}
	if err := s.Cancel(ctx, dto.ID, "late"); !errors.Is(err, domain.ErrInvalidTransition) {
		t.Fatalf("panic 收尾后 Cancel 应 ErrInvalidTransition，实际 %v", err)
	}
	if n := s.RunCount(); n != 0 {
		t.Fatalf("panic 收尾后运行句柄应清理，实际 RunCount=%d", n)
	}
}

// TestTerminalPublishPanicConverges 终态 Task 已写入后 Session 发布前 panic：
// panic 被捕获、Session 收敛为无快照 Failed（不滞留 Open），Wait 返回组合错误，
// 运行句柄与资源仍被清理。
func TestTerminalPublishPanicConverges(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	unblock := closeOnceFunc(release)
	t.Cleanup(unblock)
	s := newMemService(t, service.Config{Rules: []*rule.Rule{secretRule(), blockingRule(entered, release)}})
	ctx := context.Background()
	dto := textTask(t, s, "SECRET111 SLEEP")

	s.SetPostTerminalTaskWriteHook(func() { panic("publish-boom") })
	sid, err := s.StartScanWithSession(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("扫描未进入阻塞规则")
	}
	waitCh := startWaitHoldingHandle(t, s, dto.ID)
	unblock()

	werr := <-waitCh
	if werr == nil || !strings.Contains(werr.Error(), "publish-boom") {
		t.Fatalf("Wait 应返回终态收尾 panic 错误，实际 %v", werr)
	}
	s.SetPostTerminalTaskWriteHook(nil)

	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusCompleted {
		t.Fatalf("Task 已写入，应保持 Completed，实际 %s", detail.Status)
	}
	// Session 不能滞留 Open：读取应得到无快照终态错误而非 ErrSessionNotReady。
	if _, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{}); !errors.Is(err, service.ErrSessionNoSnapshot) {
		t.Fatalf("panic 后会话应收敛为非 Open 无快照终态，实际 %v", err)
	}
	if n := s.RunCount(); n != 0 {
		t.Fatalf("panic 收尾后运行句柄应清理，实际 RunCount=%d", n)
	}
}
