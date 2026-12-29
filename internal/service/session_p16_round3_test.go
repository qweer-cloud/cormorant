package service_test

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/rule"
	"cormorant/internal/service"
	"cormorant/internal/store/memory"
)

// 本轮终态线性化测试使用的可阻塞/失败规则与同步辅助。

func testBadNormRule(entered chan struct{}, release <-chan struct{}) *rule.Rule {
	var once sync.Once
	return &rule.Rule{
		ID: "test_bad_norm", Name: "规范值非法规则", Tier: rule.TierA, Priority: 100,
		Pattern: regexp.MustCompile(`TOKEN_[a-z]+`),
		Validate: func(text string, idx []int) *rule.Match {
			if entered != nil {
				once.Do(func() { close(entered) })
			}
			if release != nil {
				<-release
			}
			return &rule.Match{
				Start: idx[0], End: idx[1], Normalized: "bad\x00norm", Confidence: 99,
			}
		},
	}
}

func testBlockingPanicRule(entered chan struct{}, release <-chan struct{}) *rule.Rule {
	var once sync.Once
	return &rule.Rule{
		ID: "test_block_panic", Name: "阻塞后 panic 规则", Tier: rule.TierA, Priority: 100,
		Pattern: regexp.MustCompile(`BOOM`),
		Validate: func(text string, idx []int) *rule.Match {
			once.Do(func() { close(entered) })
			<-release
			panic("boom-cancel-race")
		},
	}
}

func closeOnceFunc(ch chan struct{}) func() {
	var once sync.Once
	return func() { once.Do(func() { close(ch) }) }
}

// startWaitHoldingHandle 在句柄仍活跃时启动 Wait，并用 preWaitHook 确认 Wait 已取得
// 运行句柄（避免 Wait 在终态清理后才调用而直接返回 nil 的时序歧义）。
func startWaitHoldingHandle(t *testing.T, s *service.Service, taskID domain.TaskID) <-chan error {
	t.Helper()
	grabbed := make(chan struct{})
	var once sync.Once
	s.SetPreWaitHook(func() { once.Do(func() { close(grabbed) }) })
	ch := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		ch <- s.Wait(ctx, taskID)
	}()
	select {
	case <-grabbed:
	case <-time.After(5 * time.Second):
		t.Fatal("Wait 未取得运行句柄（句柄可能已被提前清理）")
	}
	return ch
}

// TestSessionCancelNilLookupSerializesWithStartRegistration 公共 API：
// Cancel 登记无句柄取消标记并暂停；StartScanWithSession 随后的注册必须等待
// Cancel 决策完成。Cancel 提交 Cancelled 后 StartScan 的启动事务失败且无会话/句柄残留，
// 不可能再启动扫描与标记 ScanComplete。
func TestSessionCancelNilLookupSerializesWithStartRegistration(t *testing.T) {
	s := newMemService(t, service.Config{Rules: []*rule.Rule{secretRule()}})
	ctx := context.Background()
	dto := textTask(t, s, "SECRET111")

	cancelLookup := make(chan struct{})
	releaseCancel := make(chan struct{})
	unblock := closeOnceFunc(releaseCancel)
	t.Cleanup(unblock)
	var lookupOnce sync.Once
	s.SetPostCancelNilLookupHook(func() {
		lookupOnce.Do(func() { close(cancelLookup) })
		<-releaseCancel
	})
	startAtRegister := make(chan struct{})
	var startOnce sync.Once
	s.SetPreStartRegisterHook(func() {
		startOnce.Do(func() { close(startAtRegister) })
	})

	cancelCh := make(chan error, 1)
	go func() { cancelCh <- s.Cancel(ctx, dto.ID, "nil-race-cancel") }()
	select {
	case <-cancelLookup:
	case <-time.After(5 * time.Second):
		t.Fatal("Cancel 未进入无句柄读后屏障")
	}

	type startRes struct {
		sid service.SessionID
		err error
	}
	startCh := make(chan startRes, 1)
	go func() {
		sid, err := s.StartScanWithSession(ctx, dto.ID)
		startCh <- startRes{sid, err}
	}()
	select {
	case <-startAtRegister:
	case <-time.After(5 * time.Second):
		t.Fatal("StartScan 未到达注册等待前的屏障")
	}
	// Cancel 仍暂停在无句柄取消事务前且取消标记生效：StartScan 不得完成登记并返回。
	select {
	case r := <-startCh:
		t.Fatalf("Cancel 尚未完成无句柄决策时 StartScan 不得先行完成: %+v", r)
	default:
	}

	unblock()
	if err := <-cancelCh; err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	var sr startRes
	select {
	case sr = <-startCh:
	case <-time.After(5 * time.Second):
		t.Fatal("Cancel 完成后 StartScan 仍阻塞")
	}
	if sr.sid != "" || !errors.Is(sr.err, domain.ErrInvalidTransition) {
		t.Fatalf("取消先胜出后 StartScan 应失败且不返回会话: sid=%q err=%v", sr.sid, sr.err)
	}

	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusCancelled || detail.FailReason != "nil-race-cancel" {
		t.Fatalf("任务终态应为 Cancelled(nil-race-cancel)，实际 %s(%q)", detail.Status, detail.FailReason)
	}
	if s.RunCount() != 0 || s.SessionCountForTest() != 0 || s.TextPayloadCount() != 0 {
		t.Fatalf("取消胜出后不得残留运行/会话/文本资源: runs=%d sessions=%d texts=%d",
			s.RunCount(), s.SessionCountForTest(), s.TextPayloadCount())
	}
}

// TestSessionCancelNilMarkerDoesNotBlockOtherTask 无句柄 Cancel 的取消标记仅作用于
// 同任务：其事务被屏障暂停时，其他任务的 StartScanWithSession 仍可正常注册、执行并完成。
func TestSessionCancelNilMarkerDoesNotBlockOtherTask(t *testing.T) {
	s := newMemService(t, service.Config{Rules: []*rule.Rule{secretRule()}})
	ctx := context.Background()
	taskA := textTask(t, s, "SECRET111")
	taskB := textTask(t, s, "SECRET222")

	cancelLookup := make(chan struct{})
	release := make(chan struct{})
	unblock := closeOnceFunc(release)
	t.Cleanup(unblock)
	var once sync.Once
	s.SetPostCancelNilLookupHook(func() {
		once.Do(func() { close(cancelLookup) })
		<-release
	})

	cancelCh := make(chan error, 1)
	go func() { cancelCh <- s.Cancel(ctx, taskA.ID, "cancel-task-a") }()
	select {
	case <-cancelLookup:
	case <-time.After(5 * time.Second):
		t.Fatal("Cancel(taskA) 未进入无句柄屏障")
	}

	sidB, err := s.StartScanWithSession(ctx, taskB.ID)
	if err != nil || sidB == "" {
		t.Fatalf("Cancel(taskA) 暂停时 taskB 应能启动: sid=%q err=%v", sidB, err)
	}
	if err := s.Wait(ctx, taskB.ID); err != nil {
		t.Fatalf("taskB Wait: %v", err)
	}
	resB, err := s.SessionFindings(ctx, taskB.ID, sidB, service.SessionFindingsOption{})
	if err != nil {
		t.Fatalf("taskB SessionFindings: %v", err)
	}
	if resB.State != service.SessionStateFilled || !resB.ScanComplete || len(resB.Findings) != 1 {
		t.Fatalf("taskB 会话应 Filled/ScanComplete/含结果，实际 %+v", resB)
	}

	unblock()
	if err := <-cancelCh; err != nil {
		t.Fatalf("Cancel(taskA): %v", err)
	}
	detailA, err := s.GetTask(ctx, taskA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detailA.Status != domain.TaskStatusCancelled || detailA.FailReason != "cancel-task-a" {
		t.Fatalf("taskA 应为 Cancelled(cancel-task-a)，实际 %s(%q)", detailA.Status, detailA.FailReason)
	}
}

// TestSessionNilCancelFailureThenStartCompletes Cancel 在无句柄分支的事务失败：
// 返回注入错误且任务保持 Pending；随后 StartScanWithSession 正常启动并完成，
// 会话最终 Filled/ScanComplete=true，不存在 Cancelled 残留或跨句柄串扰。
func TestSessionNilCancelFailureThenStartCompletes(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	unblock := closeOnceFunc(release)
	t.Cleanup(unblock)
	inner := memory.New()
	fs := newFaultStore(inner)
	s, err := service.New(fs, mustFP(t), service.Config{
		Rules: []*rule.Rule{blockingRule(entered, release)},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	dto := mustCreate(t, s, service.CreateTaskRequest{Name: "cancel-fail-start", InputType: domain.InputTypeText})
	if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Text: "SLEEP"}}); err != nil {
		t.Fatal(err)
	}

	cancelLookup := make(chan struct{})
	releaseLookup := make(chan struct{})
	unblockLookup := closeOnceFunc(releaseLookup)
	t.Cleanup(unblockLookup)
	var lookupOnce sync.Once
	s.SetPostCancelNilLookupHook(func() {
		lookupOnce.Do(func() { close(cancelLookup) })
		<-releaseLookup
	})

	fs.failTerminalSave.Store(true) // Pending→Cancelled 终态写入失败
	cancelCh := make(chan error, 1)
	go func() { cancelCh <- s.Cancel(ctx, dto.ID, "fail-cancel") }()
	select {
	case <-cancelLookup:
	case <-time.After(5 * time.Second):
		t.Fatal("Cancel 未进入无句柄屏障")
	}

	type startRes struct {
		sid service.SessionID
		err error
	}
	startCh := make(chan startRes, 1)
	go func() {
		sid, err := s.StartScanWithSession(ctx, dto.ID)
		startCh <- startRes{sid, err}
	}()
	unblockLookup()
	if err := <-cancelCh; !errors.Is(err, errInjected) {
		t.Fatalf("Cancel 应返回注入错误，实际 %v", err)
	}

	// StartScan 在 Cancel 失败后才能继续：进入扫描并阻塞在规则。
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("Cancel 失败后 StartScan 应能启动扫描")
	}
	waitCh := startWaitHoldingHandle(t, s, dto.ID)
	fs.failTerminalSave.Store(false)
	unblock()

	var sr startRes
	select {
	case sr = <-startCh:
	case <-time.After(5 * time.Second):
		t.Fatal("StartScanWithSession 未返回")
	}
	if sr.err != nil || sr.sid == "" {
		t.Fatalf("StartScanWithSession 应成功: sid=%q err=%v", sr.sid, sr.err)
	}
	if err := <-waitCh; err != nil {
		t.Fatalf("Wait: %v", err)
	}
	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusCompleted {
		t.Fatalf("任务应 Completed，实际 %s(%q)", detail.Status, detail.FailReason)
	}
	res, err := s.SessionFindings(ctx, dto.ID, sr.sid, service.SessionFindingsOption{})
	if err != nil {
		t.Fatalf("SessionFindings: %v", err)
	}
	if res.State != service.SessionStateFilled || !res.ScanComplete || len(res.Findings) == 0 {
		t.Fatalf("会话应为 Filled/ScanComplete 且含结果: %+v", res)
	}
}

// TestSessionCancelBeforeMarkScanCompleteWins 扫描已扫完 chunk 但尚未进入
// markScanComplete 时 Cancel 先行提交：扫描不得再标记 ScanComplete，Task/Session 均
// Cancelled，已扫描结果作为部分快照保留。
func TestSessionCancelBeforeMarkScanCompleteWins(t *testing.T) {
	s := newMemService(t, service.Config{Rules: []*rule.Rule{secretRule()}})
	ctx := context.Background()
	dto := textTask(t, s, "SECRET111")

	beforeMark := make(chan struct{})
	release := make(chan struct{})
	unblock := closeOnceFunc(release)
	t.Cleanup(unblock)
	var once sync.Once
	s.SetPreScanCompleteHook(func() {
		once.Do(func() { close(beforeMark) })
		<-release
	})

	sid, err := s.StartScanWithSession(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-beforeMark:
	case <-time.After(5 * time.Second):
		t.Fatal("scan 未进入 markScanComplete 前的屏障")
	}
	if err := s.Cancel(ctx, dto.ID, "cancel-before-mark"); err != nil {
		t.Fatalf("markScanComplete 前 Cancel 应成功: %v", err)
	}
	waitCh := startWaitHoldingHandle(t, s, dto.ID)
	unblock()
	if err := <-waitCh; err != nil {
		t.Fatalf("用户取消 Wait 应返回 nil，实际 %v", err)
	}

	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusCancelled || detail.FailReason != "cancel-before-mark" {
		t.Fatalf("任务应为 Cancelled(cancel-before-mark)，实际 %s(%q)", detail.Status, detail.FailReason)
	}
	res, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{})
	if err != nil {
		t.Fatalf("SessionFindings: %v", err)
	}
	if res.State != service.SessionStateCancelled || res.ScanComplete {
		t.Fatalf("Cancel 先胜出应 Cancelled 且 ScanComplete=false，实际 %+v", res)
	}
	if len(res.Findings) != 1 || res.Findings[0].Value != "SECRET111" {
		t.Fatalf("应保留已扫描 chunk 结果且不含未扫描内容: %+v", res.Findings)
	}
}

// TestSessionScanFailureWinnerRejectsCancel 扫描失败先取得终态权（持 phaseMu 在执行
// 终态写库前被屏障暂停）：Cancel 必须等待并最终被拒绝；Task Failed，Session 按
// fail-closed 无快照终态（col.Err()!=nil）。
func TestSessionScanFailureWinnerRejectsCancel(t *testing.T) {
	s := newMemService(t, service.Config{Rules: []*rule.Rule{testBadNormRule(nil, nil)}})
	ctx := context.Background()
	dto := textTask(t, s, "TOKEN_secret")

	claimReached := make(chan struct{})
	releaseClaim := make(chan struct{})
	unblockClaim := closeOnceFunc(releaseClaim)
	t.Cleanup(unblockClaim)
	var claimOnce sync.Once
	s.SetPostTerminalClaimHook(func() {
		claimOnce.Do(func() { close(claimReached) })
		<-releaseClaim
	})
	cancelAtLock := make(chan struct{})
	var cancelOnce sync.Once
	s.SetPreCancelPhaseLockHook(func() {
		cancelOnce.Do(func() { close(cancelAtLock) })
	})

	sid, err := s.StartScanWithSession(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-claimReached:
	case <-time.After(5 * time.Second):
		t.Fatal("扫描失败终态收尾未取得终态权")
	}

	cancelCh := make(chan error, 1)
	go func() { cancelCh <- s.Cancel(ctx, dto.ID, "late-cancel-after-fail") }()
	select {
	case <-cancelAtLock:
	case <-time.After(5 * time.Second):
		t.Fatal("Cancel 未到达 phaseMu 前屏障")
	}
	// 终态收尾持 phaseMu：此时 Cancel 不得改写任务。
	select {
	case err := <-cancelCh:
		t.Fatalf("终态收尾持 phaseMu 期间 Cancel 不得完成: %v", err)
	default:
	}
	waitCh := startWaitHoldingHandle(t, s, dto.ID)
	unblockClaim()

	if err := <-cancelCh; !errors.Is(err, domain.ErrInvalidTransition) {
		t.Fatalf("扫描失败先取得终态权时 Cancel 应 ErrInvalidTransition，实际 %v", err)
	}
	werr := <-waitCh
	if werr == nil || !strings.Contains(werr.Error(), "计算指纹失败") {
		t.Fatalf("Wait 应保留指纹失败错误，实际 %v", werr)
	}
	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusFailed || !strings.Contains(detail.FailReason, "计算指纹失败") {
		t.Fatalf("Task 应为 Failed 且原因含指纹失败，实际 %s(%q)", detail.Status, detail.FailReason)
	}
	if _, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{}); !errors.Is(err, service.ErrSessionNoSnapshot) {
		t.Fatalf("col.Err()!=nil 应 fail-closed 无快照，实际 %v", err)
	}
}

// TestSessionCancelWinsBeforeScanFailure Cancel 在扫描规则阻塞期间成功：
// 之后扫描触发的指纹失败不得把 Task/Session 改成 Failed；两者均为 Cancelled，
// fail-closed 无快照，ScanComplete=false。
func TestSessionCancelWinsBeforeScanFailure(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	unblock := closeOnceFunc(release)
	t.Cleanup(unblock)
	s := newMemService(t, service.Config{Rules: []*rule.Rule{testBadNormRule(entered, release)}})
	ctx := context.Background()
	dto := textTask(t, s, "TOKEN_secret")

	sid, err := s.StartScanWithSession(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("扫描未进入阻塞规则")
	}
	if err := s.Cancel(ctx, dto.ID, "cancel-before-fail"); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	waitCh := startWaitHoldingHandle(t, s, dto.ID)
	unblock()
	werr := <-waitCh
	if werr == nil || !strings.Contains(werr.Error(), "计算指纹失败") {
		t.Fatalf("Wait 应保留扫描失败信息，实际 %v", werr)
	}
	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusCancelled || detail.FailReason != "cancel-before-fail" {
		t.Fatalf("Cancel 先胜出时 Task 必须 Cancelled，实际 %s(%q)", detail.Status, detail.FailReason)
	}
	if _, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{}); !errors.Is(err, service.ErrSessionNoSnapshot) {
		t.Fatalf("col.Err()!=nil 时 Session 应为无快照 Cancelled 终态，实际 %v", err)
	}
}

// TestSessionPanicWinnerRejectsCancel 扫描 panic 先取得终态权：Cancel 被拒绝；
// Task Failed、Session Failed（空快照，ScanComplete=false），Wait 返回 panic 错误。
func TestSessionPanicWinnerRejectsCancel(t *testing.T) {
	s := newMemService(t, service.Config{Rules: []*rule.Rule{panicRule()}})
	ctx := context.Background()
	dto := textTask(t, s, "BOOM")

	claimReached := make(chan struct{})
	releaseClaim := make(chan struct{})
	unblockClaim := closeOnceFunc(releaseClaim)
	t.Cleanup(unblockClaim)
	var claimOnce sync.Once
	s.SetPostTerminalClaimHook(func() {
		claimOnce.Do(func() { close(claimReached) })
		<-releaseClaim
	})
	cancelAtLock := make(chan struct{})
	var cancelOnce sync.Once
	s.SetPreCancelPhaseLockHook(func() {
		cancelOnce.Do(func() { close(cancelAtLock) })
	})

	sid, err := s.StartScanWithSession(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-claimReached:
	case <-time.After(5 * time.Second):
		t.Fatal("panic 终态收尾未取得终态权")
	}
	cancelCh := make(chan error, 1)
	go func() { cancelCh <- s.Cancel(ctx, dto.ID, "late-cancel-after-panic") }()
	select {
	case <-cancelAtLock:
	case <-time.After(5 * time.Second):
		t.Fatal("Cancel 未到达 phaseMu 前屏障")
	}
	select {
	case err := <-cancelCh:
		t.Fatalf("panic 终态收尾持 phaseMu 时 Cancel 不得完成: %v", err)
	default:
	}
	waitCh := startWaitHoldingHandle(t, s, dto.ID)
	unblockClaim()

	if err := <-cancelCh; !errors.Is(err, domain.ErrInvalidTransition) {
		t.Fatalf("panic 先取得终态权时 Cancel 应 ErrInvalidTransition，实际 %v", err)
	}
	werr := <-waitCh
	if werr == nil || !strings.Contains(werr.Error(), "panic") || !strings.Contains(werr.Error(), "boom-test") {
		t.Fatalf("Wait 应返回 panic 错误，实际 %v", werr)
	}
	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusFailed || !strings.Contains(detail.FailReason, "panic") {
		t.Fatalf("Task 应 Failed(panic)，实际 %s(%q)", detail.Status, detail.FailReason)
	}
	res, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{})
	if err != nil {
		t.Fatalf("panic 后 Session 应发布 Failed 终态快照: %v", err)
	}
	if res.State != service.SessionStateFailed || res.ScanComplete || len(res.Findings) != 0 {
		t.Fatalf("Session 应为 Failed/ScanComplete=false/空，实际 %+v", res)
	}
}

// TestSessionCancelWinsBeforeScanPanic Cancel 在规则阻塞期间先胜出，随后 panic：
// Task 与 Session 均保持 Cancelled（Session 可读空快照），不得出现 Task Cancelled + Failed 撕裂。
func TestSessionCancelWinsBeforeScanPanic(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	unblock := closeOnceFunc(release)
	t.Cleanup(unblock)
	s := newMemService(t, service.Config{Rules: []*rule.Rule{testBlockingPanicRule(entered, release)}})
	ctx := context.Background()
	dto := textTask(t, s, "BOOM")

	sid, err := s.StartScanWithSession(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("扫描未进入阻塞 panic 规则")
	}
	if err := s.Cancel(ctx, dto.ID, "cancel-before-panic"); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	waitCh := startWaitHoldingHandle(t, s, dto.ID)
	unblock()
	werr := <-waitCh
	if werr == nil || !strings.Contains(werr.Error(), "panic") || !strings.Contains(werr.Error(), "boom-cancel-race") {
		t.Fatalf("Wait 应保留 panic 信息，实际 %v", werr)
	}
	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusCancelled || detail.FailReason != "cancel-before-panic" {
		t.Fatalf("Cancel 先胜出时 Task 必须 Cancelled，实际 %s(%q)", detail.Status, detail.FailReason)
	}
	res, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{})
	if err != nil {
		t.Fatalf("Session 应为已发布 Cancelled 终态: %v", err)
	}
	if res.State != service.SessionStateCancelled || res.ScanComplete || len(res.Findings) != 0 {
		t.Fatalf("Session 应为 Cancelled/ScanComplete=false/空，实际 %+v", res)
	}
}

// TestSessionTerminalPublishProtectedFromCancel Task 终态已写、Session 快照尚未发布
// （完整终态临界区仍持 phaseMu）时 Cancel 到达：必须等待发布完成并拒绝；最终
// Task Completed 与 Session Filled/ScanComplete 一致。
func TestSessionTerminalPublishProtectedFromCancel(t *testing.T) {
	s := newMemService(t, service.Config{Rules: []*rule.Rule{secretRule()}})
	ctx := context.Background()
	dto := textTask(t, s, "SECRET111")

	publishing := make(chan struct{})
	release := make(chan struct{})
	unblock := closeOnceFunc(release)
	t.Cleanup(unblock)
	var pubOnce sync.Once
	s.SetPostTerminalTaskWriteHook(func() {
		pubOnce.Do(func() { close(publishing) })
		<-release
	})
	cancelAtLock := make(chan struct{})
	var cancelOnce sync.Once
	s.SetPreCancelPhaseLockHook(func() {
		cancelOnce.Do(func() { close(cancelAtLock) })
	})

	sid, err := s.StartScanWithSession(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-publishing:
	case <-time.After(5 * time.Second):
		t.Fatal("未进入 Task 已写、Session 待发布的屏障")
	}
	// 屏障期间：Task 已 Completed，但 Session 仍 Open（发布被 phaseMu 保护，尚未执行）。
	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusCompleted {
		t.Fatalf("屏障期间 Task 应已 Completed，实际 %s", detail.Status)
	}
	if _, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{}); !errors.Is(err, service.ErrSessionNotReady) {
		t.Fatalf("屏障期间 Session 应仍 Open/NotReady，实际 %v", err)
	}

	cancelCh := make(chan error, 1)
	go func() { cancelCh <- s.Cancel(ctx, dto.ID, "cancel-during-publish") }()
	select {
	case <-cancelAtLock:
	case <-time.After(5 * time.Second):
		t.Fatal("Cancel 未到达 phaseMu 前屏障")
	}
	select {
	case err := <-cancelCh:
		t.Fatalf("Session 发布临界区内 Cancel 不得完成: %v", err)
	default:
	}
	waitCh := startWaitHoldingHandle(t, s, dto.ID)
	unblock()

	if err := <-cancelCh; !errors.Is(err, domain.ErrInvalidTransition) {
		t.Fatalf("终态发布先于 Cancel 时应 ErrInvalidTransition，实际 %v", err)
	}
	if err := <-waitCh; err != nil {
		t.Fatalf("Wait: %v", err)
	}
	detail, err = s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusCompleted {
		t.Fatalf("最终 Task 应 Completed，实际 %s(%q)", detail.Status, detail.FailReason)
	}
	res, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{})
	if err != nil {
		t.Fatalf("SessionFindings: %v", err)
	}
	if res.State != service.SessionStateFilled || !res.ScanComplete || len(res.Findings) != 1 ||
		res.Findings[0].Value != "SECRET111" {
		t.Fatalf("最终 Session 应 Filled/ScanComplete/完整 Finding，实际 %+v", res)
	}
}

// TestSessionCancelIdempotentConcurrentAndAfterTerminal 并发重复 Cancel 均幂等 nil；
// 任务/会话终态唯一 Cancelled，之后终态再 Cancel 仍幂等且原因不被覆盖。
func TestSessionCancelIdempotentConcurrentAndAfterTerminal(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	unblock := closeOnceFunc(release)
	t.Cleanup(unblock)
	s := newMemService(t, service.Config{Rules: []*rule.Rule{blockingRule(entered, release)}})
	ctx := context.Background()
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

	const reason = "dup-cancel-reason"
	start := make(chan struct{})
	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errCh <- s.Cancel(ctx, dto.ID, reason)
		}()
	}
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("并发重复 Cancel 应 nil，实际 %v", err)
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
	if detail.Status != domain.TaskStatusCancelled || detail.FailReason != reason {
		t.Fatalf("任务应 Cancelled(%s)，实际 %s(%q)", reason, detail.Status, detail.FailReason)
	}
	res, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{})
	if err != nil {
		t.Fatalf("SessionFindings: %v", err)
	}
	if res.State != service.SessionStateCancelled || res.ScanComplete || len(res.Findings) != 1 {
		t.Fatalf("会话应 Cancelled/未完整/保留已扫描结果，实际 %+v", res)
	}
	// 终态后再 Cancel：仍幂等 nil，原因不变。
	if err := s.Cancel(ctx, dto.ID, "after-terminal"); err != nil {
		t.Fatalf("终态重复 Cancel 应 nil，实际 %v", err)
	}
	detail, err = s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusCancelled || detail.FailReason != reason {
		t.Fatalf("终态重复 Cancel 不得覆盖原因: %s(%q)", detail.Status, detail.FailReason)
	}
	if s.RunCount() != 0 || s.SessionCountForTest() != 1 {
		t.Fatalf("终态资源异常: runs=%d sessions=%d", s.RunCount(), s.SessionCountForTest())
	}
}

// TestSessionStartTxFailureNoResidue 启动事务失败：不遗留运行句柄、Open Session，
// 任务保持 Pending，StartScanWithSession 不返回会话。
func TestSessionStartTxFailureNoResidue(t *testing.T) {
	inner := memory.New()
	fs := newFaultStore(inner)
	s, err := service.New(fs, mustFP(t), service.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	dto := mustCreate(t, s, service.CreateTaskRequest{Name: "start-fail-session", InputType: domain.InputTypeText})
	if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Text: "SECRET111"}}); err != nil {
		t.Fatal(err)
	}
	fs.failStartSave.Store(true)
	sid, err := s.StartScanWithSession(ctx, dto.ID)
	if !errors.Is(err, errInjected) || sid != "" {
		t.Fatalf("启动事务失败应返回注入错误且无 sid: sid=%q err=%v", sid, err)
	}
	if s.RunCount() != 0 || s.SessionCountForTest() != 0 || s.TextPayloadCount() != 0 {
		t.Fatalf("启动失败不得残留资源: runs=%d sessions=%d texts=%d",
			s.RunCount(), s.SessionCountForTest(), s.TextPayloadCount())
	}
	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusPending {
		t.Fatalf("启动失败任务应保持 Pending，实际 %s(%q)", detail.Status, detail.FailReason)
	}
}

// TestOrdinaryStartScanDoesNotCreateSession 回归：普通 StartScan 不创建会话，
// 任务正常完成且会话表为空。
func TestOrdinaryStartScanDoesNotCreateSession(t *testing.T) {
	s := newMemService(t, service.Config{Rules: []*rule.Rule{secretRule()}})
	ctx := context.Background()
	dto := textTask(t, s, "SECRET111")
	if s.SessionCountForTest() != 0 {
		t.Fatal("前置：会话表应为空")
	}
	if err := s.StartScan(ctx, dto.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Wait(ctx, dto.ID); err != nil {
		t.Fatal(err)
	}
	if s.SessionCountForTest() != 0 {
		t.Fatalf("普通 StartScan 不得创建会话: sessions=%d", s.SessionCountForTest())
	}
	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusCompleted {
		t.Fatalf("普通 StartScan 应正常完成，实际 %s(%q)", detail.Status, detail.FailReason)
	}
}
