package service_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/service"
	"cormorant/internal/store/memory"
)

// TestSessionGetRefThenReleaseConcurrentBarrier 同步屏障：SessionFindings 已取得快照引用
// （锁已释放、尚未深拷贝）时并发 ReleaseSession；在途 Get 仍返回完整副本，释放后新读取拒绝。
func TestSessionGetRefThenReleaseConcurrentBarrier(t *testing.T) {
	s := newMemService(t, service.Config{})
	ctx := context.Background()
	dto := textTask(t, s, "联系 13800138000")
	sid, err := s.StartScanWithSession(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, s, dto.ID)

	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	s.SetPreSessionCopyHook(func() {
		once.Do(func() {
			close(entered)
			<-release
		})
	})

	type res struct {
		r   *service.SessionFindingsResult
		err error
	}
	ch := make(chan res, 1)
	go func() {
		r, e := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{})
		ch <- res{r, e}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("SessionFindings 未进入取得引用后的屏障")
	}

	// 在途 Get 已取得 ref：并发 Release 应成功且不得影响该次读取。
	if err := s.ReleaseSession(ctx, dto.ID, sid); err != nil {
		t.Fatalf("并发 ReleaseSession: %v", err)
	}
	close(release)

	got := <-ch
	if got.err != nil {
		t.Fatalf("已取得 ref 的并发读取应完成完整副本，实际错误 %v", got.err)
	}
	if got.r == nil || got.r.State != service.SessionStateFilled || !got.r.ScanComplete || len(got.r.Findings) == 0 {
		t.Fatalf("在途副本不完整: %+v", got.r)
	}
	hasRaw := false
	for _, f := range got.r.Findings {
		if strings.Contains(f.Value, "13800138000") {
			hasRaw = true
		}
	}
	if !hasRaw {
		t.Fatalf("默认会话副本应包含原始明文: %+v", got.r.Findings)
	}

	if _, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{}); !errors.Is(err, service.ErrSessionReleased) {
		t.Fatalf("Release 后新读取应 ErrSessionReleased，实际 %v", err)
	}
}

// TestSessionScanCompleteCancelRejectedBarrier 同步屏障：扫描阶段完整结束并进入不可取消
// 阶段（后续持久化前）时并发 Cancel 必须被拒绝；扫描正常完成、Session Filled 完整可读。
func TestSessionScanCompleteCancelRejectedBarrier(t *testing.T) {
	s := newMemService(t, service.Config{})
	ctx := context.Background()
	dto := textTask(t, s, "联系 13800138000")

	scanComplete := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	s.SetPostScanCompleteHook(func() {
		once.Do(func() {
			close(scanComplete)
			<-release
		})
	})
	sid, err := s.StartScanWithSession(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-scanComplete:
	case <-time.After(5 * time.Second):
		t.Fatal("scan 未进入扫描完成后的屏障")
	}

	// 扫描阶段已完成：Cancel 不得把 Task 改为 Cancelled。
	if err := s.Cancel(ctx, dto.ID, "late-cancel"); !errors.Is(err, domain.ErrInvalidTransition) {
		t.Fatalf("扫描完成后 Cancel 应 ErrInvalidTransition，实际 %v", err)
	}
	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusRunning {
		t.Fatalf("屏障期间任务应仍为 Running（未被 Cancel 改写），实际 %s(%q)", detail.Status, detail.FailReason)
	}

	close(release)
	waitDone(t, s, dto.ID)
	detail, err = s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusCompleted {
		t.Fatalf("扫描完成后任务应 Completed，实际 %s(%q)", detail.Status, detail.FailReason)
	}
	res, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{})
	if err != nil {
		t.Fatalf("SessionFindings: %v", err)
	}
	if res.State != service.SessionStateFilled || !res.ScanComplete || len(res.Findings) == 0 {
		t.Fatalf("扫描完成应发布 Filled/ScanComplete 快照: %+v", res)
	}
}

// TestSessionScanCompletePersistenceFailureKeepsScanComplete 扫描阶段完整结束后落库
// 失败：ScanComplete 保持 true（仅扫描阶段完整，不代表落库成功），State=Failed，
// 快照仍保留 Collector 已扫描结果；同时 Cancel 在落库期间被拒绝。
func TestSessionScanCompletePersistenceFailureKeepsScanComplete(t *testing.T) {
	inner := memory.New()
	fs := newFaultStore(inner)
	s, err := service.New(fs, mustFP(t), service.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	dto := mustCreate(t, s, service.CreateTaskRequest{Name: "persist-fail", InputType: domain.InputTypeText})
	if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Text: "联系 13800138000"}}); err != nil {
		t.Fatal(err)
	}

	scanComplete := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	s.SetPostScanCompleteHook(func() {
		once.Do(func() {
			close(scanComplete)
			<-release
		})
	})
	fs.failFindingAt.Store(1)

	sid, err := s.StartScanWithSession(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-scanComplete:
	case <-time.After(5 * time.Second):
		t.Fatal("scan 未进入扫描完成后的屏障")
	}
	// 持久化阶段（扫描已完整）：Cancel 仍然不可接受。
	if err := s.Cancel(ctx, dto.ID, "cancel-during-persist"); !errors.Is(err, domain.ErrInvalidTransition) {
		t.Fatalf("持久化阶段 Cancel 应 ErrInvalidTransition，实际 %v", err)
	}
	close(release)

	werr := s.Wait(ctx, dto.ID)
	if !errors.Is(werr, errInjected) {
		t.Fatalf("持久化失败 Wait 应返回注入错误，实际 %v", werr)
	}
	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusFailed {
		t.Fatalf("持久化失败任务应 Failed，实际 %s(%q)", detail.Status, detail.FailReason)
	}
	res, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{})
	if err != nil {
		t.Fatalf("扫描阶段完整应发布可读快照: %v", err)
	}
	if res.State != service.SessionStateFailed {
		t.Fatalf("落库失败快照状态应 Failed，实际 %s", res.State)
	}
	if !res.ScanComplete || res.Truncated {
		t.Fatalf("扫描阶段完整时后续持久化失败不得把 ScanComplete 改为 false: %+v", res)
	}
	if len(res.Findings) == 0 {
		t.Fatalf("快照应保留已扫描结果: %+v", res)
	}
}

// TestCancelAfterCompletedRejected 任务已 Completed 后 Cancel 不得改写终态；
// 返回 ErrInvalidTransition，Session 快照仍可读。
func TestCancelAfterCompletedRejected(t *testing.T) {
	s := newMemService(t, service.Config{})
	ctx := context.Background()
	dto := textTask(t, s, "联系 13800138000")
	sid, err := s.StartScanWithSession(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, s, dto.ID)

	if err := s.Cancel(ctx, dto.ID, "after-complete"); !errors.Is(err, domain.ErrInvalidTransition) {
		t.Fatalf("已完成任务 Cancel 应 ErrInvalidTransition，实际 %v", err)
	}
	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusCompleted || detail.FailReason != "" {
		t.Fatalf("已完成任务不得被 Cancel 改写: %s(%q)", detail.Status, detail.FailReason)
	}
	if _, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{}); err != nil {
		t.Fatalf("Session 应仍可读: %v", err)
	}
}
