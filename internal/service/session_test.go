package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/rule"
	"cormorant/internal/service"
)

// secretRule 测试规则：匹配 SECRET[0-9]+ 并返回明文归一化值（TierA，高优先级）。
func secretRule() *rule.Rule {
	return &rule.Rule{
		ID: "test_secret", Name: "测试密钥", Tier: rule.TierA, Priority: 100,
		Sensitive: true,
		Pattern:   regexp.MustCompile(`SECRET[0-9]+`),
		Validate: func(text string, idx []int) *rule.Match {
			return &rule.Match{Start: idx[0], End: idx[1], Normalized: text[idx[0]:idx[1]], Confidence: 99}
		},
	}
}

// blockingRule 匹配 SLEEP，在 Validate 中发出 entered 信号并阻塞直到 release 关闭。
func blockingRule(entered chan struct{}, release <-chan struct{}) *rule.Rule {
	var once sync.Once
	return &rule.Rule{
		ID: "test_slow", Name: "阻塞规则", Tier: rule.TierB, Priority: 90,
		Pattern: regexp.MustCompile(`SLEEP`),
		Validate: func(text string, idx []int) *rule.Match {
			once.Do(func() { close(entered) })
			<-release
			return &rule.Match{Start: idx[0], End: idx[1], Normalized: text[idx[0]:idx[1]], Confidence: 99}
		},
	}
}

// panicRule 匹配 BOOM 并在 Validate 中 panic，验证 execute 顶层 recover 收尾。
func panicRule() *rule.Rule {
	return &rule.Rule{
		ID: "test_panic", Name: "panic 规则", Tier: rule.TierA, Priority: 100,
		Pattern: regexp.MustCompile(`BOOM`),
		Validate: func(text string, idx []int) *rule.Match {
			panic("boom-test")
		},
	}
}

func textTask(t *testing.T, s *service.Service, texts ...string) *service.TaskDTO {
	t.Helper()
	ctx := context.Background()
	dto := mustCreate(t, s, service.CreateTaskRequest{Name: "session-test", InputType: domain.InputTypeText})
	if len(texts) > 0 {
		specs := make([]service.InputSpec, len(texts))
		for i, txt := range texts {
			specs[i] = service.InputSpec{Text: txt}
		}
		if _, err := s.AddInputs(ctx, dto.ID, specs); err != nil {
			t.Fatalf("AddInputs: %v", err)
		}
	}
	return dto
}

// TestSessionFindingsLifecycleAndDeepCopy 正常完成路径：发布快照、掩码/明文边界、
// JSON 不携带 raw/normalized、返回值为深拷贝、Release 后拒绝读取且幂等。
func TestSessionFindingsLifecycleAndDeepCopy(t *testing.T) {
	s := newMemService(t, service.Config{})
	ctx := context.Background()
	dto := textTask(t, s, "联系 13800138000")

	sid, err := s.StartScanWithSession(ctx, dto.ID)
	if err != nil || sid == "" {
		t.Fatalf("StartScanWithSession: sid=%q err=%v", sid, err)
	}
	waitDone(t, s, dto.ID)

	masked, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{})
	if err != nil {
		t.Fatalf("SessionFindings(masked): %v", err)
	}
	if masked.SessionID != sid || masked.TaskID != dto.ID {
		t.Fatalf("绑定信息错误: %+v", masked)
	}
	if masked.State != service.SessionStateFilled {
		t.Fatalf("正常完成应为 Filled，实际 %s", masked.State)
	}
	if !masked.ScanComplete || masked.Truncated {
		t.Fatalf("正常完成应 ScanComplete=true Truncated=false，实际 %+v", masked)
	}
	if len(masked.Findings) == 0 {
		t.Fatal("应至少有 1 条 Finding")
	}
	rawIdx := -1
	for i, f := range masked.Findings {
		if strings.Contains(f.Value, "13800138000") {
			rawIdx = i
		}
	}
	if rawIdx < 0 {
		t.Fatalf("Raw-First SessionFindings 默认必须包含原始明文 Value: %+v", masked.Findings)
	}

	shown, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{})
	if err != nil {
		t.Fatalf("SessionFindings 二次读取: %v", err)
	}
	if shown.Findings[rawIdx].Value != masked.Findings[rawIdx].Value {
		t.Fatalf("多次读取原始值应一致: %q vs %q", shown.Findings[rawIdx].Value, masked.Findings[rawIdx].Value)
	}

	// Raw-First JSON 边界：Value 以 "value" 输出原始内容；旧 value_masked/raw_value/normalized 键不出现。
	data, err := json.Marshal(shown)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "13800138000") {
		t.Fatalf("Raw-First Session JSON 应包含原始值: %s", data)
	}
	for _, field := range []string{`"raw_value"`, `"value_masked"`, `"normalized"`, `"Normalized"`} {
		if strings.Contains(string(data), field) {
			t.Fatalf("JSON 输出含废弃/内部字段 %s: %s", field, data)
		}
	}

	// 深拷贝隔离：篡改返回值不得影响后续读取与内部快照。
	origLocSource := ""
	if len(shown.Findings[rawIdx].Locations) > 0 {
		origLocSource = shown.Findings[rawIdx].Locations[0].Source
		shown.Findings[rawIdx].Locations[0].Source = "tampered"
		shown.Findings[rawIdx].Locations = append(shown.Findings[rawIdx].Locations, service.SessionLocation{Source: "extra"})
	}
	shown.Findings[rawIdx].Value = "tampered"
	shown.Findings[rawIdx].Normalized = "tampered"
	shown.Findings[rawIdx].Meta = map[string]string{"x": "tampered"}
	shown.Findings = append(shown.Findings, service.SessionFinding{Fingerprint: "extra"})
	shown.DroppedFindingCount = 999

	again, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{})
	if err != nil {
		t.Fatalf("再次读取: %v", err)
	}
	if again.DroppedFindingCount != 0 || len(again.Findings) != len(masked.Findings) {
		t.Fatalf("篡改返回值污染内部快照: %+v", again)
	}
	f := again.Findings[rawIdx]
	if !strings.Contains(f.Value, "13800138000") {
		t.Fatalf("篡改返回值污染内部条目: %+v", f)
	}
	if len(f.Locations) == 0 || f.Locations[0].Source == "tampered" || f.Locations[0].Source != origLocSource {
		t.Fatalf("篡改 Locations 污染内部快照: %+v", f.Locations)
	}
	if _, ok := f.Meta["x"]; ok {
		t.Fatalf("篡改 Meta 污染内部快照: %+v", f.Meta)
	}

	// 显式释放：此后拒绝读取，重复 Release 幂等。
	if err := s.ReleaseSession(ctx, dto.ID, sid); err != nil {
		t.Fatalf("ReleaseSession: %v", err)
	}
	if _, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{}); !errors.Is(err, service.ErrSessionReleased) {
		t.Fatalf("释放后应返回 ErrSessionReleased，实际 %v", err)
	}
	if err := s.ReleaseSession(ctx, dto.ID, sid); err != nil {
		t.Fatalf("重复 ReleaseSession 应幂等: %v", err)
	}
}

// TestSessionAccessControlAndArgs 非法参数、未知会话、跨任务访问与 ctx 取消。
func TestSessionAccessControlAndArgs(t *testing.T) {
	s := newMemService(t, service.Config{})
	ctx := context.Background()
	dto := textTask(t, s, "联系 13800138000")
	other := mustCreate(t, s, service.CreateTaskRequest{Name: "other", InputType: domain.InputTypeText})

	sid, err := s.StartScanWithSession(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, s, dto.ID)

	// 跨任务访问拒绝（读取与释放）。
	if _, err := s.SessionFindings(ctx, other.ID, sid, service.SessionFindingsOption{}); !errors.Is(err, service.ErrSessionForbidden) {
		t.Fatalf("跨任务读取应 ErrSessionForbidden，实际 %v", err)
	}
	if err := s.ReleaseSession(ctx, other.ID, sid); !errors.Is(err, service.ErrSessionForbidden) {
		t.Fatalf("跨任务释放应 ErrSessionForbidden，实际 %v", err)
	}
	if _, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{}); err != nil {
		t.Fatalf("跨任务拒绝后原任务仍应可读: %v", err)
	}

	// 不存在的会话。
	if _, err := s.SessionFindings(ctx, dto.ID, service.SessionID("no-such-session"), service.SessionFindingsOption{}); !errors.Is(err, service.ErrSessionNotFound) {
		t.Fatalf("未知会话应 ErrSessionNotFound，实际 %v", err)
	}
	if err := s.ReleaseSession(ctx, dto.ID, service.SessionID("no-such-session")); !errors.Is(err, service.ErrSessionNotFound) {
		t.Fatalf("释放未知会话应 ErrSessionNotFound，实际 %v", err)
	}

	// 参数校验。
	if _, err := s.SessionFindings(ctx, "", sid, service.SessionFindingsOption{}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("空 task_id 应 ErrInvalidArgument，实际 %v", err)
	}
	if _, err := s.SessionFindings(ctx, dto.ID, "", service.SessionFindingsOption{}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("空 session_id 应 ErrInvalidArgument，实际 %v", err)
	}
	if err := s.ReleaseSession(ctx, "", sid); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("释放空 task_id 应 ErrInvalidArgument，实际 %v", err)
	}
	if err := s.ReleaseSession(ctx, dto.ID, ""); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("释放空 session_id 应 ErrInvalidArgument，实际 %v", err)
	}

	// ctx 已取消直接返回 ctx 错误。
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.SessionFindings(cctx, dto.ID, sid, service.SessionFindingsOption{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("已取消 ctx 读取应返回 context.Canceled，实际 %v", err)
	}
	if err := s.ReleaseSession(cctx, dto.ID, sid); !errors.Is(err, context.Canceled) {
		t.Fatalf("已取消 ctx 释放应返回 context.Canceled，实际 %v", err)
	}
}

// TestSessionOpenBlockedCancelPartialSnapshot 扫描进行中会话保持 Open（拒绝读取）；
// 取消后发布 Cancelled 状态的部分快照，未扫描 chunk 不进入快照，ScanComplete=false。
func TestSessionOpenBlockedCancelPartialSnapshot(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)

	s := newMemService(t, service.Config{Rules: []*rule.Rule{secretRule(), blockingRule(entered, release)}})
	ctx := context.Background()
	dto := textTask(t, s, "SECRET111", "SLEEP", "SECRET222")

	sid, err := s.StartScanWithSession(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("扫描未按预期进入阻塞规则")
	}

	// 扫描中（Open）不得读取。
	if _, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{}); !errors.Is(err, service.ErrSessionNotReady) {
		t.Fatalf("Open 会话应 ErrSessionNotReady，实际 %v", err)
	}

	if err := s.Cancel(ctx, dto.ID, "user-stop"); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	unblock()
	if err := s.Wait(ctx, dto.ID); err != nil {
		t.Fatalf("用户取消 Wait 应返回 nil，实际 %v", err)
	}
	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusCancelled || !strings.Contains(detail.FailReason, "user-stop") {
		t.Fatalf("任务应为 Cancelled(user-stop)，实际 %s %q", detail.Status, detail.FailReason)
	}

	res, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{})
	if err != nil {
		t.Fatalf("取消后应可读部分快照: %v", err)
	}
	if res.State != service.SessionStateCancelled {
		t.Fatalf("状态应为 Cancelled，实际 %s", res.State)
	}
	if res.ScanComplete {
		t.Fatal("取消早退不得标记 ScanComplete=true")
	}
	if res.Truncated {
		t.Fatal("未触发容量上限不应 Truncated")
	}
	if len(res.Findings) != 2 {
		t.Fatalf("快照应含已进入扫描的 SECRET111 与 SLEEP 结果（不含未扫描的 SECRET222），实际 %+v", res.Findings)
	}
	seen := map[string]bool{}
	for _, f := range res.Findings {
		seen[f.Value] = true
	}
	if !seen["SECRET111"] || !seen["SLEEP"] {
		t.Fatalf("快照缺少已扫描 chunk 结果: %+v", res.Findings)
	}
	if seen["SECRET222"] {
		t.Fatalf("未扫描 chunk 不得进入快照: %+v", res.Findings)
	}
	if res.DroppedFindingCount != 0 || res.DroppedRawHitCount != 0 {
		t.Fatalf("取消未扫描范围不得计入 Dropped: %+v", res)
	}
}

// TestSessionReleaseWhileOpenDiscardsSnapshot Open 期间显式释放后再完成：快照发布被拒绝，
// 会话保持 Released，任务本身仍正常完成。
func TestSessionReleaseWhileOpenDiscardsSnapshot(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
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
	if err := s.ReleaseSession(ctx, dto.ID, sid); err != nil {
		t.Fatalf("Open 期间 Release 应成功: %v", err)
	}
	unblock()
	if err := s.Wait(ctx, dto.ID); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusCompleted {
		t.Fatalf("释放会话不应阻止任务完成，实际 %s %q", detail.Status, detail.FailReason)
	}
	if _, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{}); !errors.Is(err, service.ErrSessionReleased) {
		t.Fatalf("已释放会话在扫描完成后仍应 ErrSessionReleased，实际 %v", err)
	}
}

// TestSessionPanicFinalizesTaskAndSession Validate panic：顶层 recover 记录失败终态，
// 会话不滞留 Open，运行资源与文本载荷被回收，Wait 返回非 nil 错误。
func TestSessionPanicFinalizesTaskAndSession(t *testing.T) {
	s := newMemService(t, service.Config{Rules: []*rule.Rule{panicRule()}})
	ctx := context.Background()
	dto := textTask(t, s, "BOOM")

	sid, err := s.StartScanWithSession(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	werr := s.Wait(ctx, dto.ID)
	if werr == nil {
		t.Fatal("panic 后 Wait 必须返回非 nil 错误")
	}
	if !strings.Contains(werr.Error(), "panic") || !strings.Contains(werr.Error(), "boom-test") {
		t.Fatalf("Wait 错误应包含 panic 信息: %v", werr)
	}
	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusFailed {
		t.Fatalf("panic 后任务应 Failed，实际 %s（%q）", detail.Status, detail.FailReason)
	}
	if !strings.Contains(detail.FailReason, "panic") {
		t.Fatalf("失败原因应指向 panic: %q", detail.FailReason)
	}

	// Collector 已创建：scan 的 defer 已发布 Failed 状态快照（无完成结果）。
	res, serr := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{})
	if serr != nil {
		t.Fatalf("Collector 已创建的 panic 路径应发布无结果快照: %v", serr)
	}
	if res.State != service.SessionStateFailed || res.ScanComplete || res.Truncated || len(res.Findings) != 0 {
		t.Fatalf("panic 后快照应 Failed/未完成/空，实际 %+v", res)
	}
	if s.RunCount() != 0 {
		t.Fatalf("panic 后运行句柄未回收: runs=%d", s.RunCount())
	}
	if s.TextPayloadCount() != 0 {
		t.Fatalf("panic 后文本载荷未回收: %d", s.TextPayloadCount())
	}
}

// TestSessionCapacityTruncationAPI 容量上限触发截断：掩码读取可返回元数据，
// Raw-First 截断会话仍返回原始快照与 Truncated 统计；容量截断不影响状态 Filled/ScanComplete。
func TestSessionCapacityTruncationAPI(t *testing.T) {
	s := newMemService(t, service.Config{SessionSnapshotLimitBytes: 1})
	ctx := context.Background()
	dto := textTask(t, s, "联系 13800138000 和 13912345678")

	sid, err := s.StartScanWithSession(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, s, dto.ID)

	res, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{})
	if err != nil {
		t.Fatalf("截断后掩码读取应成功: %v", err)
	}
	if res.State != service.SessionStateFilled || !res.ScanComplete {
		t.Fatalf("容量截断不改变扫描完整性: %+v", res)
	}
	if !res.Truncated || len(res.Findings) != 0 {
		t.Fatalf("上限 1 字节应截断为空快照: %+v", res)
	}
	if res.DroppedFindingCount < 1 || res.DroppedRawHitCount < 1 {
		t.Fatalf("应统计容量丢弃条目/命中: %+v", res)
	}
	if res.DroppedRawHitCount < res.DroppedFindingCount {
		t.Fatalf("每个丢弃 Finding 至少贡献 1 个 RawHit: %+v", res)
	}

	res2, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{})
	if err != nil || res2 == nil || !res2.Truncated || res2.DroppedFindingCount < 1 {
		t.Fatalf("截断后默认读取应成功返回 Truncated=true 及丢弃统计，实际 res=%+v err=%v", res2, err)
	}
}

// TestSessionEmptyFilledAndNoSnapshot 区分「空 Filled(0) 快照」与「无快照终态」。
func TestSessionEmptyFilledAndNoSnapshot(t *testing.T) {
	s := newMemService(t, service.Config{})
	ctx := context.Background()

	// 正常完成但零命中：Filled + 空切片 + ScanComplete。
	empty := textTask(t, s, "普通文本没有敏感信息 hello world")
	sid, err := s.StartScanWithSession(ctx, empty.ID)
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, s, empty.ID)
	res, err := s.SessionFindings(ctx, empty.ID, sid, service.SessionFindingsOption{})
	if err != nil {
		t.Fatalf("空结果 Filled 应可读: %v", err)
	}
	if res.State != service.SessionStateFilled || !res.ScanComplete || res.Truncated {
		t.Fatalf("空结果应为 Filled/ScanComplete/非Truncated: %+v", res)
	}
	if res.Findings == nil || len(res.Findings) != 0 {
		t.Fatalf("空 Filled 应返回非 nil 空切片: %#v", res.Findings)
	}
	if res.DroppedFindingCount != 0 || res.DroppedRawHitCount != 0 {
		t.Fatalf("无容量截断不应有 Dropped: %+v", res)
	}

	// 创建 Collector 之前失败（无输入）：无可读快照，不得用空切片冒充零结果。
	noInput := textTask(t, s)
	sid2, err := s.StartScanWithSession(ctx, noInput.ID)
	if err != nil {
		t.Fatal(err)
	}
	werr := s.Wait(ctx, noInput.ID)
	if !errors.Is(werr, service.ErrNoInputs) {
		t.Fatalf("无输入任务 Wait 应 ErrNoInputs，实际 %v", werr)
	}
	res2, err := s.SessionFindings(ctx, noInput.ID, sid2, service.SessionFindingsOption{})
	if !errors.Is(err, service.ErrSessionNoSnapshot) || res2 != nil {
		t.Fatalf("无快照终态应 ErrSessionNoSnapshot，实际 res=%+v err=%v", res2, err)
	}
	// 无快照终态仍可幂等释放。
	if err := s.ReleaseSession(ctx, noInput.ID, sid2); err != nil {
		t.Fatalf("无快照终态 Release 应成功: %v", err)
	}
}

// TestSessionExpiry TTL 到期后拒绝读取（ErrSessionExpired），Release 不把 Expired 改写为 Released。
func TestSessionExpiry(t *testing.T) {
	s := newMemService(t, service.Config{SessionTTL: 700 * time.Millisecond})
	ctx := context.Background()
	dto := textTask(t, s, "联系 13800138000")
	sid, err := s.StartScanWithSession(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, s, dto.ID)
	time.Sleep(750 * time.Millisecond)

	if _, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{}); !errors.Is(err, service.ErrSessionExpired) {
		t.Fatalf("过期会话应 ErrSessionExpired，实际 %v", err)
	}
	if err := s.ReleaseSession(ctx, dto.ID, sid); err != nil {
		t.Fatalf("过期后 Release 应成功: %v", err)
	}
	if _, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{}); !errors.Is(err, service.ErrSessionExpired) {
		t.Fatalf("Expired 为吸收终态，Release 后仍应 ErrSessionExpired，实际 %v", err)
	}
}

// TestSessionConcurrentAccessAndRelease 并发读取/深拷贝篡改/释放（配合 -race）。
func TestSessionConcurrentAccessAndRelease(t *testing.T) {
	s := newMemService(t, service.Config{})
	ctx := context.Background()
	dto := textTask(t, s, "联系 13800138000 和 13912345678")
	sid, err := s.StartScanWithSession(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, s, dto.ID)

	const readers = 6
	const iters = 30
	errCh := make(chan error, readers*iters+8)
	var wg sync.WaitGroup
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < iters; j++ {
				res, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{})
				if err != nil {
					if errors.Is(err, service.ErrSessionReleased) {
						return
					}
					errCh <- fmt.Errorf("SessionFindings: %w", err)
					return
				}
				if res.State != service.SessionStateFilled || len(res.Findings) == 0 {
					errCh <- fmt.Errorf("并发读取结果异常: %+v", res)
					return
				}
				// 篡改本次副本，随后再读应不受影响（或已被并发释放）。
				for k := range res.Findings {
					res.Findings[k].Value = "tampered"
					res.Findings[k].Meta = map[string]string{"x": "tampered"}
					if len(res.Findings[k].Locations) > 0 {
						res.Findings[k].Locations[0].Source = "tampered"
					}
				}
				again, err2 := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{})
				if err2 != nil {
					if errors.Is(err2, service.ErrSessionReleased) {
						return
					}
					errCh <- fmt.Errorf("二次读取: %w", err2)
					return
				}
				for _, f := range again.Findings {
					if f.Value == "tampered" || f.Meta["x"] == "tampered" {
						errCh <- errors.New("并发篡改污染共享快照")
						return
					}
					for _, loc := range f.Locations {
						if loc.Source == "tampered" {
							errCh <- errors.New("并发篡改污染 Locations")
							return
						}
					}
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		time.Sleep(2 * time.Millisecond)
		if err := s.ReleaseSession(ctx, dto.ID, sid); err != nil {
			errCh <- fmt.Errorf("ReleaseSession: %w", err)
		}
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
	if _, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{}); !errors.Is(err, service.ErrSessionReleased) {
		t.Fatalf("并发释放后应 ErrSessionReleased，实际 %v", err)
	}
}

// TestSessionStartBusyAndMissingTask 并发重复 Start 返回 ErrAlreadyRunning；
// 不存在的任务启动失败且不残留运行句柄。
func TestSessionStartBusyAndMissingTask(t *testing.T) {
	s := newMemService(t, service.Config{})
	ctx := context.Background()

	// 不存在的任务：启动失败、无运行句柄残留。
	if sid, err := s.StartScanWithSession(ctx, domain.TaskID("missing-task")); err == nil || sid != "" {
		t.Fatalf("不存在任务应失败且不返回会话: sid=%q err=%v", sid, err)
	}
	if s.RunCount() != 0 {
		t.Fatalf("启动失败不得残留运行句柄: %d", s.RunCount())
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	s2 := newMemService(t, service.Config{Rules: []*rule.Rule{blockingRule(entered, release)}})
	dto := textTask(t, s2, "SLEEP")
	sid, err := s2.StartScanWithSession(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("扫描未进入阻塞规则")
	}
	sid2, err2 := s2.StartScanWithSession(ctx, dto.ID)
	if !errors.Is(err2, service.ErrAlreadyRunning) || sid2 != "" {
		t.Fatalf("并发重复 Start 应 ErrAlreadyRunning 且不返回会话: sid=%q err=%v", sid2, err2)
	}
	unblock()
	if err := s2.Wait(ctx, dto.ID); err != nil {
		t.Fatalf("原会话任务应正常完成: %v", err)
	}
	if _, err := s2.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{}); err != nil {
		t.Fatalf("原会话应可读: %v", err)
	}
}
