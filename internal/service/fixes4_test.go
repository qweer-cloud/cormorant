package service_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/service"
)

// ---------------------------------------------------------------------------
// 公共辅助
// ---------------------------------------------------------------------------

func sha256String(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func harFixture() string {
	return `{"log":{"version":"1.2","creator":{"name":"t","version":"1"},"entries":[` +
		`{"startedDateTime":"2026-01-01T00:00:00Z","request":{"method":"GET","url":"https://example.test/a?password=HarSecretAAA111","headers":[],"queryString":[]},"response":{"status":200,"statusText":"OK","headers":[],"content":{"size":0,"mimeType":"text/plain","text":""}}},` +
		`{"startedDateTime":"2026-01-01T00:00:01Z","request":{"method":"GET","url":"https://example.test/b?password=HarSecretBBB222","headers":[],"queryString":[]},"response":{"status":200,"statusText":"OK","headers":[],"content":{"size":0,"mimeType":"text/plain","text":""}}}` +
		`]}}`
}

func sha256File(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// assertEvidenceFields 逐条核对 Evidence 的基本归属字段（不只查数量）。
// 返回 InputID → 证据条数。
func assertEvidenceFields(t *testing.T, evs []domain.EvidenceRecord, findings []service.FindingDTO, taskID domain.TaskID) map[domain.InputID]int {
	t.Helper()
	byFinding := make(map[domain.FindingID]bool, len(findings))
	for _, f := range findings {
		if f.TaskID != taskID {
			t.Errorf("Finding(%s).TaskID=%s，期望 %s", f.ID, f.TaskID, taskID)
		}
		byFinding[f.ID] = true
	}
	byInput := map[domain.InputID]int{}
	for i, ev := range evs {
		if ev.TaskID != taskID {
			t.Errorf("Evidence[%d].TaskID=%s，期望 %s", i, ev.TaskID, taskID)
		}
		if ev.InputID == "" {
			t.Errorf("Evidence[%d].InputID 为空（必须绑定真实 ScanInput.ID）", i)
		}
		if !byFinding[ev.FindingID] {
			t.Errorf("Evidence[%d].FindingID=%s 不属于本任务 Finding 集合", i, ev.FindingID)
		}
		if ev.SourceSHA256 == "" {
			t.Errorf("Evidence[%d].SourceSHA256 为空", i)
		}
		if ev.Context == "" {
			t.Errorf("Evidence[%d].Context 为空", i)
		}
		if ev.RuleID == "" {
			t.Errorf("Evidence[%d].RuleID 为空", i)
		}
		byInput[ev.InputID]++
	}
	return byInput
}

// inputByID 返回任务输入清单映射并校验 Evidence.InputID 真实存在。
func inputsByID(t *testing.T, s *service.Service, taskID domain.TaskID) map[domain.InputID]service.InputDTO {
	t.Helper()
	ins, err := s.ListInputs(context.Background(), taskID)
	if err != nil {
		t.Fatal(err)
	}
	m := make(map[domain.InputID]service.InputDTO, len(ins))
	for _, in := range ins {
		m[in.ID] = in
	}
	return m
}

// ---------------------------------------------------------------------------
// Y1：运行句柄统一终结（finishRun / cleanupRun）与 Wait 不阻塞
// ---------------------------------------------------------------------------

// Y1-a：Wait 在 StartScan 失败前已取得句柄——StartScan 启动事务失败后 Wait 必须及时返回。
func TestY1WaitReturnsOnStartFail(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "a", Text: "password=y1secret1"}}); err != nil {
			t.Fatal(err)
		}

		registered := make(chan struct{})
		release := make(chan struct{})
		s.SetPreStartTxHook(func() { close(registered); <-release })

		grabbed := make(chan struct{})
		waitRelease := make(chan struct{})
		s.SetPreWaitHook(func() { close(grabbed); <-waitRelease })

		startCtx, startCancel := context.WithCancel(ctx)
		startErrCh := make(chan error, 1)
		go func() { startErrCh <- s.StartScan(startCtx, dto.ID) }()
		<-registered // 句柄已注册

		waitErrCh := make(chan error, 1)
		go func() {
			wctx, wcancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer wcancel()
			waitErrCh <- s.Wait(wctx, dto.ID)
		}()
		<-grabbed // Wait 已取得句柄（即将进入 select 等 done）

		startCancel() // 启动事务将因 ctx 取消失败
		close(release)
		if err := <-startErrCh; err == nil {
			t.Fatal("StartScan 应失败")
		}
		close(waitRelease)

		select {
		case werr := <-waitErrCh:
			if !errors.Is(werr, context.Canceled) {
				t.Errorf("Wait 返回 %v，期望启动错误 context.Canceled", werr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Y1 缺陷: StartScan 失败且句柄回收后 Wait 永久阻塞")
		}
		if n := s.RunCount(); n != 0 {
			t.Errorf("Start 失败后 runs 残留 %d", n)
		}
		if n := s.TextPayloadCount(); n != 0 {
			t.Errorf("Start 失败后 texts 残留 %d", n)
		}
	})
}

// Y1-b：真实启动事务失败（Tasks().Save 返回错误）后 Wait 返回该错误，任务保持 Pending。
func TestY1StartTxFailWaitReturns(t *testing.T) {
	forEachFaultBackend(t, service.Config{}, func(t *testing.T, s *service.Service, fs *faultStore) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "a", Text: "password=y1txsecret"}}); err != nil {
			t.Fatal(err)
		}

		registered := make(chan struct{})
		release := make(chan struct{})
		s.SetPreStartTxHook(func() { close(registered); <-release })
		grabbed := make(chan struct{})
		waitRelease := make(chan struct{})
		s.SetPreWaitHook(func() { close(grabbed); <-waitRelease })

		fs.failStartSave.Store(true)
		startErrCh := make(chan error, 1)
		go func() { startErrCh <- s.StartScan(ctx, dto.ID) }()
		<-registered

		waitErrCh := make(chan error, 1)
		go func() {
			wctx, wcancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer wcancel()
			waitErrCh <- s.Wait(wctx, dto.ID)
		}()
		<-grabbed

		close(release)
		if err := <-startErrCh; !errors.Is(err, errInjected) {
			t.Fatalf("StartScan 错误=%v，期望 errInjected", err)
		}
		close(waitRelease)

		select {
		case werr := <-waitErrCh:
			if !errors.Is(werr, errInjected) {
				t.Errorf("Wait 错误=%v，期望 errInjected", werr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Y1 缺陷: 启动事务失败后 Wait 未返回")
		}
		if n := s.RunCount(); n != 0 {
			t.Errorf("runs 残留 %d", n)
		}
		if n := s.TextPayloadCount(); n != 0 {
			t.Errorf("texts 残留 %d", n)
		}
		d, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if d.Status != domain.TaskStatusPending {
			t.Errorf("启动事务失败后状态=%s，期望 Pending（未改变）", d.Status)
		}
		// B09：任务仍 Pending，Wait 不得谎报成功。
		if err := s.Wait(ctx, dto.ID); !errors.Is(err, service.ErrTaskNotFinished) {
			t.Errorf("清理后 Wait=%v，期望 ErrTaskNotFinished", err)
		}
	})
}

// Y1-c：StartScan 与 Cancel 并发时，已持有句柄的 Wait 及时返回，终态唯一为 Cancelled，零残留。
func TestY1StartCancelRaceWaitReturns(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "a", Text: "password=y1race"}}); err != nil {
			t.Fatal(err)
		}

		registered := make(chan struct{})
		release := make(chan struct{})
		s.SetPreStartTxHook(func() { close(registered); <-release })
		grabbed := make(chan struct{})
		waitRelease := make(chan struct{})
		s.SetPreWaitHook(func() { close(grabbed); <-waitRelease })

		startErrCh := make(chan error, 1)
		go func() { startErrCh <- s.StartScan(ctx, dto.ID) }()
		<-registered

		waitErrCh := make(chan error, 1)
		go func() {
			wctx, wcancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer wcancel()
			waitErrCh <- s.Wait(wctx, dto.ID)
		}()
		<-grabbed

		if err := s.Cancel(ctx, dto.ID, "y1 cancel race"); err != nil {
			t.Fatalf("Cancel: %v", err)
		}
		close(release)
		startErr := <-startErrCh
		if !errors.Is(startErr, domain.ErrInvalidTransition) {
			t.Fatalf("StartScan 错误=%v，期望 ErrInvalidTransition", startErr)
		}
		close(waitRelease)

		select {
		case werr := <-waitErrCh:
			if !errors.Is(werr, domain.ErrInvalidTransition) {
				t.Errorf("Wait 错误=%v，期望启动错误 ErrInvalidTransition", werr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Y1 缺陷: Start×Cancel 竞争下 Wait 未返回")
		}
		if n := s.RunCount(); n != 0 {
			t.Errorf("runs 残留 %d", n)
		}
		if n := s.TextPayloadCount(); n != 0 {
			t.Errorf("texts 残留 %d", n)
		}
		d, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if d.Status != domain.TaskStatusCancelled || d.FailReason != "y1 cancel race" {
			t.Errorf("终态=%s(%q)，期望 Cancelled(y1 cancel race)", d.Status, d.FailReason)
		}
	})
}

// Y1-d：finishRun / cleanupRun 重复调用幂等；done 单次关闭；错误先写入后关闭。
func TestY1FinishCleanupIdempotent(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "a", Text: "password=y1idem"}}); err != nil {
			t.Fatal(err)
		}

		registered := make(chan struct{})
		release := make(chan struct{})
		s.SetPreStartTxHook(func() { close(registered); <-release })
		grabbed := make(chan struct{})
		waitRelease := make(chan struct{})
		s.SetPreWaitHook(func() { close(grabbed); <-waitRelease })

		startCtx, startCancel := context.WithCancel(ctx)
		startCancel()
		startErrCh := make(chan error, 1)
		go func() { startErrCh <- s.StartScan(startCtx, dto.ID) }()
		<-registered

		waitErrCh := make(chan error, 1)
		go func() {
			wctx, wcancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer wcancel()
			waitErrCh <- s.Wait(wctx, dto.ID)
		}()
		<-grabbed
		close(waitRelease)

		if exists, closed := s.RunHandleDoneForTest(dto.ID); !exists || closed {
			t.Errorf("终结前句柄应存在且 done 未关闭: exists=%v closed=%v", exists, closed)
		}
		// 重复 finishRun（sync.Once → done 仅关闭一次、无 panic）+ 重复 cleanupRun。
		if !s.FinishRunForTest(dto.ID, errInjected) {
			t.Fatal("应找到已注册句柄")
		}
		if exists, closed := s.RunHandleDoneForTest(dto.ID); !exists || !closed {
			t.Errorf("finishRun 后句柄应存在且 done 已关闭: exists=%v closed=%v", exists, closed)
		}
		if !s.CleanupRunForTest(dto.ID) {
			t.Fatal("应找到已注册句柄")
		}

		select {
		case werr := <-waitErrCh:
			if !errors.Is(werr, errInjected) {
				t.Errorf("Wait 错误=%v，期望 finishRun 写入的 errInjected", werr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("finishRun 后 Wait 未返回")
		}

		// 放行 StartScan：其失败路径再次 cleanupRun + finishRun（已终结，安全幂等）。
		close(release)
		if err := <-startErrCh; err == nil {
			t.Fatal("StartScan 应失败")
		}
		if n := s.RunCount(); n != 0 {
			t.Errorf("runs 残留 %d", n)
		}
		if n := s.TextPayloadCount(); n != 0 {
			t.Errorf("texts 残留 %d", n)
		}
		// 句柄已摘除，再次终结为无害空操作。
		if s.FinishRunForTest(dto.ID, errInjected) {
			t.Error("句柄应已摘除")
		}
		if s.CleanupRunForTest(dto.ID) {
			t.Error("句柄应已摘除")
		}
	})
}

// Y1-e：Worker 三条终止路径（正常完成 / 失败 / 取消）均经统一终结并回收资源。
func TestY1WorkerTerminationPaths(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()

		// 正常完成
		d1 := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		if _, err := s.AddInputs(ctx, d1.ID, []service.InputSpec{{Path: "a", Text: "password=y1normal"}}); err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, d1.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, d1.ID)
		if n := s.RunCount(); n != 0 {
			t.Errorf("正常完成后 runs=%d", n)
		}
		if n := s.TextPayloadCount(); n != 0 {
			t.Errorf("正常完成后 texts=%d", n)
		}

		// 失败（不存在的文件）
		d2 := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeFile, InputPath: filepathMissing(t)})
		if err := s.StartScan(ctx, d2.ID); err != nil {
			t.Fatal(err)
		}
		if err := s.Wait(ctx, d2.ID); err == nil {
			t.Error("失败任务 Wait 应返回错误")
		}
		if n := s.RunCount(); n != 0 {
			t.Errorf("失败后 runs=%d", n)
		}
		if n := s.TextPayloadCount(); n != 0 {
			t.Errorf("失败后 texts=%d", n)
		}

		// 取消（同步屏障确保处于 load 阶段）
		entered := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		s.SetPreLoadHook(func() {
			once.Do(func() {
				close(entered)
				<-release
			})
		})
		d3 := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		if _, err := s.AddInputs(ctx, d3.ID, []service.InputSpec{{Path: "a", Text: "password=y1cancel"}}); err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, d3.ID); err != nil {
			t.Fatal(err)
		}
		<-entered
		if err := s.Cancel(ctx, d3.ID, "y1 cancel worker"); err != nil {
			t.Fatalf("Cancel: %v", err)
		}
		close(release)

		waitDoneCtx, doneCancel := context.WithTimeout(ctx, 3*time.Second)
		defer doneCancel()
		wch := make(chan error, 1)
		go func() { wch <- s.Wait(waitDoneCtx, d3.ID) }()
		select {
		case err := <-wch:
			if errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("取消后 Wait 超时")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("取消后 Wait 未返回")
		}
		if n := s.RunCount(); n != 0 {
			t.Errorf("取消后 runs=%d", n)
		}
		if n := s.TextPayloadCount(); n != 0 {
			t.Errorf("取消后 texts=%d", n)
		}
		detail, err := s.GetTask(ctx, d3.ID)
		if err != nil {
			t.Fatal(err)
		}
		if detail.Status != domain.TaskStatusCancelled || detail.FailReason != "y1 cancel worker" {
			t.Errorf("取消终态=%s(%q)", detail.Status, detail.FailReason)
		}
		s.SetPreLoadHook(nil)
	})
}

// Y1-f：多任务并行时，任务 A 启动失败清理不得影响运行中任务 B 的资源。
func TestY1ParallelTaskCleanupIsolation(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()

		entered := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		s.SetPreLoadHook(func() {
			once.Do(func() {
				close(entered)
				<-release
			})
		})

		// 任务 B：正常启动并停在 load 阶段（运行中持有 runs/texts）。
		dB := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		if _, err := s.AddInputs(ctx, dB.ID, []service.InputSpec{{Path: "b", Text: "password=y1taskB"}}); err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, dB.ID); err != nil {
			t.Fatal(err)
		}
		<-entered

		// 任务 A：启动失败（ctx 已取消）→ cleanupRun 清理 A 自己。
		dA := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		if _, err := s.AddInputs(ctx, dA.ID, []service.InputSpec{{Path: "a", Text: "password=y1taskA"}}); err != nil {
			t.Fatal(err)
		}
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		if err := s.StartScan(cctx, dA.ID); err == nil {
			t.Fatal("A 的 StartScan 应失败")
		}

		if n := s.RunCount(); n != 1 {
			t.Errorf("A 清理后 runs=%d，期望仍为 1（B 的运行句柄）", n)
		}
		if n := s.TextPayloadCount(); n != 1 {
			t.Errorf("A 清理后 texts=%d，期望仍为 1（B 的文本载荷）", n)
		}

		close(release)
		waitDone(t, s, dB.ID)
		if n := s.RunCount(); n != 0 {
			t.Errorf("B 结束后 runs=%d", n)
		}
		if n := s.TextPayloadCount(); n != 0 {
			t.Errorf("B 结束后 texts=%d", n)
		}
		detail, err := s.GetTask(ctx, dB.ID)
		if err != nil {
			t.Fatal(err)
		}
		if detail.Status != domain.TaskStatusCompleted {
			t.Errorf("B 状态=%s(%s)，期望 Completed", detail.Status, detail.FailReason)
		}
		s.SetPreLoadHook(nil)
	})
}

// ---------------------------------------------------------------------------
// Y2-a：文件输入 Evidence 归属 = ScanInput.ID（含同 Path 多输入 / 多 Chunk / 混合）
// ---------------------------------------------------------------------------

// Y2-a-1：两个不同 InputID、相同 Path、相同文件内容 → 1 Finding + 2 Evidence，各自归属真实输入。
func TestY2FileSamePathSameContentAttribution(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		const content = "filemarker password=FileDupSecretAAA\n"
		path := writeTempFile(t, "dupfile.txt", content)
		actual := sha256File(t, path)

		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeFile, InputPath: path})
		ins, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: path, SHA256: actual, ChunkKind: domain.ChunkFile},
			{Path: path, SHA256: actual, ChunkKind: domain.ChunkFile},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(ins) != 2 || ins[0].ID == ins[1].ID {
			t.Fatalf("inputs=%d，期望两条独立输入", len(ins))
		}

		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)

		findings, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != 1 {
			t.Fatalf("findings=%d，期望 1（同内容聚合）", len(findings))
		}
		evs, err := s.ListEvidenceForTest(dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) != 2 {
			t.Fatalf("evidence=%d，期望 2（每个输入各一条）", len(evs))
		}
		byInput := assertEvidenceFields(t, evs, findings, dto.ID)
		if byInput[ins[0].ID] != 1 || byInput[ins[1].ID] != 1 {
			t.Errorf("Y2-a 违规: 归属 A=%d B=%d，期望各 1（全量 %v）", byInput[ins[0].ID], byInput[ins[1].ID], byInput)
		}
		for _, ev := range evs {
			if ev.SourceSHA256 != actual {
				t.Errorf("Evidence(%s).SourceSHA256=%s，期望实际文件哈希 %s", ev.InputID, ev.SourceSHA256, actual)
			}
			if !strings.Contains(ev.Context, "filemarker") {
				t.Errorf("Evidence(%s).Context=%q 未体现来源内容", ev.InputID, ev.Context)
			}
		}
		inputs := inputsByID(t, s, dto.ID)
		for _, ev := range evs {
			if _, ok := inputs[ev.InputID]; !ok {
				t.Errorf("Evidence.InputID=%s 对应的 ScanInput 不存在", ev.InputID)
			}
		}
		if len(inputs) != 2 {
			t.Errorf("ScanInput 清单=%d，期望 2", len(inputs))
		}
		if findings[0].ExposureContext != domain.ExposureConfig {
			t.Errorf("ExposureContext=%q，期望 %q（展示路径存在）", findings[0].ExposureContext, domain.ExposureConfig)
		}
		d, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if d.Progress.TotalInputs != 2 || d.Progress.Processed != 2 {
			t.Errorf("进度 Total=%d Processed=%d，期望 2/2", d.Progress.TotalInputs, d.Progress.Processed)
		}
	})
}

// Y2-a-2：两个不同 InputID、相同 Path、不同(hash)内容声明 → 各自归属；SourceSHA256
// 仍为实际内容哈希（Y2-b：不信任清单声明值）。
func TestY2FileSamePathDifferentDeclaredContent(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		const content = "declaredmarker password=DeclaredMismatchSecretBBB\n"
		path := writeTempFile(t, "declared.txt", content)
		actual := sha256File(t, path)
		declaredA := sha256String("declared content A")
		declaredB := sha256String("declared content B")
		if declaredA == actual || declaredB == actual || declaredA == declaredB {
			t.Fatal("测试构造错误：声明哈希应与实际哈希不同")
		}

		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeFile, InputPath: path})
		ins, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: path, SHA256: declaredA, ChunkKind: domain.ChunkFile},
			{Path: path, SHA256: declaredB, ChunkKind: domain.ChunkFile},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)

		findings, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != 1 {
			t.Fatalf("findings=%d，期望 1", len(findings))
		}
		evs, err := s.ListEvidenceForTest(dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) != 2 {
			t.Fatalf("evidence=%d，期望 2", len(evs))
		}
		byInput := assertEvidenceFields(t, evs, findings, dto.ID)
		if byInput[ins[0].ID] != 1 || byInput[ins[1].ID] != 1 {
			t.Errorf("归属 A=%d B=%d，期望各 1", byInput[ins[0].ID], byInput[ins[1].ID])
		}
		for _, ev := range evs {
			if ev.SourceSHA256 == declaredA || ev.SourceSHA256 == declaredB {
				t.Errorf("Y2-b 违规: Evidence SourceSHA256 使用了清单声明值 %s", ev.SourceSHA256)
			}
			if ev.SourceSHA256 != actual {
				t.Errorf("Evidence SourceSHA256=%s，期望实际内容哈希 %s", ev.SourceSHA256, actual)
			}
			if !strings.Contains(ev.Context, "declaredmarker") {
				t.Errorf("Context=%q 未体现实际来源内容", ev.Context)
			}
		}
	})
}

// Y2-a-3：一个文件输入产生多个 Chunk（HAR）→ 所有 Evidence 保持同一 InputID 与输入级哈希。
func TestY2FileMultiChunkHAR(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		harPath := writeTempFile(t, "traffic.har", harFixture())
		actual := sha256File(t, harPath)

		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeHAR, InputPath: harPath})
		ins, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: harPath, SHA256: sha256String("wrong declared hash"), ChunkKind: domain.ChunkHAREntry},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)

		findings, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != 4 {
			t.Fatalf("findings=%d，期望 4（两条 entry 的两个秘密值 + 两个 request.url 端点）", len(findings))
		}
		evs, err := s.ListEvidenceForTest(dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) != 4 {
			t.Fatalf("evidence=%d，期望 4", len(evs))
		}
		byInput := assertEvidenceFields(t, evs, findings, dto.ID)
		if byInput[ins[0].ID] != 4 {
			t.Errorf("多 Chunk 输入归属 %v，期望全部归入 %s（4 条）", byInput, ins[0].ID)
		}
		entryIdx := map[int]bool{}
		urls := map[string]bool{}
		for _, ev := range evs {
			if ev.SourceSHA256 != actual {
				t.Errorf("Evidence SourceSHA256=%s，期望 HAR 文件实际哈希 %s", ev.SourceSHA256, actual)
			}
			if ev.Part != domain.PartReqURL {
				t.Errorf("Evidence Part=%q，期望 %q", ev.Part, domain.PartReqURL)
			}
			urls[ev.Context] = true
			if ev.EntryIndex == nil {
				t.Error("HAR Evidence 应有 EntryIndex")
			} else {
				entryIdx[*ev.EntryIndex] = true
			}
		}
		hasA, hasB := false, false
		for ctx := range urls {
			if strings.Contains(ctx, "example.test/a") {
				hasA = true
			}
			if strings.Contains(ctx, "example.test/b") {
				hasB = true
			}
		}
		if !hasA || !hasB {
			t.Errorf("HAR Context=%v，期望分别含 entries[0]/[1] 来源内容", urls)
		}
		if !entryIdx[0] || !entryIdx[1] {
			t.Errorf("HAR EntryIndex=%v，期望 0 和 1", entryIdx)
		}
		d, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if d.Progress.TotalInputs != 1 || d.Progress.Processed != 1 {
			t.Errorf("进度 Total=%d Processed=%d，期望 1/1（一个文件输入）", d.Progress.TotalInputs, d.Progress.Processed)
		}
	})
}

// Y2-a-4：目录多个文件输入混合扫描——每个文件独立 ScanInput，证据归属与哈希各自正确。
func TestY2DirectoryMultipleFilesAttribution(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dir := t.TempDir()
		pA := filepath.Join(dir, "a.txt")
		pB := filepath.Join(dir, "b.txt")
		if err := os.WriteFile(pA, []byte("dirAmarker password=DirSecretAAA111\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pB, []byte("dirBmarker password=DirSecretBBB222\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		shaA := sha256File(t, pA)
		shaB := sha256File(t, pB)

		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeDirectory, InputPath: dir})
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)

		findings, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != 2 {
			t.Fatalf("findings=%d，期望 2", len(findings))
		}
		evs, err := s.ListEvidenceForTest(dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) != 2 {
			t.Fatalf("evidence=%d，期望 2", len(evs))
		}
		byInput := assertEvidenceFields(t, evs, findings, dto.ID)
		inputs := inputsByID(t, s, dto.ID)
		if len(inputs) != 2 {
			t.Fatalf("ScanInput=%d，期望 2", len(inputs))
		}
		sawA, sawB := false, false
		for _, ev := range evs {
			in, ok := inputs[ev.InputID]
			if !ok {
				t.Fatalf("Evidence.InputID=%s 不存在", ev.InputID)
			}
			if byInput[ev.InputID] != 1 {
				t.Errorf("输入 %s 归属 %d 条，期望 1", ev.InputID, byInput[ev.InputID])
			}
			switch in.Path {
			case pA:
				sawA = true
				if ev.SourceSHA256 != shaA {
					t.Errorf("A Evidence SourceSHA256=%s，期望 %s", ev.SourceSHA256, shaA)
				}
				if !strings.Contains(ev.Context, "dirAmarker") {
					t.Errorf("A Evidence Context=%q 未含 dirAmarker", ev.Context)
				}
			case pB:
				sawB = true
				if ev.SourceSHA256 != shaB {
					t.Errorf("B Evidence SourceSHA256=%s，期望 %s", ev.SourceSHA256, shaB)
				}
				if !strings.Contains(ev.Context, "dirBmarker") {
					t.Errorf("B Evidence Context=%q 未含 dirBmarker", ev.Context)
				}
			default:
				t.Errorf("意外输入路径 %q", in.Path)
			}
			if in.SHA256 != ev.SourceSHA256 {
				t.Errorf("ScanInput.SHA256=%s 与 Evidence.SourceSHA256=%s 不一致（自动输入应存实算哈希）", in.SHA256, ev.SourceSHA256)
			}
		}
		if !sawA || !sawB {
			t.Errorf("目录双文件归属缺失: A=%v B=%v", sawA, sawB)
		}
	})
}

// Y2-a-5：文件与文本输入混合扫描（文件任务 + AddInputs 文本载荷）——身份与内容各自正确。
func TestY2FileMixedWithTextInputs(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		const fileContent = "filemixmarker password=FileMixSecret111\n"
		const textContent = "textmixmarker password=TextMixSecret222\n"
		path := writeTempFile(t, "mixfile.txt", fileContent)
		fileSHA := sha256File(t, path)
		textSHA := sha256String(textContent)

		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeFile, InputPath: path})
		textIns, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: "text-mix-label", Text: textContent},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(textIns) != 1 {
			t.Fatalf("text inputs=%d", len(textIns))
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)

		findings, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != 2 {
			t.Fatalf("findings=%d，期望 2（文件+文本各一条）", len(findings))
		}
		evs, err := s.ListEvidenceForTest(dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) != 2 {
			t.Fatalf("evidence=%d，期望 2", len(evs))
		}
		assertEvidenceFields(t, evs, findings, dto.ID)
		inputs := inputsByID(t, s, dto.ID)
		if len(inputs) != 2 {
			t.Fatalf("ScanInput=%d，期望 2", len(inputs))
		}
		sawFile, sawText := false, false
		for _, ev := range evs {
			in, ok := inputs[ev.InputID]
			if !ok {
				t.Fatalf("Evidence.InputID=%s 不存在", ev.InputID)
			}
			if in.ID == textIns[0].ID {
				sawText = true
				if ev.SourceSHA256 != textSHA {
					t.Errorf("文本 Evidence SourceSHA256=%s，期望 %s", ev.SourceSHA256, textSHA)
				}
				if !strings.Contains(ev.Context, "textmixmarker") {
					t.Errorf("文本 Evidence Context=%q 未含 textmixmarker", ev.Context)
				}
			} else {
				sawFile = true
				if in.Path != path {
					t.Errorf("文件输入路径=%q，期望 %q", in.Path, path)
				}
				if ev.SourceSHA256 != fileSHA {
					t.Errorf("文件 Evidence SourceSHA256=%s，期望 %s", ev.SourceSHA256, fileSHA)
				}
				if !strings.Contains(ev.Context, "filemixmarker") {
					t.Errorf("文件 Evidence Context=%q 未含 filemixmarker", ev.Context)
				}
			}
		}
		if !sawFile || !sawText {
			t.Errorf("混合扫描归属缺失: file=%v text=%v", sawFile, sawText)
		}
	})
}

// Y2-a-6：输入顺序变化后 Evidence 归属仍正确（文本同 Path 异内容，正序/反序两任务）。
func TestY2InputOrderIndependence(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		specA := service.InputSpec{Path: "same", Text: "orderAmarker password=OrderSecretAAA111\n"}
		specB := service.InputSpec{Path: "same", Text: "orderBmarker password=OrderSecretBBB222\n"}
		shaA := sha256String(specA.Text)
		shaB := sha256String(specB.Text)

		run := func(order []service.InputSpec) {
			dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
			ins, err := s.AddInputs(ctx, dto.ID, order)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.StartScan(ctx, dto.ID); err != nil {
				t.Fatal(err)
			}
			waitDone(t, s, dto.ID)
			findings, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
			if err != nil {
				t.Fatal(err)
			}
			evs, err := s.ListEvidenceForTest(dto.ID)
			if err != nil {
				t.Fatal(err)
			}
			if len(evs) != 2 {
				t.Fatalf("evidence=%d，期望 2", len(evs))
			}
			byInput := assertEvidenceFields(t, evs, findings, dto.ID)
			// 每个输入的 SHA 与其内容一一对应；Evidence 的 InputID + SourceSHA256 + Context 必须自洽。
			inputSHA := map[domain.InputID]string{}
			for _, in := range ins {
				inputSHA[in.ID] = in.SHA256
			}
			for _, ev := range evs {
				if byInput[ev.InputID] != 1 {
					t.Errorf("输入 %s 归属 %d 条，期望 1", ev.InputID, byInput[ev.InputID])
				}
				want := inputSHA[ev.InputID]
				if ev.SourceSHA256 != want {
					t.Errorf("Evidence(Input=%s) SourceSHA256=%s，但该输入的 SHA256=%s", ev.InputID, ev.SourceSHA256, want)
				}
				marker := ""
				switch want {
				case shaA:
					marker = "orderAmarker"
				case shaB:
					marker = "orderBmarker"
				default:
					t.Fatalf("未知输入哈希 %s", want)
				}
				if !strings.Contains(ev.Context, marker) {
					t.Errorf("顺序无关性破坏: InputID=%s 内容标记应为 %s，实际 Context=%q", ev.InputID, marker, ev.Context)
				}
			}
		}
		run([]service.InputSpec{specA, specB})
		run([]service.InputSpec{specB, specA})
	})
}

// Y2-a-7：相同 Path、相同内容、不同 ID（文本任务）→ 不丢失任一输入身份。
func TestY2TextSamePathSameContentDifferentIDs(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		const content = "samecontentmarker password=SameContentSameIDSecret\n"
		wantSHA := sha256String(content)
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		ins, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: "same.txt", Text: content},
			{Path: "same.txt", Text: content},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(ins) != 2 || ins[0].ID == ins[1].ID {
			t.Fatalf("inputs=%d，期望两条独立 InputID", len(ins))
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)

		findings, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != 1 {
			t.Fatalf("findings=%d，期望 1", len(findings))
		}
		evs, err := s.ListEvidenceForTest(dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) != 2 {
			t.Fatalf("evidence=%d，期望 2", len(evs))
		}
		byInput := assertEvidenceFields(t, evs, findings, dto.ID)
		if byInput[ins[0].ID] != 1 || byInput[ins[1].ID] != 1 {
			t.Errorf("归属 A=%d B=%d，期望各 1", byInput[ins[0].ID], byInput[ins[1].ID])
		}
		for _, ev := range evs {
			if ev.SourceSHA256 != wantSHA {
				t.Errorf("同内容不同输入哈希应相同: got %s want %s", ev.SourceSHA256, wantSHA)
			}
			if !strings.Contains(ev.Context, "samecontentmarker") {
				t.Errorf("Context=%q 未含标记", ev.Context)
			}
		}
	})
}

// ---------------------------------------------------------------------------
// Y2-b：SourceSHA256 来自实际扫描内容
// ---------------------------------------------------------------------------

// Y2-b-1：实际内容哈希与标准 SHA-256 一致（文件 + 文本语义明确）。
func TestY2bSourceHashIsActualContent(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		// 文件
		const fileContent = "hashfilemarker password=HashActualFileSecret\n"
		path := writeTempFile(t, "hash.txt", fileContent)
		wantFileSHA := sha256String(fileContent)
		if got := sha256File(t, path); got != wantFileSHA {
			t.Fatalf("测试构造错误: %s != %s", got, wantFileSHA)
		}
		dFile := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeFile, InputPath: path})
		// 声明一个错误哈希，验证不影响实际 SourceSHA256。
		if _, err := s.AddInputs(ctx, dFile.ID, []service.InputSpec{
			{Path: path, SHA256: sha256String("bogus"), ChunkKind: domain.ChunkFile},
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, dFile.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dFile.ID)
		evs, err := s.ListEvidenceForTest(dFile.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) != 1 {
			t.Fatalf("文件 evidence=%d，期望 1", len(evs))
		}
		if evs[0].SourceSHA256 != wantFileSHA {
			t.Errorf("文件 SourceSHA256=%s，期望实际内容哈希 %s", evs[0].SourceSHA256, wantFileSHA)
		}

		// 文本
		const textContent = "hashtextmarker password=HashActualTextSecret\n"
		wantTextSHA := sha256String(textContent)
		dText := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		if _, err := s.AddInputs(ctx, dText.ID, []service.InputSpec{{Path: "t", Text: textContent}}); err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, dText.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dText.ID)
		evsT, err := s.ListEvidenceForTest(dText.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(evsT) != 1 {
			t.Fatalf("文本 evidence=%d，期望 1", len(evsT))
		}
		if evsT[0].SourceSHA256 != wantTextSHA {
			t.Errorf("文本 SourceSHA256=%s，期望实际文本字节哈希 %s", evsT[0].SourceSHA256, wantTextSHA)
		}
	})
}
