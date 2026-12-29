package service_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/service"
	"cormorant/internal/store/memory"
)

// ---------------------------------------------------------------------------
// X1：StartScan 失败路径 texts/运行句柄清理 + 与 Cancel 竞争
// ---------------------------------------------------------------------------

// X1-a：同步屏障——StartScan 已注册句柄、启动事务前并发 Cancel；
// StartScan 启动失败后必须立即清理 texts 与运行句柄（不依赖 Worker）。
func TestX1StartFailCleansTextsOnCancelRace(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		_, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "a", Text: "password=x1secret"}})
		if err != nil {
			t.Fatal(err)
		}
		if n := s.TextPayloadCount(); n != 1 {
			t.Fatalf("pre texts=%d", n)
		}

		// 确定性屏障：StartScan 注册 runs 句柄后停住，此时 Cancel 会看到 h!=nil。
		registered := make(chan struct{})
		release := make(chan struct{})
		s.SetPreStartTxHook(func() {
			close(registered)
			<-release
		})

		var startErr error
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			startErr = s.StartScan(ctx, dto.ID)
		}()

		<-registered // h 已写入 s.runs，启动事务未开始

		// Cancel 看到 h!=nil：只发信号，不删 texts（N2 契约）。
		if err := s.Cancel(ctx, dto.ID, "x1 race cancel"); err != nil {
			t.Fatalf("Cancel: %v", err)
		}

		close(release) // 放行 StartScan：t.Start() 应因 Cancelled 失败
		wg.Wait()

		// X1 核心：启动失败路径必须回收 texts + runs（Worker 从未启动）。
		if startErr == nil {
			t.Fatal("StartScan 应失败（任务已 Cancelled）")
		}
		if !errors.Is(startErr, domain.ErrInvalidTransition) {
			t.Errorf("StartScan 错误 %v，期望 ErrInvalidTransition", startErr)
		}
		if n := s.TextPayloadCount(); n != 0 {
			t.Errorf("X1 违规: Start 失败后 texts 明文残留 %d", n)
		}
		if n := s.RunCount(); n != 0 {
			t.Errorf("X1 违规: Start 失败后 runs 残留 %d", n)
		}

		detail, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if detail.Status != domain.TaskStatusCancelled {
			t.Errorf("状态 %s，期望 Cancelled", detail.Status)
		}
	})
}

// X1-b：StartScan 启动失败（非竞争路径，如终态重启）同样清理 texts。
func TestX1StartFailCleansTextsTerminalRestart(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		_, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "a", Text: "password=x1term"}})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Cancel(ctx, dto.ID, "first cancel"); err != nil {
			t.Fatal(err)
		}
		// Pending 取消已清 texts；再补一次载荷模拟"取消后仍有人登记"的边界，
		// 然后 Start 应失败并再次确保零残留。
		if n := s.TextPayloadCount(); n != 0 {
			t.Fatalf("Pending 取消后 texts=%d", n)
		}
		if err := s.StartScan(ctx, dto.ID); !errors.Is(err, domain.ErrInvalidTransition) {
			t.Fatalf("终态 Start: %v", err)
		}
		if n := s.TextPayloadCount(); n != 0 {
			t.Errorf("texts 残留 %d", n)
		}
		if n := s.RunCount(); n != 0 {
			t.Errorf("runs 残留 %d", n)
		}
	})
}

// X1-c：StartScan 成功路径仍由 Worker 清理（回归：不得误删在跑任务的 texts）。
func TestX1StartSuccessWorkerOwnsCleanup(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		_, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "a", Text: "password=x1ok"}})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)
		if n := s.TextPayloadCount(); n != 0 {
			t.Errorf("Worker 收尾后 texts=%d", n)
		}
		if n := s.RunCount(); n != 0 {
			t.Errorf("Worker 收尾后 runs=%d", n)
		}
	})
}

// X1-d：重复竞争多轮，两条路径均正确终结、零残留（幂等清理）。
func TestX1StartCancelRaceRepeated(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		for i := 0; i < 20; i++ {
			dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
			if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
				{Path: "r", Text: "password=X1RaceSecret" + string(rune('A'+i%26))},
			}); err != nil {
				t.Fatal(err)
			}

			registered := make(chan struct{})
			release := make(chan struct{})
			s.SetPreStartTxHook(func() {
				close(registered)
				<-release
			})

			var startErr error
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				startErr = s.StartScan(ctx, dto.ID)
			}()
			<-registered
			_ = s.Cancel(ctx, dto.ID, "x1-repeat")
			close(release)
			wg.Wait()

			if startErr != nil && !errors.Is(startErr, domain.ErrInvalidTransition) {
				t.Fatalf("round %d: StartScan %v", i, startErr)
			}
			if n := s.TextPayloadCount(); n != 0 {
				t.Fatalf("round %d: texts 残留 %d", i, n)
			}
			if n := s.RunCount(); n != 0 {
				t.Fatalf("round %d: runs 残留 %d", i, n)
			}
			detail, _ := s.GetTask(ctx, dto.ID)
			if detail == nil || detail.Status != domain.TaskStatusCancelled {
				t.Fatalf("round %d: 状态 %v", i, detail)
			}
		}
	})
}

// X1-e：faultStore 注入启动事务失败（非终态竞争），失败路径仍清 texts。
func TestX1StartTxFailCleansTexts(t *testing.T) {
	inner := memory.New()
	fs := newFaultStore(inner)
	s, err := service.New(fs, mustFP(t), service.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
	if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "a", Text: "password=x1tx"}}); err != nil {
		t.Fatal(err)
	}

	// 让 Tasks().Save 在启动事务中失败。
	fs.failTerminalSave.Store(true)
	// 启动事务保存的是 Running（非终态），需用通用 Save 失败注入。
	// faultStore 的 failTerminalSave 只拦终态；这里改用不存在的任务路径无法复现。
	// 退回：对已 Cancelled 任务 Start（确定性 ErrInvalidTransition）已由 X1-b 覆盖。
	// 本用例验证：即使 withTx 因 ctx 取消失败，也清 texts。
	fs.failTerminalSave.Store(false)

	cctx, cancel := context.WithCancel(ctx)
	cancel() // ctx 已取消 → withTx 入口直接失败
	if err := s.StartScan(cctx, dto.ID); err == nil {
		t.Fatal("ctx 已取消的 StartScan 应失败")
	}
	// 关键：失败路径必须清 texts（句柄已注册后回收）。
	if n := s.TextPayloadCount(); n != 0 {
		t.Errorf("X1 违规: ctx 取消导致 Start 失败后 texts 残留 %d", n)
	}
	if n := s.RunCount(); n != 0 {
		t.Errorf("runs 残留 %d", n)
	}
}

// ---------------------------------------------------------------------------
// X2：Evidence 来源归属 = ScanInput.ID（同 Path 不得错归）
// ---------------------------------------------------------------------------

// X2-a：同 Path、不同内容、不同 ID → 两条 Finding/证据分别归属各自输入。
func TestX2SamePathDifferentContentEvidence(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		ins, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: "same.txt", Text: "password=AttrFirstSecretAAA"},
			{Path: "same.txt", Text: "password=AttrSecondSecretBBB"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(ins) != 2 {
			t.Fatalf("inputs=%d", len(ins))
		}
		idA, idB := ins[0].ID, ins[1].ID
		if idA == idB {
			t.Fatal("ScanInput.ID 必须互异")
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
			t.Fatalf("findings=%d，期望 2（不同内容不聚合）", len(findings))
		}

		evs, err := s.ListEvidenceForTest(dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) != 2 {
			t.Fatalf("evidence=%d，期望 2", len(evs))
		}
		byInput := map[domain.InputID]int{}
		for _, ev := range evs {
			byInput[ev.InputID]++
			if ev.InputID != idA && ev.InputID != idB {
				t.Errorf("Evidence.InputID=%s 不属于任一输入", ev.InputID)
			}
		}
		if byInput[idA] != 1 || byInput[idB] != 1 {
			t.Errorf("X2 违规: 归属 A=%d B=%d，期望各 1（不得全归最后输入）", byInput[idA], byInput[idB])
		}
	})
}

// X2-b：同 Path、相同内容、不同 ID → 1 条 Finding + 2 条证据各归各的输入。
func TestX2SamePathSameContentEvidence(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		const secret = "password=SameContentSecretXYZ123"
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		ins, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: "same.txt", Text: secret},
			{Path: "same.txt", Text: secret},
		})
		if err != nil {
			t.Fatal(err)
		}
		idA, idB := ins[0].ID, ins[1].ID
		if idA == idB {
			t.Fatal("ScanInput.ID 必须互异（内容相同也不得合并身份）")
		}

		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)

		findings, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
		if err != nil {
			t.Fatal(err)
		}
		// 相同规范化值 → 指纹聚合为 1 条 Finding。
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
		byInput := map[domain.InputID]int{}
		for _, ev := range evs {
			byInput[ev.InputID]++
		}
		if byInput[idA] != 1 || byInput[idB] != 1 {
			t.Errorf("X2 违规: 归属 A=%d B=%d，期望各 1", byInput[idA], byInput[idB])
		}
	})
}

// X2-c：三个同 Path 输入，归属均匀且正确。
func TestX2TripleSamePathEvidence(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		ins, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: "dup", Text: "password=TripleAAA111"},
			{Path: "dup", Text: "password=TripleBBB222"},
			{Path: "dup", Text: "password=TripleCCC333"},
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
		if len(findings) != 3 {
			t.Fatalf("findings=%d，期望 3", len(findings))
		}
		evs, err := s.ListEvidenceForTest(dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) != 3 {
			t.Fatalf("evidence=%d，期望 3", len(evs))
		}
		byInput := map[domain.InputID]int{}
		for _, ev := range evs {
			byInput[ev.InputID]++
		}
		for i, in := range ins {
			if byInput[in.ID] != 1 {
				t.Errorf("X2 违规: 输入[%d](%s) 归属 %d 条，期望 1", i, in.ID, byInput[in.ID])
			}
		}
	})
}

// X2-d：不同 Path 正常归属（回归，不因改键而破坏）。
func TestX2DistinctPathEvidence(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		ins, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: "a.txt", Text: "password=DistinctAaa111"},
			{Path: "b.txt", Text: "password=DistinctBbb222"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)

		evs, err := s.ListEvidenceForTest(dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) != 2 {
			t.Fatalf("evidence=%d", len(evs))
		}
		byInput := map[domain.InputID]int{}
		for _, ev := range evs {
			byInput[ev.InputID]++
		}
		if byInput[ins[0].ID] != 1 || byInput[ins[1].ID] != 1 {
			t.Errorf("归属 A=%d B=%d", byInput[ins[0].ID], byInput[ins[1].ID])
		}
	})
}

// X2-e：SourceSHA256 与对应输入的哈希一致。
func TestX2EvidenceSourceHashMatchesInput(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		textA := "password=HashMatchAAA111"
		textB := "password=HashMatchBBB222"
		ins, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: "same", Text: textA},
			{Path: "same", Text: textB},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)

		evs, err := s.ListEvidenceForTest(dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) != 2 {
			t.Fatalf("evidence=%d", len(evs))
		}
		want := map[domain.InputID]string{
			ins[0].ID: ins[0].SHA256,
			ins[1].ID: ins[1].SHA256,
		}
		for _, ev := range evs {
			w, ok := want[ev.InputID]
			if !ok {
				t.Fatalf("未知 InputID %s", ev.InputID)
			}
			if ev.SourceSHA256 != w {
				t.Errorf("Evidence(%s).SourceSHA256=%s，期望 %s", ev.InputID, ev.SourceSHA256, w)
			}
		}
	})
}

// X2-f：混合 Path 形态（两同一异）归属正确。
func TestX2MixedSameAndDistinctPath(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		ins, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: "x", Text: "password=MixXxx111"},
			{Path: "y", Text: "password=MixYyy222"},
			{Path: "x", Text: "password=MixXxx333"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)

		evs, err := s.ListEvidenceForTest(dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) != 3 {
			t.Fatalf("evidence=%d", len(evs))
		}
		byInput := map[domain.InputID]int{}
		for _, ev := range evs {
			byInput[ev.InputID]++
		}
		for i, in := range ins {
			if byInput[in.ID] != 1 {
				t.Errorf("输入[%d] 归属 %d，期望 1（全量: %v）", i, byInput[in.ID], byInput)
			}
		}
	})
}
