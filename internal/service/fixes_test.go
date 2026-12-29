package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/fingerprint"
	"cormorant/internal/service"
	"cormorant/internal/store/memory"
	"cormorant/internal/store/sqlite"
	"os"
	"path/filepath"
)

// ---------------------------------------------------------------------------
// 通用夹具
// ---------------------------------------------------------------------------

// forEachBackend 同一用例跑 Memory + SQLite（带 Config）。
func forEachBackend(t *testing.T, cfg service.Config, fn func(t *testing.T, s *service.Service)) {
	t.Helper()
	t.Run("memory", func(t *testing.T) { fn(t, newMemService(t, cfg)) })
	t.Run("sqlite", func(t *testing.T) {
		s, _ := newSQLiteService(t, cfg)
		fn(t, s)
	})
}

// forEachFaultBackend 跑 Memory + SQLite，Store 经 faultStore 包装（供注入故障）。
func forEachFaultBackend(t *testing.T, cfg service.Config, fn func(t *testing.T, s *service.Service, fs *faultStore)) {
	t.Helper()
	t.Run("memory", func(t *testing.T) {
		fs := newFaultStore(memory.New())
		s, err := service.New(fs, mustFP(t), cfg)
		if err != nil {
			t.Fatal(err)
		}
		fn(t, s, fs)
	})
	t.Run("sqlite", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "cormorant.db")
		st, err := sqlite.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = st.Close()
			_ = os.Remove(path)
			_ = os.Remove(path + "-wal")
			_ = os.Remove(path + "-shm")
		})
		fs := newFaultStore(st)
		s, err := service.New(fs, mustFP(t), cfg)
		if err != nil {
			t.Fatal(err)
		}
		fn(t, s, fs)
	})
}

// forEachBackendStore 需要直接操作 Store 的用例（制造孤儿任务等）。
func forEachBackendStore(t *testing.T, fn func(t *testing.T, s *service.Service, store domain.Store)) {
	t.Helper()
	t.Run("memory", func(t *testing.T) {
		st := memory.New()
		s, err := service.New(st, mustFP(t), service.Config{})
		if err != nil {
			t.Fatal(err)
		}
		fn(t, s, st)
	})
	t.Run("sqlite", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "cormorant.db")
		st, err := sqlite.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = st.Close()
			_ = os.Remove(path)
			_ = os.Remove(path + "-wal")
			_ = os.Remove(path + "-shm")
		})
		s, err := service.New(st, mustFP(t), service.Config{})
		if err != nil {
			t.Fatal(err)
		}
		fn(t, s, st)
	})
}

const d1Secret = "PlaintextSecretSHOULDNOTPERSIST"

// ---------------------------------------------------------------------------
// Raw-First：原始密码落库保留且跨后端指纹稳定
// ---------------------------------------------------------------------------

func TestRawFirstPlaintextPersistenceAndStableFingerprint(t *testing.T) {
	key := make([]byte, fingerprint.KeySize)
	for i := range key {
		key[i] = byte(i + 7)
	}
	fpSvc, err := fingerprint.New(fingerprint.StaticSecret(key))
	if err != nil {
		t.Fatal(err)
	}

	var fpSets []map[domain.FingerprintValue]bool
	run := func(t *testing.T, store domain.Store) {
		t.Helper()
		s, err := service.New(store, fpSvc, service.Config{})
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		_, err = s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: "raw", Text: "password=" + d1Secret + "\naws_secret_access_key=AKIAIOSFODNN7EXAMPLE"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)
		fs, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
		if err != nil {
			t.Fatal(err)
		}
		if len(fs) == 0 {
			t.Fatal("应有 Finding")
		}
		foundRaw := false
		set := map[domain.FingerprintValue]bool{}
		for _, f := range fs {
			if f.Value == d1Secret {
				foundRaw = true
			}
			b, err := json.Marshal(f)
			if err != nil {
				t.Fatal(err)
			}
			if f.Value == d1Secret && !strings.Contains(string(b), d1Secret) {
				t.Errorf("Raw-First FindingDTO JSON 应包含原始值: %s", b)
			}
			set[f.FingerprintID] = true
		}
		if !foundRaw {
			t.Errorf("Raw-First 落库 Finding.Value 必须包含完整原始密码 %q，实际=%+v", d1Secret, fs)
		}
		fpSets = append(fpSets, set)
	}
	run(t, memory.New())
	dir := t.TempDir()
	st, err := sqlite.Open(filepath.Join(dir, "raw.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	run(t, st)

	if len(fpSets) != 2 {
		t.Fatal("未收集到两次运行指纹")
	}
	for v := range fpSets[0] {
		if !fpSets[1][v] {
			t.Errorf("Memory 与 SQLite 原始链路指纹集合不一致: %s", v)
		}
	}
}

func TestRawFirstEngineFindingJSONHasValueNotNormalized(t *testing.T) {
	secret := "RAW-VALUE-IN-JSON-XYZ"
	ef := engine.Finding{
		RuleID:     "hardcoded_cred",
		Value:      secret,
		Normalized: "norm-hidden-" + secret,
	}
	b, err := json.Marshal(ef)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), secret) {
		t.Errorf("Raw-First engine.Finding JSON 应包含原始 Value: %s", b)
	}
	if strings.Contains(string(b), "norm-hidden-") || strings.Contains(string(b), `"normalized"`) {
		t.Errorf("engine.Finding JSON 不应泄漏内部 Normalized 字段: %s", b)
	}
	ev := service.Event{Type: service.EventStatus, Status: domain.TaskStatusCompleted}
	eb, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(eb), "normalized") || strings.Contains(string(eb), secret) {
		t.Errorf("Event JSON 泄漏内部字段: %s", eb)
	}
}

// ---------------------------------------------------------------------------
// D2：Recover 不得误伤活跃 Worker
// ---------------------------------------------------------------------------

func TestD2RecoverSparesActiveWorker(t *testing.T) {
	forEachBackend(t, service.Config{}, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		var b strings.Builder
		for i := 0; i < 8000; i++ {
			b.WriteString("token=eyJhbGciOiJIUzI1NiJ9.payload.signature\n")
		}
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		_, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "big", Text: b.String()}})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		// 扫描在跑时 Recover：不得误标 Failed(interrupted)。
		if _, err := s.Recover(ctx); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)
		d, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if d.Status != domain.TaskStatusCompleted {
			t.Errorf("D2 违规: 活跃任务被 Recover 误伤: status=%s reason=%q", d.Status, d.FailReason)
		}
	})
}

func TestD2RecoverOrphanInterrupted(t *testing.T) {
	forEachBackendStore(t, func(t *testing.T, s *service.Service, store domain.Store) {
		ctx := context.Background()
		id := createOrphanRunning(t, store)
		n, err := s.Recover(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("残留 Running 应恢复 1 条，实际 %d", n)
		}
		d, err := s.GetTask(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if d.Status != domain.TaskStatusFailed || d.FailReason != domain.FailReasonInterrupted {
			t.Errorf("期望 Failed(interrupted)，实际 %s(%q)", d.Status, d.FailReason)
		}
		// 幂等：重复 Recover 不再处理。
		n2, err := s.Recover(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if n2 != 0 {
			t.Errorf("Recover 应幂等，实际 %d", n2)
		}
	})
}

// pending 残留（本 Service 构造前创建）应收敛为 Failed(interrupted) 释放名额；
// 本进程刚创建未启动的 pending 不得被 Recover 误杀。
func TestD2RecoverPendingResidualSparesOwnPending(t *testing.T) {
	forEachBackendStore(t, func(t *testing.T, s *service.Service, store domain.Store) {
		ctx := context.Background()
		// 直接经 Store 制造构造前创建的 pending 残留。
		task, err := domain.NewScanTask(domain.ScanTaskOption{
			InputType: domain.InputTypeText, EngineVersion: "v", RuleSetVersion: "v",
		})
		if err != nil {
			t.Fatal(err)
		}
		rec := task.Record()
		rec.CreatedAt = rec.CreatedAt.Add(-time.Hour)
		residual, err := domain.ScanTaskFromRecord(rec)
		if err != nil {
			t.Fatal(err)
		}
		uow, err := store.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := uow.Tasks().Create(ctx, residual); err != nil {
			_ = uow.Rollback()
			t.Fatal(err)
		}
		if err := uow.Commit(); err != nil {
			t.Fatal(err)
		}
		own := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})

		n, err := s.Recover(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("只应恢复 pending 残留 1 条，实际 %d", n)
		}
		d, err := s.GetTask(ctx, residual.ID())
		if err != nil {
			t.Fatal(err)
		}
		if d.Status != domain.TaskStatusFailed || d.FailReason != domain.FailReasonInterrupted {
			t.Errorf("pending 残留期望 Failed(interrupted)，实际 %s(%q)", d.Status, d.FailReason)
		}
		if d.StartedAt != nil {
			t.Errorf("pending 残留从未启动，不得伪造 started_at: %v", d.StartedAt)
		}
		ownD, err := s.GetTask(ctx, own.ID)
		if err != nil {
			t.Fatal(err)
		}
		if ownD.Status != domain.TaskStatusPending {
			t.Errorf("本进程刚创建 pending 被误杀: %s", ownD.Status)
		}
		if n2, err := s.Recover(ctx); err != nil || n2 != 0 {
			t.Errorf("Recover 应幂等，实际 n=%d err=%v", n2, err)
		}
	})
}

func TestD2RecoverVsStartScanRace(t *testing.T) {
	forEachBackend(t, service.Config{}, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		for round := 0; round < 8; round++ {
			dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
			_, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "r", Text: "password=RaceRecoverSecret1"}})
			if err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_ = s.StartScan(ctx, dto.ID)
			}()
			go func() {
				defer wg.Done()
				_, _ = s.Recover(ctx)
			}()
			wg.Wait()
			waitDone(t, s, dto.ID)
			d, err := s.GetTask(ctx, dto.ID)
			if err != nil {
				t.Fatal(err)
			}
			// 有效输入不允许被 Recover 打成 interrupted。
			if d.Status == domain.TaskStatusFailed && d.FailReason == domain.FailReasonInterrupted {
				t.Fatalf("round %d: Recover 误伤在跑/已完成任务", round)
			}
			if !d.Status.IsTerminal() {
				t.Fatalf("round %d: 非终态 %s", round, d.Status)
			}
		}
	})
}

// ---------------------------------------------------------------------------
// D3：TotalInputs 来自真实输入数量
// ---------------------------------------------------------------------------

func TestD3TotalInputs(t *testing.T) {
	forEachBackend(t, service.Config{}, func(t *testing.T, s *service.Service) {
		ctx := context.Background()

		// 0 个输入：总数 0。
		d0 := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		got, err := s.GetTask(ctx, d0.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Progress.TotalInputs != 0 {
			t.Errorf("0 输入时 TotalInputs=%d", got.Progress.TotalInputs)
		}

		// 1 个输入。
		d1 := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		if _, err := s.AddInputs(ctx, d1.ID, []service.InputSpec{{Path: "a", Text: "password=OneSecret1"}}); err != nil {
			t.Fatal(err)
		}
		got, err = s.GetTask(ctx, d1.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Progress.TotalInputs != 1 {
			t.Errorf("添加 1 输入后 TotalInputs=%d", got.Progress.TotalInputs)
		}

		// 2 个输入：添加后=2；完成后 2/2；事件 TotalInputs 恒为 2。
		d2 := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		if _, err := s.AddInputs(ctx, d2.ID, []service.InputSpec{
			{Path: "a", Text: "password=TwoSecretA"},
			{Path: "b", Text: "password=TwoSecretB"},
		}); err != nil {
			t.Fatal(err)
		}
		got, err = s.GetTask(ctx, d2.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Progress.TotalInputs != 2 {
			t.Errorf("添加 2 输入后 TotalInputs=%d", got.Progress.TotalInputs)
		}
		ch, unsub := s.Subscribe(d2.ID)
		defer unsub()
		if err := s.StartScan(ctx, d2.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, d2.ID)
		got, err = s.GetTask(ctx, d2.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Progress.TotalInputs != 2 || got.Progress.Processed != 2 {
			t.Errorf("完成后进度: %+v，期望 TotalInputs=2 Processed=2", got.Progress)
		}
		// 事件与数据库一致：TotalInputs 恒 2，Processed ≤ 2。
		deadline := time.After(time.Second)
	loop:
		for {
			select {
			case ev, ok := <-ch:
				if !ok {
					break loop
				}
				if ev.Type == service.EventBatch || ev.Type == service.EventProgress {
					if ev.TotalInputs != 2 {
						t.Errorf("事件 TotalInputs=%d，期望 2（不得用 Processed 代替）", ev.TotalInputs)
					}
					if ev.Processed > ev.TotalInputs {
						t.Errorf("事件 Processed(%d) > TotalInputs(%d)", ev.Processed, ev.TotalInputs)
					}
				}
			case <-deadline:
				break loop
			}
		}
	})
}

func TestD3TotalStableOnCancel(t *testing.T) {
	forEachBackend(t, service.Config{}, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		var b strings.Builder
		for i := 0; i < 5000; i++ {
			b.WriteString("token=eyJhbGciOiJIUzI1NiJ9.payload.signature\n")
		}
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: "a", Text: b.String()},
			{Path: "b", Text: "password=CancelTotalSecret"},
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		_ = s.Cancel(ctx, dto.ID, "stop for total check")
		waitDone(t, s, dto.ID)
		d, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if d.Progress.TotalInputs != 2 {
			t.Errorf("取消后 TotalInputs=%d，期望 2（不随处理进度变化）", d.Progress.TotalInputs)
		}
		if d.Progress.Processed > 2 {
			t.Errorf("Processed(%d) 超过总数", d.Progress.Processed)
		}
	})
}

// ---------------------------------------------------------------------------
// D4：取消原因保留 / 并发竞争 / 重复取消
// ---------------------------------------------------------------------------

func TestD4CancelReasonPreserved(t *testing.T) {
	forEachBackend(t, service.Config{}, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		var b strings.Builder
		for i := 0; i < 8000; i++ {
			b.WriteString("token=eyJhbGciOiJIUzI1NiJ9.payload.signature\n")
		}
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "big", Text: b.String()}}); err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		const reason = "user-REASON-must-be-kept"
		cancelErr := s.Cancel(ctx, dto.ID, reason)
		waitDone(t, s, dto.ID)
		d, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if d.Status == domain.TaskStatusCancelled {
			if d.FailReason != reason {
				t.Errorf("D4 违规: 取消原因被覆盖: %q，期望 %q", d.FailReason, reason)
			}
			if cancelErr != nil {
				t.Errorf("终态 Cancelled 时 Cancel 应返回 nil: %v", cancelErr)
			}
		}
		// 重复取消：幂等成功，原因不被覆盖。
		if err := s.Cancel(ctx, dto.ID, "second-reason"); err != nil {
			t.Errorf("重复取消应幂等 nil: %v", err)
		}
		d2, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if d2.FailReason != reason && d2.Status == domain.TaskStatusCancelled {
			t.Errorf("重复取消覆盖了原因: %q", d2.FailReason)
		}
	})
}

func TestD4CancelVsCompleteRace(t *testing.T) {
	forEachBackend(t, service.Config{}, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		for round := 0; round < 8; round++ {
			const reason = "race-cancel-reason"
			dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
			if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "r", Text: "token=abc.def.ghi"}}); err != nil {
				t.Fatal(err)
			}
			if err := s.StartScan(ctx, dto.ID); err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			var cancelErr error
			wg.Add(2)
			go func() {
				defer wg.Done()
				waitDone(t, s, dto.ID)
			}()
			go func() {
				defer wg.Done()
				cancelErr = s.Cancel(ctx, dto.ID, reason)
			}()
			wg.Wait()
			d, err := s.GetTask(ctx, dto.ID)
			if err != nil {
				t.Fatal(err)
			}
			switch d.Status {
			case domain.TaskStatusCancelled:
				if d.FailReason != reason {
					t.Errorf("round %d: 取消原因被覆盖: %q", round, d.FailReason)
				}
				if cancelErr != nil {
					t.Errorf("round %d: Cancelled 但 Cancel 返回 %v", round, cancelErr)
				}
			case domain.TaskStatusCompleted:
				if !errors.Is(cancelErr, domain.ErrInvalidTransition) {
					t.Errorf("round %d: Completed 但 Cancel 返回 %v", round, cancelErr)
				}
			default:
				t.Fatalf("round %d: 意外终态 %s(%q)", round, d.Status, d.FailReason)
			}
		}
	})
}

// ---------------------------------------------------------------------------
// D5：Subscribe 并发安全
// ---------------------------------------------------------------------------

func TestD5SubscribeConcurrentCancel(t *testing.T) {
	forEachBackend(t, service.Config{}, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		var b strings.Builder
		for i := 0; i < 3000; i++ {
			b.WriteString("password=SubRaceSecret\n")
		}
		if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "big", Text: b.String()}}); err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ch, cancel := s.Subscribe(dto.ID)
				_ = ch
				cancel()
				cancel() // 重复取消不得 panic
			}()
		}
		wg.Wait()
		waitDone(t, s, dto.ID)
	})
}

func TestD5SlowConsumerNotBlocking(t *testing.T) {
	forEachBackend(t, service.Config{}, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		var b strings.Builder
		for i := 0; i < 20000; i++ {
			b.WriteString("token=eyJhbGciOiJIUzI1NiJ9.payload.signature\n")
		}
		if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "big", Text: b.String()}}); err != nil {
			t.Fatal(err)
		}
		// 慢消费者：订阅后完全不读。
		_, unsub := s.Subscribe(dto.ID)
		defer unsub()
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		// 扫描必须正常结束，不被慢消费者阻塞。
		done := make(chan error, 1)
		go func() { done <- s.Wait(ctx, dto.ID) }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Wait: %v", err)
			}
		case <-time.After(60 * time.Second):
			t.Fatal("慢消费者阻塞了扫描结束")
		}
	})
}

func TestD5TerminalEventDelivered(t *testing.T) {
	forEachBackend(t, service.Config{}, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "e", Text: "password=TerminalSecret1"}}); err != nil {
			t.Fatal(err)
		}
		ch, unsub := s.Subscribe(dto.ID)
		defer unsub()
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)
		gotTerminal := false
		closed := false
		deadline := time.After(3 * time.Second)
	loop:
		for {
			select {
			case ev, ok := <-ch:
				if !ok {
					closed = true
					break loop
				}
				if ev.Type == service.EventStatus && ev.Status.IsTerminal() {
					gotTerminal = true
				}
			case <-deadline:
				break loop
			}
		}
		if !gotTerminal {
			t.Error("终态通知不得静默丢失")
		}
		if !closed {
			t.Error("任务结束后订阅通道应被服务端关闭")
		}
	})
}

// ---------------------------------------------------------------------------
// D6：runs / texts / runCtx 清理
// ---------------------------------------------------------------------------

func TestD6RuntimeCleanup(t *testing.T) {
	forEachBackend(t, service.Config{}, func(t *testing.T, s *service.Service) {
		ctx := context.Background()

		runOne := func(name string, setup func(id domain.TaskID), want domain.TaskStatus) {
			t.Helper()
			dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText, Name: name})
			if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "t", Text: "password=CleanupSecret1"}}); err != nil {
				t.Fatal(err)
			}
			setup(dto.ID)
			d, err := s.GetTask(ctx, dto.ID)
			if err != nil {
				t.Fatal(err)
			}
			if d.Status != want {
				t.Errorf("%s: status=%s 期望 %s", name, d.Status, want)
			}
		}

		// 成功路径。
		runOne("ok", func(id domain.TaskID) {
			if err := s.StartScan(ctx, id); err != nil {
				t.Fatal(err)
			}
			waitDone(t, s, id)
		}, domain.TaskStatusCompleted)

		// 失败路径。
		runOne("fail", func(id domain.TaskID) {
			// 直接取消制造终态也行；这里用 Pending 取消覆盖取消路径，
			// Failed 路径由 D7/其他用例覆盖。
			if err := s.Cancel(ctx, id, "cleanup cancel"); err != nil {
				t.Fatal(err)
			}
		}, domain.TaskStatusCancelled)

		// 失败路径（缺文件 → Failed）。
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeFile, InputPath: filepathMissing(t), Name: "missing"})
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		_ = s.Wait(ctx, dto.ID)
		d, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if d.Status != domain.TaskStatusFailed {
			t.Errorf("missing: status=%s", d.Status)
		}

		// 全部结束：无运行句柄、无文本明文驻留。
		if n := s.RunCount(); n != 0 {
			t.Errorf("D6 违规: runs 残留 %d", n)
		}
		if n := s.TextPayloadCount(); n != 0 {
			t.Errorf("D6 违规: texts 明文载荷残留 %d", n)
		}
	})
}

func TestD6ParallelTasksNoAccumulation(t *testing.T) {
	forEachBackend(t, service.Config{}, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		var wg sync.WaitGroup
		for i := 0; i < 3; i++ {
			dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
			if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "x", Text: "password=AccumSecret1"}}); err != nil {
				t.Fatal(err)
			}
			if err := s.StartScan(ctx, dto.ID); err != nil {
				t.Fatal(err)
			}
			wg.Add(1)
			go func(id domain.TaskID) {
				defer wg.Done()
				_ = s.Wait(ctx, id)
			}(dto.ID)
		}
		wg.Wait()
		// 给收尾 defer 留出调度窗口。
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if s.RunCount() == 0 && s.TextPayloadCount() == 0 {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Errorf("D6 违规: 多任务完成后残留 runs=%d texts=%d", s.RunCount(), s.TextPayloadCount())
	})
}

// ---------------------------------------------------------------------------
// D7：终态持久化失败必须可观察
// ---------------------------------------------------------------------------

func TestD7TerminalSaveFailure(t *testing.T) {
	forEachFaultBackend(t, service.Config{}, func(t *testing.T, s *service.Service, fs *faultStore) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "t", Text: "password=TermFailSecret1"}}); err != nil {
			t.Fatal(err)
		}
		fs.failTerminalSave.Store(true)
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		werr := s.Wait(waitCtx, dto.ID)
		if werr == nil {
			t.Fatal("D7 违规: 终态落库失败后 Wait 不得声称成功")
		}
		if !errors.Is(werr, errInjected) {
			t.Errorf("Wait 错误应保留底层注入错误: %v", werr)
		}
		if !strings.Contains(werr.Error(), "终态落库失败") {
			t.Errorf("Wait 错误应标明终态落库失败: %v", werr)
		}
		// DB 滞留 Running：不得伪装成已终结。
		d, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if d.Status != domain.TaskStatusRunning {
			t.Errorf("落库失败后 DB 应滞留 Running（待恢复），实际 %s", d.Status)
		}
		// 恢复策略：Recover 识别并标记 Failed(interrupted)。
		fs.failTerminalSave.Store(false)
		n, err := s.Recover(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("Recover 应恢复 1 条，实际 %d", n)
		}
		d, err = s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if d.Status != domain.TaskStatusFailed || d.FailReason != domain.FailReasonInterrupted {
			t.Errorf("期望 Failed(interrupted)，实际 %s(%q)", d.Status, d.FailReason)
		}
		// 资源不得泄漏。
		if s.RunCount() != 0 {
			t.Errorf("runs 残留 %d", s.RunCount())
		}
	})
}

func TestD7ScanErrorAndSaveFailureCombined(t *testing.T) {
	forEachFaultBackend(t, service.Config{}, func(t *testing.T, s *service.Service, fs *faultStore) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{
			InputType: domain.InputTypeFile,
			InputPath: filepathMissing(t),
		})
		fs.failTerminalSave.Store(true)
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		werr := s.Wait(ctx, dto.ID)
		if werr == nil {
			t.Fatal("应返回错误")
		}
		// 原始扫描错误与终态写入错误同时保留。
		if !errors.Is(werr, errInjected) {
			t.Errorf("缺少终态落库错误: %v", werr)
		}
		if !strings.Contains(werr.Error(), "终态落库失败") {
			t.Errorf("缺少终态落库标注: %v", werr)
		}
		if !strings.Contains(werr.Error(), "读取") {
			t.Errorf("缺少原始扫描错误: %v", werr)
		}
	})
}

func TestD7CancelledSaveFailure(t *testing.T) {
	forEachFaultBackend(t, service.Config{}, func(t *testing.T, s *service.Service, fs *faultStore) {
		ctx := context.Background()
		var b strings.Builder
		for i := 0; i < 8000; i++ {
			b.WriteString("token=eyJhbGciOiJIUzI1NiJ9.payload.signature\n")
		}
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "big", Text: b.String()}}); err != nil {
			t.Fatal(err)
		}
		fs.failTerminalSave.Store(true)
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		cancelErr := s.Cancel(ctx, dto.ID, "cancel with broken db")
		if cancelErr != nil && !errors.Is(cancelErr, errInjected) {
			t.Errorf("Cancel 错误应为注入错误: %v", cancelErr)
		}
		werr := s.Wait(ctx, dto.ID)
		if werr == nil {
			t.Error("终态落库失败后 Wait 不得声称成功")
		}
		d, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if d.Status == domain.TaskStatusCompleted {
			t.Error("不得伪装成成功完成")
		}
	})
}

// ---------------------------------------------------------------------------
// D8：统计与明细一致
// ---------------------------------------------------------------------------

func TestD8CountConsistencyOnComplete(t *testing.T) {
	forEachBackend(t, service.Config{}, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: "a", Text: "password=CountSecretA\nemail=x@example.com"},
			{Path: "b", Text: "aws_secret_access_key=AKIAIOSFODNN7EXAMPLE"},
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)
		d, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		fs, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
		if err != nil {
			t.Fatal(err)
		}
		if d.Progress.Findings != len(fs) {
			t.Errorf("D8 违规: Findings(%d) != 明细行数(%d)", d.Progress.Findings, len(fs))
		}
		if d.TotalFindings != len(fs) {
			t.Errorf("total_findings(%d) != 明细行数(%d)", d.TotalFindings, len(fs))
		}
	})
}

func TestD8CountConsistencyOnCancel(t *testing.T) {
	forEachBackend(t, service.Config{}, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		var b strings.Builder
		for i := 0; i < 8000; i++ {
			b.WriteString("token=eyJhbGciOiJIUzI1NiJ9.payload.signature\n")
		}
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "big", Text: b.String()}}); err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		_ = s.Cancel(ctx, dto.ID, "count check")
		waitDone(t, s, dto.ID)
		d, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		fs, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
		if err != nil {
			t.Fatal(err)
		}
		if d.Progress.Findings != len(fs) {
			t.Errorf("D8 违规(取消): Findings(%d) != 明细行数(%d)", d.Progress.Findings, len(fs))
		}
	})
}

func TestD8PartialBatchFailureConsistent(t *testing.T) {
	cfg := service.Config{BatchSize: 1}
	forEachFaultBackend(t, cfg, func(t *testing.T, s *service.Service, fs *faultStore) {
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
			{Path: "a", Text: "password=PartialSecretA"},
			{Path: "b", Text: "password=PartialSecretB"},
			{Path: "c", Text: "password=PartialSecretC"},
		}); err != nil {
			t.Fatal(err)
		}
		// 第 2 条 Finding 起失败：第 1 条已提交批次保留，其后不得虚报。
		fs.failFindingAt.Store(2)
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		_ = s.Wait(ctx, dto.ID)
		d, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if d.Status != domain.TaskStatusFailed {
			t.Fatalf("批量失败应进入 Failed，实际 %s", d.Status)
		}
		fs2, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
		if err != nil {
			t.Fatal(err)
		}
		if d.Progress.Findings != len(fs2) {
			t.Errorf("D8 违规(部分失败): Findings(%d) != 明细行数(%d)", d.Progress.Findings, len(fs2))
		}
		if len(fs2) != 1 {
			t.Errorf("期望恰 1 条已提交，实际 %d", len(fs2))
		}
	})
}
