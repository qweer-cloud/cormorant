package service_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/rule"
	"cormorant/internal/service"
	"cormorant/internal/store/memory"
	"cormorant/internal/store/sqlite"
)

// coreSecretRule 高精度匹配 SECRET<数字>，用于确定性计数与归属断言。
func coreSecretRule(id string) *rule.Rule {
	return &rule.Rule{
		ID: id, Name: "core secret probe", Tier: rule.TierA, Priority: 100,
		Pattern: regexp.MustCompile(`SECRET[0-9]+`),
		Validate: func(text string, idx []int) *rule.Match {
			return &rule.Match{Start: idx[0], End: idx[1], Normalized: text[idx[0]:idx[1]], Confidence: 99}
		},
	}
}

// coreBlockingNilRule 匹配 trigger 并阻塞至 release 关闭，返回 nil（不贡献 Finding）。
func coreBlockingNilRule(id, pattern string, entered chan<- struct{}, release <-chan struct{}) *rule.Rule {
	var once sync.Once
	return &rule.Rule{
		ID: id, Name: "core blocking probe", Tier: rule.TierB, Priority: 90,
		Pattern: regexp.MustCompile(pattern),
		Validate: func(text string, idx []int) *rule.Match {
			once.Do(func() { close(entered) })
			<-release
			return nil
		},
	}
}

func coreFindingValues(fs []service.FindingDTO) map[string]bool {
	out := make(map[string]bool, len(fs))
	for _, f := range fs {
		out[f.Value] = true
	}
	return out
}

// C1：单条 HAR entry 坏 gzip / 坏 base64 不影响 entry 0 与 entry 2，且保留告警。
func TestCoreC1HARBadBodyIsolation(t *testing.T) {
	gzipBadB64 := base64.StdEncoding.EncodeToString([]byte{0x1f, 0x8b, 0x08, 0x00, 0x99, 0x88, 0x77, 0x66, 0xff, 0xfe})
	cases := []struct {
		name    string
		badText string
	}{
		{name: "bad_gzip_bytes", badText: gzipBadB64},
		{name: "bad_base64", badText: "!!!not-base64!!!"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			forEachBackend(t, service.Config{}, func(t *testing.T, s *service.Service) {
				har := `{"log":{"version":"1.2","entries":[` +
					`{"request":{"method":"POST","url":"https://a.test/0"},"response":{"status":200,"headers":[],"content":{"mimeType":"text/plain","text":"password=EntryZeroPass123"}}},` +
					fmt.Sprintf(`{"request":{"method":"GET","url":"https://b.test/1"},"response":{"status":200,"headers":[{"name":"Content-Encoding","value":"gzip"}],"content":{"mimeType":"text/plain","text":%q,"encoding":"base64"}}},`, tc.badText) +
					`{"request":{"method":"POST","url":"https://c.test/2"},"response":{"status":200,"headers":[],"content":{"mimeType":"text/plain","text":"password=EntryTwoPass456"}}}` +
					`]}}`
				p := writeTempFile(t, "c1.har", har)
				ctx := context.Background()
				dto := mustCreate(t, s, service.CreateTaskRequest{InputPath: p})
				if err := s.StartScan(ctx, dto.ID); err != nil {
					t.Fatal(err)
				}
				werr := s.Wait(ctx, dto.ID)
				d, err := s.GetTask(ctx, dto.ID)
				if err != nil {
					t.Fatal(err)
				}
				fs, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
				if err != nil {
					t.Fatal(err)
				}
				if werr != nil || d.Status != domain.TaskStatusCompleted || !d.Status.IsTerminal() {
					t.Fatalf("C1 %s 应 completed 且 werr=nil，实际 status=%s werr=%v fail=%s", tc.name, d.Status, werr, d.FailReason)
				}
				vals := coreFindingValues(fs)
				if !vals["EntryZeroPass123"] || !vals["EntryTwoPass456"] {
					t.Fatalf("C1 %s 坏 entry 前后的好 entry 必须保留，实际 values=%v", tc.name, vals)
				}
				if len(d.Warnings) == 0 {
					t.Fatalf("C1 %s 坏 entry 必须产生非空 Warnings，不得静默", tc.name)
				}
				if d.FailReason != "" || d.TotalFindings != len(fs) || d.Progress.Findings != len(fs) || d.TotalRawHits <= 0 {
					t.Fatalf("C1 %s 计数/原因不一致: TotalFindings=%d len(fs)=%d RawHits=%d fail=%q", tc.name, d.TotalFindings, len(fs), d.TotalRawHits, d.FailReason)
				}
			})
		})
	}
}

// C1 policy_enc 与 C2 目录坏策略文件隔离：依赖 internal/input 按 entry 降级 errEncodingPolicy 补丁。
// 补丁合入前自动 Skip 并打印原因；合入后严格断言好 entry / 好文件全部保留。
func TestCorePolicyEncodingEntryAndDirIsolation(t *testing.T) {
	forEachBackend(t, service.Config{}, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		har := `{"log":{"version":"1.2","entries":[` +
			`{"request":{"method":"POST","url":"https://a.test/0"},"response":{"status":200,"headers":[],"content":{"mimeType":"text/plain","text":"password=EntryZeroPass123"}}},` +
			`{"request":{"method":"GET","url":"https://b.test/1"},"response":{"status":200,"headers":[{"name":"Content-Encoding","value":"gzip,gzip"}],"content":{"mimeType":"text/plain","text":"abc"}}},` +
			`{"request":{"method":"POST","url":"https://c.test/2"},"response":{"status":200,"headers":[],"content":{"mimeType":"text/plain","text":"password=EntryTwoPass456"}}}` +
			`]}}`
		p := writeTempFile(t, "policy.har", har)
		dto := mustCreate(t, s, service.CreateTaskRequest{InputPath: p})
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		_ = s.Wait(ctx, dto.ID)
		d, _ := s.GetTask(ctx, dto.ID)
		fs, _ := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
		if d.Status != domain.TaskStatusCompleted || d.FailReason != "" {
			t.Fatalf("策略拒绝坏 entry 隔离后 HAR 应 completed，实际 status=%s fail=%s", d.Status, d.FailReason)
		}
		vals := coreFindingValues(fs)
		if !vals["EntryZeroPass123"] || !vals["EntryTwoPass456"] {
			t.Fatalf("策略拒绝坏 entry 前后的 entry 0/2 凭据应全部保留，实际 %v", vals)
		}
		if len(d.Warnings) == 0 || d.TotalFindings != len(fs) {
			t.Fatalf("策略拒绝降级应保留非空 Warnings 且 TotalFindings==明细行数: warns=%v TotalFindings=%d rows=%d", d.Warnings, d.TotalFindings, len(fs))
		}

		// 同目录内 a.txt 好、b.har 策略坏、c.txt 好：目录内坏文件不得拖垮整个目录。
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("password=DirGoodOnePass1"), 0o600); err != nil {
			t.Fatal(err)
		}
		badHar := `{"log":{"version":"1.2","entries":[` +
			`{"request":{"method":"GET","url":"https://b.test/1"},"response":{"status":200,"headers":[{"name":"Content-Encoding","value":"gzip,gzip"}],"content":{"mimeType":"text/plain","text":"abc"}}}` +
			`]}}`
		if err := os.WriteFile(filepath.Join(dir, "b.har"), []byte(badHar), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "c.txt"), []byte("password=DirGoodTwoPass2"), 0o600); err != nil {
			t.Fatal(err)
		}
		dto2 := mustCreate(t, s, service.CreateTaskRequest{InputPath: dir})
		if err := s.StartScan(ctx, dto2.ID); err != nil {
			t.Fatal(err)
		}
		_ = s.Wait(ctx, dto2.ID)
		d2, _ := s.GetTask(ctx, dto2.ID)
		fs2, _ := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto2.ID})
		if d2.Status != domain.TaskStatusCompleted || d2.FailReason != "" {
			t.Fatalf("目录含策略坏 HAR 应 completed，实际 status=%s fail=%s warns=%v", d2.Status, d2.FailReason, d2.Warnings)
		}
		vals2 := coreFindingValues(fs2)
		if !vals2["DirGoodOnePass1"] || !vals2["DirGoodTwoPass2"] {
			t.Fatalf("目录内坏策略 HAR 前后的好文件必须全部保留，实际 %v warns=%v", vals2, d2.Warnings)
		}
	})
}

// C2：多根 [good1, missing, corruptHar, good2] 故障隔离、部分成功可见告警与全失败失败关闭。
func TestCoreC2MultiRootFaultIsolation(t *testing.T) {
	forEachBackend(t, service.Config{}, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dir := t.TempDir()
		good1 := filepath.Join(dir, "good1.txt")
		good2 := filepath.Join(dir, "good2.txt")
		if err := os.WriteFile(good1, []byte("password=MultiGoodOne99"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(good2, []byte("password=MultiGoodTwo88"), 0o600); err != nil {
			t.Fatal(err)
		}
		missing := filepath.Join(dir, "missing_root_file.har")
		corruptHar := writeTempFile(t, "corrupt_syntax.har", "{not-valid-json")

		dto := mustCreate(t, s, service.CreateTaskRequest{InputPaths: []string{good1, missing, corruptHar, good2}})
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		werr := s.Wait(ctx, dto.ID)
		d, _ := s.GetTask(ctx, dto.ID)
		fs, _ := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
		if werr != nil || d.Status != domain.TaskStatusCompleted || !d.Status.IsTerminal() || d.FailReason != "" {
			t.Fatalf("部分根失败应 completed 且 fail_reason 为空: status=%s werr=%v fail=%s", d.Status, werr, d.FailReason)
		}
		vals := coreFindingValues(fs)
		if !vals["MultiGoodOne99"] || !vals["MultiGoodTwo88"] {
			t.Fatalf("good1 与 good2 的 Finding 必须全部落库，实际 values=%v", vals)
		}
		joined := strings.Join(d.Warnings, "\n")
		if len(d.Warnings) == 0 || !strings.Contains(joined, filepath.Base(missing)) {
			t.Fatalf("Warnings 非空且必须包含缺失根文件名 missing_root_file.har，实际 %v", d.Warnings)
		}
		if d.TotalFindings != len(fs) || d.Progress.Findings != len(fs) || d.TotalRawHits <= 0 {
			t.Fatalf("部分成功计数不一致: TotalFindings=%d rows=%d RawHits=%d", d.TotalFindings, len(fs), d.TotalRawHits)
		}

		// 全部 roots 不存在：Failed，Warnings 与 FailReason 均有明确原因。
		m1 := filepath.Join(dir, "missing_all_a.har")
		m2 := filepath.Join(dir, "missing_all_b.har")
		dtoAll := mustCreate(t, s, service.CreateTaskRequest{InputPaths: []string{m1, m2}})
		if err := s.StartScan(ctx, dtoAll.ID); err != nil {
			t.Fatal(err)
		}
		werrAll := s.Wait(ctx, dtoAll.ID)
		da, _ := s.GetTask(ctx, dtoAll.ID)
		fsa, _ := s.ListFindings(ctx, domain.FindingFilter{TaskID: dtoAll.ID})
		if werrAll == nil || da.Status != domain.TaskStatusFailed || !da.Status.IsTerminal() {
			t.Fatalf("全部根失败应 failed，实际 status=%s werr=%v", da.Status, werrAll)
		}
		if da.FailReason == "" || !strings.Contains(da.FailReason, "missing_all_a.har") || !strings.Contains(da.FailReason, "missing_all_b.har") {
			t.Fatalf("全根失败 FailReason 必须包含具体失败根原因: %q", da.FailReason)
		}
		if len(da.Warnings) == 0 {
			t.Fatalf("全根失败时 Warnings 也必须保留失败原因，不得为空")
		}
		if da.TotalFindings != len(fsa) || len(fsa) != 0 {
			t.Fatalf("全根失败不应有 Finding: rows=%d TotalFindings=%d", len(fsa), da.TotalFindings)
		}
	})
}

// C3/C4/C7：取消中断保留已扫描多批次部分结果落库（部分结果不丢失、计数精确）。
func TestCoreC3C4CancelRetainsMultiBatchPartialFindings(t *testing.T) {
	for _, backend := range []string{"memory", "sqlite"} {
		t.Run(backend, func(t *testing.T) {
			entered := make(chan struct{})
			release := make(chan struct{})
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			defer unblock()
			cfg := service.Config{
				BatchSize: 16, // 80 条部分结果 = 5 个批次（超过单批次）
				Rules: []*rule.Rule{
					{
						ID: "core_cbatch_sec", Name: "batch sec", Tier: rule.TierA, Priority: 100,
						Pattern: regexp.MustCompile(`CBSEC[0-9]{4}`),
						Validate: func(text string, idx []int) *rule.Match {
							return &rule.Match{Start: idx[0], End: idx[1], Normalized: text[idx[0]:idx[1]], Confidence: 99}
						},
					},
					coreBlockingNilRule("core_cbatch_block", `CBLOCKTRIG`, entered, release),
				},
			}
			var s *service.Service
			if backend == "memory" {
				s = newMemService(t, cfg)
			} else {
				s, _ = newSQLiteService(t, cfg)
			}
			ctx := context.Background()
			var tokens []string
			for i := 0; i < 80; i++ {
				tokens = append(tokens, fmt.Sprintf("CBSEC%04d", i))
			}
			dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
			if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{
				{Path: "1", Text: strings.Join(tokens, " ")},
				{Path: "2", Text: "CBLOCKTRIG"},
				{Path: "3", Text: "CBSEC9999"},
			}); err != nil {
				t.Fatal(err)
			}
			if err := s.StartScan(ctx, dto.ID); err != nil {
				t.Fatal(err)
			}
			select {
			case <-entered:
			case <-time.After(10 * time.Second):
				t.Fatal("扫描未进入阻塞 chunk")
			}
			if err := s.Cancel(ctx, dto.ID, "cancel retain multi-batch partial"); err != nil {
				t.Fatalf("Cancel: %v", err)
			}
			unblock()
			wctx, wcancel := context.WithTimeout(ctx, 15*time.Second)
			defer wcancel()
			if err := s.Wait(wctx, dto.ID); err != nil {
				t.Fatalf("用户取消后 Wait 应 nil，实际 %v", err)
			}
			d, _ := s.GetTask(ctx, dto.ID)
			fs, _ := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
			if d.Status != domain.TaskStatusCancelled || !d.Status.IsTerminal() {
				t.Fatalf("应为 cancelled 终态，实际 %s", d.Status)
			}
			if !strings.Contains(d.FailReason, "cancel retain multi-batch partial") {
				t.Fatalf("取消原因应保留，实际 %q", d.FailReason)
			}
			if len(fs) != 80 || d.TotalFindings != len(fs) || d.Progress.Findings != len(fs) {
				t.Fatalf("取消前应已扫完第 1 个 chunk 的 80 条部分结果并落库：期望 rows=TotalFindings=80，实际 rows=%d TotalFindings=%d", len(fs), d.TotalFindings)
			}
			vals := coreFindingValues(fs)
			if vals["CBSEC9999"] {
				t.Fatal("未扫描的第 3 个 chunk 不得进入持久化结果")
			}
			if d.TotalRawHits <= 0 {
				t.Fatalf("取消部分结果 TotalRawHits 应 >0，实际 %d", d.TotalRawHits)
			}
			if s.RunCount() != 0 || s.TextPayloadCount() != 0 {
				t.Fatalf("取消收尾后运行句柄/文本载荷应清空: runs=%d texts=%d", s.RunCount(), s.TextPayloadCount())
			}
		})
	}
}

// C3/C4 扫描后批次持久化中途失败：已提交批次保留在 DB（Failed），未提交批次回滚，计数一致。
func TestCoreC3BatchPersistFailureRetainsCommittedBatches(t *testing.T) {
	for _, backend := range []string{"memory", "sqlite"} {
		t.Run(backend, func(t *testing.T) {
			var store domain.Store
			var cleanup func()
			if backend == "memory" {
				store = memory.New()
			} else {
				st, err := sqlite.Open(filepath.Join(t.TempDir(), "batch.db"))
				if err != nil {
					t.Fatal(err)
				}
				store = st
				cleanup = func() { _ = st.Close() }
			}
			defer func() {
				if cleanup != nil {
					cleanup()
				}
			}()
			fsStore := newFaultStore(store)
			cfg := service.Config{BatchSize: 8, Rules: []*rule.Rule{
				{
					ID: "core_batch_fail_sec", Name: "sec", Tier: rule.TierA, Priority: 100,
					Pattern: regexp.MustCompile(`BFSEC[0-9]{3}`),
					Validate: func(text string, idx []int) *rule.Match {
						return &rule.Match{Start: idx[0], End: idx[1], Normalized: text[idx[0]:idx[1]], Confidence: 99}
					},
				},
			}}
			s, err := service.New(fsStore, mustFP(t), cfg)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			var tokens []string
			for i := 0; i < 20; i++ {
				tokens = append(tokens, fmt.Sprintf("BFSEC%03d", i))
			}
			dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
			if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "all", Text: strings.Join(tokens, " ")}}); err != nil {
				t.Fatal(err)
			}
			// 第 13 条 Finding 创建失败：第 1 批 8 条已提交；第 2 批（9..16）整批回滚。
			fsStore.failFindingAt.Store(13)
			if err := s.StartScan(ctx, dto.ID); err != nil {
				t.Fatal(err)
			}
			wctx, wcancel := context.WithTimeout(ctx, 15*time.Second)
			defer wcancel()
			werr := s.Wait(wctx, dto.ID)
			if werr == nil {
				t.Fatal("注入批次落库失败时 Wait 必须返回错误")
			}
			d, _ := s.GetTask(ctx, dto.ID)
			fs, _ := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
			if d.Status != domain.TaskStatusFailed || !d.Status.IsTerminal() || d.FailReason == "" {
				t.Fatalf("批次失败应为 failed 且有 fail_reason，实际 %s %q", d.Status, d.FailReason)
			}
			if len(fs) != 8 || d.TotalFindings != len(fs) {
				t.Fatalf("已提交批次必须保留且计数一致：期望 rows=TotalFindings=8，实际 rows=%d TotalFindings=%d", len(fs), d.TotalFindings)
			}
		})
	}
}

// C5/E：Worker panic 不崩溃进程，任务落 failed、资源回收、Wait 及时返回，后续任务正常完成。
func TestCoreWorkerPanicIsolatedAndSubsequentTasksRun(t *testing.T) {
	forEachBackend(t, service.Config{Rules: []*rule.Rule{panicRule(), coreSecretRule("core_after_panic")}}, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dto := textTask(t, s, "BOOM")
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		wctx, wcancel := context.WithTimeout(ctx, 10*time.Second)
		defer wcancel()
		werr := s.Wait(wctx, dto.ID)
		if werr == nil {
			if errors.Is(wctx.Err(), context.DeadlineExceeded) {
				t.Fatal("panic 任务 Wait 超时阻塞")
			}
			t.Fatal("panic 任务的 Wait 应返回非 nil 错误")
		}
		d, _ := s.GetTask(ctx, dto.ID)
		fs, _ := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
		if d.Status != domain.TaskStatusFailed || !d.Status.IsTerminal() || d.FailReason == "" {
			t.Fatalf("panic 后任务必须 failed 且 fail_reason 非空: status=%s reason=%q", d.Status, d.FailReason)
		}
		if d.TotalFindings != len(fs) {
			t.Fatalf("panic 后 TotalFindings(%d) != 明细行数(%d)", d.TotalFindings, len(fs))
		}
		if s.RunCount() != 0 || s.TextPayloadCount() != 0 || s.SubCount() != 0 {
			t.Fatalf("panic 后运行资源未清理: runs=%d texts=%d subs=%d", s.RunCount(), s.TextPayloadCount(), s.SubCount())
		}
		// 同一 Service 后续任务继续正常扫描成功。
		dto2 := textTask(t, s, "SECRET4242")
		if err := s.StartScan(ctx, dto2.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto2.ID)
		d2, _ := s.GetTask(ctx, dto2.ID)
		fs2, _ := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto2.ID})
		if d2.Status != domain.TaskStatusCompleted || len(fs2) != 1 || fs2[0].Value != "SECRET4242" {
			t.Fatalf("panic 后后续任务应正常完成: status=%s findings=%+v", d2.Status, fs2)
		}
	})
}

// C6：同进程多任务并发隔离（归属不串号）；Recover 不误伤本进程活跃任务；
// 跨 Store/进程打开同一 SQLite 会把对端 running 任务恢复为 failed(interrupted)（核实并固化事实，不改 store）。
func TestCoreC6ConcurrentTasksAndCrossStoreRecoveryFact(t *testing.T) {
	forEachBackend(t, service.Config{}, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		const n = 4
		ids := make([]domain.TaskID, n)
		for i := 0; i < n; i++ {
			dto := textTask(t, s, fmt.Sprintf(`{"password":"ConcurrentSecretPass%d"}`, 7000+i))
			ids[i] = dto.ID
		}
		for _, id := range ids {
			if err := s.StartScan(ctx, id); err != nil {
				t.Fatal(err)
			}
		}
		for i, id := range ids {
			waitDone(t, s, id)
			d, err := s.GetTask(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			fs, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: id})
			if err != nil {
				t.Fatal(err)
			}
			vals := coreFindingValues(fs)
			want := fmt.Sprintf("ConcurrentSecretPass%d", 7000+i)
			if d.Status != domain.TaskStatusCompleted || !vals[want] || len(fs) == 0 || d.TotalFindings != len(fs) {
				t.Fatalf("并发任务 %d 状态/归属错误: status=%s want=%s vals=%v TotalFindings=%d", i, d.Status, want, vals, d.TotalFindings)
			}
			for _, f := range fs {
				if f.TaskID != id {
					t.Fatalf("Finding 归属串号: got taskID=%s want=%s", f.TaskID, id)
				}
			}
		}
	})

	// 跨 Store（模拟独立进程/实例句柄）打开同一 DB：对端仍持有写者租约时不得打断其 running 任务。
	t.Run("cross_store_open_does_not_interrupt_running", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "shared.db")
		st1, err := sqlite.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st1.Close()
		entered := make(chan struct{})
		release := make(chan struct{})
		var releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		defer unblock()

		cfg := service.Config{Rules: []*rule.Rule{blockingRule(entered, release)}}
		fp := mustFP(t)
		s1, err := service.New(st1, fp, cfg)
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		dto := textTask(t, s1, "SLEEP")
		if err := s1.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		select {
		case <-entered:
		case <-time.After(10 * time.Second):
			t.Fatal("任务未进入阻塞扫描")
		}
		// 同进程 Service.Recover 跳过本进程 s.runs 中的活跃任务。
		recN, recErr := s1.Recover(ctx)
		if recErr != nil || recN != 0 {
			t.Fatalf("同进程活跃任务不得被自身 Recover 恢复: n=%d err=%v", recN, recErr)
		}
		if d, _ := s1.GetTask(ctx, dto.ID); d.Status != domain.TaskStatusRunning {
			t.Fatalf("Recover 后本进程任务应仍 running，实际 %s", d.Status)
		}

		// 第二个独立 sqlite.Store（模拟另一进程/实例在对端存活时打开同一文件）：
		// st1 仍持有写者租约，st2 不得执行 recoverInterrupted，也不得影响 worker A。
		st2, err := sqlite.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st2.Close()
		if st2.OwnsWriterLease() {
			t.Fatal("st1 存活持有租约时，st2 不应获得写者租约")
		}
		s2, err := service.New(st2, mustFP(t), service.Config{})
		if err != nil {
			t.Fatal(err)
		}
		dExt, err := s2.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if dExt.Status != domain.TaskStatusRunning || dExt.FailReason != "" {
			t.Fatalf("第二个 sqlite.Open 不得打断对端 running 任务，实际 %s(%q)", dExt.Status, dExt.FailReason)
		}

		// 纯只读 OpenReadOnly 同样不得改变对端 running 状态。
		stRO, err := sqlite.OpenReadOnly(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer stRO.Close()
		uowRO, err := stRO.Begin(ctx)
		if err != nil {
			t.Fatalf("OpenReadOnly 只读事务开启失败: %v", err)
		}
		tRO, err := uowRO.Tasks().Get(ctx, dto.ID)
		_ = uowRO.Rollback()
		if err != nil || tRO.Status() != domain.TaskStatusRunning {
			t.Fatalf("OpenReadOnly 读取异常: status=%v err=%v", tRO, err)
		}

		// 释放 worker A：未受外部干扰，扫描应正常 completed 并保留结果。
		unblock()
		wctx, wcancel := context.WithTimeout(ctx, 15*time.Second)
		defer wcancel()
		_ = s1.Wait(wctx, dto.ID)
		dAfter, _ := s1.GetTask(ctx, dto.ID)
		if dAfter.Status != domain.TaskStatusCompleted || dAfter.FailReason != "" {
			t.Fatalf("对端打开句柄后 worker 应正常 completed，实际 %s(%q)", dAfter.Status, dAfter.FailReason)
		}
	})
}

// C8：五种终态/部分路径下 Status / IsTerminal / TotalFindings（== 明细行数）/ TotalRawHits 一致性。
func TestCoreC8FiveScenarioStatusAndCountConsistency(t *testing.T) {
	forEachBackend(t, service.Config{}, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		checkCounts := func(label string, d *service.TaskDetail) []service.FindingDTO {
			t.Helper()
			fs, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: d.ID})
			if err != nil {
				t.Fatal(err)
			}
			if !d.Status.IsTerminal() || d.Progress.Status != d.Status {
				t.Fatalf("%s: 状态非终态或 Progress.Status 不一致: %s / %s", label, d.Status, d.Progress.Status)
			}
			if d.TotalFindings != len(fs) || d.Progress.Findings != len(fs) {
				t.Fatalf("%s: TotalFindings(%d)/Progress.Findings(%d) != ListFindings 行数(%d)", label, d.TotalFindings, d.Progress.Findings, len(fs))
			}
			if d.TotalRawHits < 0 {
				t.Fatalf("%s: TotalRawHits(%d) 为负", label, d.TotalRawHits)
			}
			return fs
		}

		// 1. 正常完成。
		d1 := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		_, _ = s.AddInputs(ctx, d1.ID, []service.InputSpec{{Text: "password=NormalCompletePass1"}})
		_ = s.StartScan(ctx, d1.ID)
		waitDone(t, s, d1.ID)
		g1, _ := s.GetTask(ctx, d1.ID)
		fs1 := checkCounts("completed", g1)
		if g1.Status != domain.TaskStatusCompleted || g1.FailReason != "" || len(fs1) == 0 || len(g1.Warnings) != 0 || g1.TotalRawHits <= 0 {
			t.Fatalf("正常完成异常: status=%s fail=%q warns=%v rows=%d rawHits=%d", g1.Status, g1.FailReason, g1.Warnings, len(fs1), g1.TotalRawHits)
		}

		// 2. 部分跳过完成（completed + warnings）。
		good := writeTempFile(t, "partial_good.txt", "password=PartialSkipGoodPass2")
		missing := filepath.Join(t.TempDir(), "partial_skip_missing.txt")
		d2 := mustCreate(t, s, service.CreateTaskRequest{InputPaths: []string{good, missing}})
		_ = s.StartScan(ctx, d2.ID)
		if err := s.Wait(ctx, d2.ID); err != nil {
			t.Fatalf("部分跳过完成 Wait 应 nil: %v", err)
		}
		g2, _ := s.GetTask(ctx, d2.ID)
		fs2 := checkCounts("partial completed", g2)
		if g2.Status != domain.TaskStatusCompleted || len(g2.Warnings) == 0 || len(fs2) == 0 || g2.FailReason != "" || g2.TotalRawHits <= 0 {
			t.Fatalf("部分跳过完成语义错误: status=%s warns=%v fail=%q rows=%d", g2.Status, g2.Warnings, g2.FailReason, len(fs2))
		}

		// 3. 全部输入无有效内容失败（failed + fail_reason）。显式空文件已改
		// completed 0 findings，故用二进制文件保持失败关闭场景。
		emptyFile := writeTempFile(t, "empty.bin", "\x00\x01\x02\x00\x03\x00\x04\x05\x00\x06")
		d3 := mustCreate(t, s, service.CreateTaskRequest{InputPath: emptyFile})
		_ = s.StartScan(ctx, d3.ID)
		if err := s.Wait(ctx, d3.ID); err == nil {
			t.Fatal("无内容输入应 Wait 返回错误")
		}
		g3, _ := s.GetTask(ctx, d3.ID)
		checkCounts("failed empty", g3)
		if g3.Status != domain.TaskStatusFailed || g3.FailReason == "" {
			t.Fatalf("全部无内容应 failed 且有 fail_reason: %s %q", g3.Status, g3.FailReason)
		}

		// 4. 取消（cancelled，保留已落库部分结果，TotalFindings == 明细行数）。
		bEnter := make(chan struct{})
		bRelease := make(chan struct{})
		cs := newMemService(t, service.Config{Rules: []*rule.Rule{
			{
				ID: "c8_sec", Name: "c8 secret", Tier: rule.TierA, Priority: 100,
				Pattern: regexp.MustCompile(`CBSEC[0-9]{4}`),
				Validate: func(text string, idx []int) *rule.Match {
					return &rule.Match{Start: idx[0], End: idx[1], Normalized: text[idx[0]:idx[1]], Confidence: 99}
				},
			},
			coreBlockingNilRule("c8_block", `C8SLEEP`, bEnter, bRelease),
		}})
		cDto := mustCreate(t, cs, service.CreateTaskRequest{InputType: domain.InputTypeText})
		_, _ = cs.AddInputs(ctx, cDto.ID, []service.InputSpec{{Path: "a", Text: "CBSEC0123"}, {Path: "b", Text: "C8SLEEP"}})
		_ = cs.StartScan(ctx, cDto.ID)
		<-bEnter
		if err := cs.Cancel(ctx, cDto.ID, "c8 cancel check"); err != nil {
			t.Fatal(err)
		}
		close(bRelease)
		waitDone(t, cs, cDto.ID)
		gc, _ := cs.GetTask(ctx, cDto.ID)
		fsc, _ := cs.ListFindings(ctx, domain.FindingFilter{TaskID: cDto.ID})
		if gc.Status != domain.TaskStatusCancelled || !gc.Status.IsTerminal() || gc.FailReason == "" ||
			gc.TotalFindings != len(fsc) || len(fsc) == 0 || gc.TotalRawHits <= 0 {
			t.Fatalf("取消状态/部分计数不一致: status=%s fail=%q TotalFindings=%d rows=%d RawHits=%d Scanned=%d TotalFiles=%d warns=%v", gc.Status, gc.FailReason, gc.TotalFindings, len(fsc), gc.TotalRawHits, gc.ScannedFiles, gc.TotalFiles, gc.Warnings)
		}

		// 5. 异常失败（引擎 panic → failed）。
		ps := newMemService(t, service.Config{Rules: []*rule.Rule{panicRule()}})
		pDto := textTask(t, ps, "BOOM")
		_ = ps.StartScan(ctx, pDto.ID)
		_ = ps.Wait(ctx, pDto.ID)
		gp, _ := ps.GetTask(ctx, pDto.ID)
		fsp, _ := ps.ListFindings(ctx, domain.FindingFilter{TaskID: pDto.ID})
		if gp.Status != domain.TaskStatusFailed || !gp.Status.IsTerminal() || gp.FailReason == "" || gp.TotalFindings != len(fsp) {
			t.Fatalf("panic 异常失败状态/计数不一致: status=%s fail=%q TotalFindings=%d rows=%d", gp.Status, gp.FailReason, gp.TotalFindings, len(fsp))
		}
	})
}
