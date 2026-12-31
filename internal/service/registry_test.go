package service_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/service"
	"cormorant/internal/store/memory"
)

func scanDir(t *testing.T, s *service.Service, dir string) domain.TaskID {
	t.Helper()
	ctx := context.Background()
	dto := mustCreate(t, s, service.CreateTaskRequest{
		Name: "registry", InputType: domain.InputTypeDirectory, InputPath: dir,
	})
	if err := s.StartScan(ctx, dto.ID); err != nil {
		t.Fatal(err)
	}
	waitDone(t, s, dto.ID)
	detail, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != domain.TaskStatusCompleted {
		t.Fatalf("status = %s (%s)", detail.Status, detail.FailReason)
	}
	return dto.ID
}

// 验收：同一目录扫两遍，注册表行数不变、last_seen 更新、次数累加；
// 任务内 Finding 仍按任务各一份（历史查询语义不变）。
func TestRegistryDedupAcrossScans(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dir := t.TempDir()
		content := "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n" +
			"aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
		if err := os.WriteFile(filepath.Join(dir, "creds.txt"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}

		task1 := scanDir(t, s, dir)
		first, err := s.ListRegistry(ctx, domain.RegistryFilter{})
		if err != nil {
			t.Fatal(err)
		}
		if len(first) == 0 {
			t.Fatal("首次扫描后注册表为空")
		}
		for _, r := range first {
			if r.SeenCount != 1 || r.Verdict != domain.VerdictPending || r.ReportStatus != domain.ReportNone {
				t.Errorf("首扫注册表行异常: %+v", r)
			}
			if r.EvidenceRef == "" {
				t.Errorf("扫描登记应有证据出处: %+v", r)
			}
		}
		time.Sleep(10 * time.Millisecond)

		task2 := scanDir(t, s, dir)
		second, err := s.ListRegistry(ctx, domain.RegistryFilter{})
		if err != nil {
			t.Fatal(err)
		}
		if len(second) != len(first) {
			t.Fatalf("重扫注册表行数变化: %d -> %d", len(first), len(second))
		}
		byKey := map[domain.DedupKey]service.RegistryDTO{}
		for _, r := range first {
			byKey[r.Key] = r
		}
		for _, r := range second {
			prev, ok := byKey[r.Key]
			if !ok {
				t.Fatalf("重扫出现新键 %s", r.Key)
			}
			if r.SeenCount != 2 {
				t.Errorf("seen_count = %d, want 2 (key=%s)", r.SeenCount, r.Key)
			}
			if !r.LastSeen.After(prev.LastSeen) && !r.LastSeen.Equal(prev.LastSeen) {
				t.Errorf("last_seen 未更新: %v -> %v", prev.LastSeen, r.LastSeen)
			}
			if r.LastTaskID != task2 || r.FirstTaskID != task1 {
				t.Errorf("任务指针异常: first=%s last=%s", r.FirstTaskID, r.LastTaskID)
			}
		}
		// 历史任务 Finding 各自保留。
		for _, task := range []domain.TaskID{task1, task2} {
			fs, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: task})
			if err != nil || len(fs) == 0 {
				t.Fatalf("任务 %s findings: %v %d", task, err, len(fs))
			}
		}
	})
}

// 验收：手工 ready 被拒、门禁 ready 可写、非法流转被拒、
// AI 标误报后人标确认以人为准、状态筛选命中。
func TestRegistryDualStatusRules(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "a.txt"),
			[]byte("aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		scanDir(t, s, dir)
		list, err := s.ListRegistry(ctx, domain.RegistryFilter{})
		if err != nil || len(list) == 0 {
			t.Fatalf("registry: %v %d", err, len(list))
		}
		keys := []domain.DedupKey{list[0].Key}

		// 手工 ready 被拒。
		if _, err := s.MarkReportStatus(ctx, keys, domain.ReportReady, ""); !errors.Is(err, service.ErrReportReadyGateOnly) {
			t.Errorf("手工 ready 应被拒: %v", err)
		}
		// none -> submitted 非法（须先过门禁）。
		if _, err := s.MarkReportStatus(ctx, keys, domain.ReportSubmitted, ""); !errors.Is(err, domain.ErrInvalidTransition) {
			t.Errorf("none->submitted 应被拒: %v", err)
		}
		// 门禁写入 ready，再手工流转 submitted -> accepted。
		got, err := s.MarkReportReady(ctx, keys, "gate pass")
		if err != nil || got[0].ReportStatus != domain.ReportReady {
			t.Fatalf("门禁 ready: %v %+v", err, got)
		}
		if _, err := s.MarkReportStatus(ctx, keys, domain.ReportSubmitted, ""); err != nil {
			t.Fatalf("ready->submitted: %v", err)
		}
		if _, err := s.MarkReportStatus(ctx, keys, domain.ReportAccepted, ""); err != nil {
			t.Fatalf("submitted->accepted: %v", err)
		}

		// AI 标误报，人标确认：生效以人为准，AI 字段保留。
		if _, err := s.MarkVerdict(ctx, keys, domain.VerdictFalsePositive, service.MarkActorAI, "ai"); err != nil {
			t.Fatal(err)
		}
		got, err = s.MarkVerdict(ctx, keys, domain.VerdictConfirmed, service.MarkActorHuman, "复核属实")
		if err != nil {
			t.Fatal(err)
		}
		if got[0].Verdict != domain.VerdictConfirmed ||
			got[0].AIVerdict != domain.VerdictFalsePositive ||
			got[0].HumanVerdict != domain.VerdictConfirmed {
			t.Errorf("人优先规则异常: %+v", got[0])
		}
		// AI 再标不得覆盖人的裁决。
		got, err = s.MarkVerdict(ctx, keys, domain.VerdictIgnored, service.MarkActorAI, "ai2")
		if err != nil {
			t.Fatal(err)
		}
		if got[0].Verdict != domain.VerdictConfirmed {
			t.Errorf("AI 覆盖了人的裁决: %+v", got[0])
		}

		// 状态筛选：注册表与 Finding 两处都命中。
		byVerdict, err := s.ListRegistry(ctx, domain.RegistryFilter{
			Verdicts:       []domain.Verdict{domain.VerdictConfirmed},
			ReportStatuses: []domain.ReportStatus{domain.ReportAccepted},
		})
		if err != nil || len(byVerdict) != 1 {
			t.Fatalf("注册表双状态筛选: %v %d", err, len(byVerdict))
		}
		fs, err := s.ListFindings(ctx, domain.FindingFilter{
			Verdicts: []domain.Verdict{domain.VerdictConfirmed},
		})
		if err != nil || len(fs) == 0 {
			t.Fatalf("Finding 真实性筛选: %v %d", err, len(fs))
		}
		fs, err = s.ListFindings(ctx, domain.FindingFilter{
			Verdicts: []domain.Verdict{domain.VerdictFalsePositive},
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fs {
			if f.RuleID == list[0].RuleID && f.Value == list[0].Value {
				t.Errorf("生效真实性已是 confirmed，不应被 false_positive 筛中")
			}
		}
	})
}

// 验收：无证据出处标 confirmed 被拒；有证据出处可确认。
// 无证据行经旧 Finding 回填产生（unknown 来源、evidence_ref 为空）。
func TestRegistryConfirmedNeedsEvidence(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	s, err := service.New(store, mustFP(t), service.Config{})
	if err != nil {
		t.Fatal(err)
	}
	task, err := domain.NewScanTask(domain.ScanTaskOption{
		Name: "legacy", InputType: domain.InputTypeFile, InputPath: "a.txt",
		EngineVersion: "v", RuleSetVersion: "v",
	})
	if err != nil {
		t.Fatal(err)
	}
	fp, err := domain.NewFingerprint("fp-legacy", "aws_key", 1, time.Now(), task.ID())
	if err != nil {
		t.Fatal(err)
	}
	finding, err := domain.NewFinding(domain.FindingOption{
		TaskID: task.ID(), FingerprintID: "fp-legacy", RuleID: "aws_key",
		Tier: domain.TierA, MatchConfidence: 90, Severity: domain.SeverityHigh,
		ValidationStatus: domain.ValidationUnverified, Value: "AKIAEXAMPLE",
	})
	if err != nil {
		t.Fatal(err)
	}
	uow, err := store.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := uow.Tasks().Create(ctx, task); err != nil {
		t.Fatal(err)
	}
	if err := uow.Fingerprints().Upsert(ctx, fp); err != nil {
		t.Fatal(err)
	}
	if err := uow.Findings().Create(ctx, finding); err != nil {
		t.Fatal(err)
	}
	if err := uow.Commit(); err != nil {
		t.Fatal(err)
	}

	// 回填建行但无证据出处：confirmed 被拒，其他裁决可标。
	if _, err := s.MarkFindingVerdict(ctx, []domain.FindingID{finding.ID()},
		domain.VerdictConfirmed, service.MarkActorHuman, ""); !errors.Is(err, service.ErrConfirmedNeedsEvidence) {
		t.Errorf("无证据标 confirmed 应被拒: %v", err)
	}
	got, err := s.MarkFindingVerdict(ctx, []domain.FindingID{finding.ID()},
		domain.VerdictIgnored, service.MarkActorHuman, "")
	if err != nil || got[0].Verdict != domain.VerdictIgnored || got[0].EvidenceRef != "" {
		t.Errorf("无证据标 ignored 应成功: %v %+v", err, got)
	}
	// 回填幂等：再跑不新增行。
	if n, err := s.BackfillRegistry(ctx); err != nil || n != 0 {
		t.Errorf("回填应幂等: n=%d err=%v", n, err)
	}
}

// 回归（0.3.3）：同一端点在 6 个 source 文件出现 = 6 个 dedup_key，
// 但双状态按等价类处理：传任意一个键标记整组生效，门禁换键结论
// 一致，同组两个键进待交集合算重复。旧键不作废、不需要集齐。
func TestRegistryEquivalentKeysMultiSource(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		dir := t.TempDir()
		for i := 0; i < 6; i++ {
			name := filepath.Join(dir, string(rune('a'+i))+".py")
			content := "import requests\nrequests.post(\"/jsxsd/Logon.do\", data={})\n"
			if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		scanDir(t, s, dir)
		list, err := s.ListRegistry(ctx, domain.RegistryFilter{RuleIDs: []string{"js_api_endpoint"}})
		if err != nil {
			t.Fatal(err)
		}
		var rows []service.RegistryDTO
		for _, r := range list {
			if r.Value == "/jsxsd/Logon.do" {
				rows = append(rows, r)
			}
		}
		if len(rows) != 6 {
			t.Fatalf("同端点 6 来源应有 6 行注册表，got %d (%+v)", len(rows), list)
		}
		for _, r := range rows {
			if r.SourceCount != 6 || r.GroupKey != rows[0].GroupKey {
				t.Fatalf("等价类字段异常: %+v", r)
			}
		}
		// 只传最后一个键标 confirmed，整组生效。
		marked, err := s.MarkVerdict(ctx, []domain.DedupKey{rows[5].Key},
			domain.VerdictConfirmed, service.MarkActorAI, "")
		if err != nil {
			t.Fatal(err)
		}
		// 回归（0.3.4）：mark 返回 DTO 必须带等价类字段，否则上层
		// 折叠不出组，6 行各 source_count=1 与 list 视图不一致。
		if len(marked) != 6 {
			t.Fatalf("mark 返回应含整组 6 行，got %d", len(marked))
		}
		for _, r := range marked {
			if r.SourceCount != 6 || r.GroupKey != rows[0].GroupKey || r.Verdict != domain.VerdictConfirmed {
				t.Fatalf("mark 返回等价类字段异常: %+v", r)
			}
		}
		after, err := s.ListRegistry(ctx, domain.RegistryFilter{RuleIDs: []string{"js_api_endpoint"}})
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, r := range after {
			if r.Value == "/jsxsd/Logon.do" {
				n++
				if r.Verdict != domain.VerdictConfirmed {
					t.Errorf("整组未同步: key=%s verdict=%s", r.Key, r.Verdict)
				}
			}
		}
		if n != 6 {
			t.Fatalf("标记后行数 %d, want 6", n)
		}
		// 门禁传另一个键，verdict 检查应同样通过。
		item := service.ReportItem{Key: rows[0].Key,
			Title: "教务系统登录接口未授权访问", Summary: "证据见扫描出处，登录接口可未授权调用并返回会话。"}
		res, err := s.CheckReportGate(ctx, []service.ReportItem{item}, service.GateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range res.Checks {
			if c.Check == "verdict" && !c.Pass {
				t.Errorf("换键门禁 verdict 应通过: %+v", c)
			}
		}
		// 同组两个键同时进待交集合 = 重复。
		item2 := item
		item2.Key = rows[1].Key
		res, err = s.CheckReportGate(ctx, []service.ReportItem{item, item2}, service.GateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		dupFail := false
		for _, c := range res.Checks {
			if c.Check == "duplicate" && !c.Pass {
				dupFail = true
			}
		}
		if !dupFail {
			t.Errorf("同组两键应报 duplicate: %+v", res.Checks)
		}
	})
}
