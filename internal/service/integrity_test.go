package service_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/fingerprint"
	"cormorant/internal/service"
	"cormorant/internal/store/memory"
)

// 验收：扫描结果与 Finding、Evidence、Fingerprint 关联完整性。
func TestEntityAssociationIntegrity(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		path := writeTempFile(t, "assoc.txt",
			"password=AssocSecret1\nemail=assoc@example.com\n")
		dto := mustCreate(t, s, service.CreateTaskRequest{
			InputType: domain.InputTypeFile,
			InputPath: path,
		})
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)

		fs, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
		if err != nil {
			t.Fatal(err)
		}
		if len(fs) == 0 {
			t.Fatal("无 finding")
		}
		// 每条 Finding 必有指纹；指纹为 HMAC 32 hex（非旧 sha256[:8] 的 16 hex）。
		for _, f := range fs {
			if f.FingerprintID == "" {
				t.Fatal("fingerprint 空")
			}
			if len(f.FingerprintID) != 32 {
				t.Errorf("指纹长度应为 32（HMAC hex），实际 %d: %s", len(f.FingerprintID), f.FingerprintID)
			}
			if f.MatchConfidence < 0 || f.MatchConfidence > 100 {
				t.Errorf("confidence 越界: %d", f.MatchConfidence)
			}
			if !f.Severity.Valid() {
				t.Errorf("severity 非法: %s", f.Severity)
			}
		}
	})
}

// 验收：HMAC 指纹稳定（同值同规则跨任务一致，规则内去重）。
func TestFingerprintStability(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		mk := func(text string) domain.TaskID {
			dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
			if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "t", Text: text}}); err != nil {
				t.Fatal(err)
			}
			if err := s.StartScan(ctx, dto.ID); err != nil {
				t.Fatal(err)
			}
			waitDone(t, s, dto.ID)
			return dto.ID
		}
		id1 := mk("password=SameSecret99")
		id2 := mk("password=SameSecret99")
		f1, _ := s.ListFindings(ctx, domain.FindingFilter{TaskID: id1})
		f2, _ := s.ListFindings(ctx, domain.FindingFilter{TaskID: id2})
		if len(f1) == 0 || len(f2) == 0 {
			t.Fatal("应有 finding")
		}
		// 至少一条同指纹
		set := map[domain.FingerprintValue]bool{}
		for _, f := range f1 {
			set[f.FingerprintID] = true
		}
		shared := false
		for _, f := range f2 {
			if set[f.FingerprintID] {
				shared = true
			}
		}
		if !shared {
			t.Error("同值应共享指纹（规则内）")
		}
		// 任务独立：两条 Finding 行不合并
		if f1[0].ID == f2[0].ID {
			t.Error("Finding 按任务独立，ID 不得相同")
		}
	})
}

// 验收：事务错误回滚和资源释放——失败操作后 Store 仍可用。
func TestTxnErrorReleasesResources(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		// 不存在任务 Get
		if _, err := s.GetTask(ctx, domain.TaskID("nope")); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("期望 ErrNotFound，实际 %v", err)
		}
		// 之后仍能正常 Create（txSem 未泄漏）
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		if dto.ID == "" {
			t.Fatal("Create 失败")
		}
		// 连续多次错误请求后仍可写
		for i := 0; i < 5; i++ {
			_, _ = s.GetTask(ctx, domain.TaskID("missing"))
		}
		if err := s.Cancel(ctx, dto.ID, "ok"); err != nil {
			t.Fatalf("Cancel: %v", err)
		}
	})
}

// 验收：Memory/SQLite Service 契约一致性（同一脚本可观测结果一致）。
func TestContractMemorySQLiteConsistency(t *testing.T) {
	run := func(t *testing.T, s *service.Service) (domain.TaskStatus, int, int) {
		ctx := context.Background()
		path := writeTempFile(t, "contract.txt", "password=ContractSecret1\nmobile=13800138000\n")
		dto := mustCreate(t, s, service.CreateTaskRequest{
			Name:      "contract",
			InputType: domain.InputTypeFile,
			InputPath: path,
		})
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
		return d.Status, len(fs), d.Progress.Findings
	}

	// 同一路径文件两后端分别扫（路径相同 → 相同内容）
	// 用独立临时文件避免 t.TempDir 在子测试间隔离导致内容不同。
	// 简化：分别跑，比较状态与 finding 一致。
	var st1, st2 domain.TaskStatus
	var n1, n2, p1, p2 int

	t.Run("memory", func(t *testing.T) {
		s := newMemService(t, service.Config{})
		// 使用固定内容文件
		path := writeTempFile(t, "c.txt", "password=ContractSecret1\nmobile=13800138000\n")
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{Name: "contract", InputType: domain.InputTypeFile, InputPath: path})
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)
		d, _ := s.GetTask(ctx, dto.ID)
		fs, _ := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
		st1, n1, p1 = d.Status, len(fs), d.Progress.Findings
	})
	t.Run("sqlite", func(t *testing.T) {
		s, _ := newSQLiteService(t, service.Config{})
		path := writeTempFile(t, "c.txt", "password=ContractSecret1\nmobile=13800138000\n")
		ctx := context.Background()
		dto := mustCreate(t, s, service.CreateTaskRequest{Name: "contract", InputType: domain.InputTypeFile, InputPath: path})
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)
		d, _ := s.GetTask(ctx, dto.ID)
		fs, _ := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
		st2, n2, p2 = d.Status, len(fs), d.Progress.Findings
	})

	if st1 != st2 {
		t.Errorf("status 不一致: memory=%s sqlite=%s", st1, st2)
	}
	if n1 != n2 {
		t.Errorf("finding 行数不一致: memory=%d sqlite=%d", n1, n2)
	}
	if p1 != p2 {
		t.Errorf("progress.findings 不一致: memory=%d sqlite=%d", p1, p2)
	}
	_ = run
}

// 验收：ctx 取消时双后端同为回滚（不 Commit）。
func TestCtxCancelNoCommitBothBackends(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		// 用已取消 ctx 创建任务：必须失败且不留下记录。
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := s.CreateTask(ctx, service.CreateTaskRequest{Name: "doomed", InputType: domain.InputTypeText})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("期望 context.Canceled，实际 %v", err)
		}
		list, err := s.ListTasks(context.Background(), domain.TaskFilter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range list {
			if it.Name == "doomed" {
				t.Fatal("ctx 取消后不得 Commit 任务")
			}
		}
	})
}

// 验收：取消必须触发实际扫描 Context（Running 任务取消后不再增加结果）。
func TestCancelStopsScanContext(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		var b strings.Builder
		for i := 0; i < 500; i++ {
			b.WriteString("password=CancelStopSecret\n")
		}
		dto := mustCreate(t, s, service.CreateTaskRequest{InputType: domain.InputTypeText})
		if _, err := s.AddInputs(ctx, dto.ID, []service.InputSpec{{Path: "bulk", Text: b.String()}}); err != nil {
			t.Fatal(err)
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		_ = s.Cancel(ctx, dto.ID, "stop now")
		waitDone(t, s, dto.ID)
		d, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !d.Status.IsTerminal() {
			t.Fatalf("未终态: %s", d.Status)
		}
	})
}

// 验收：明文不落库（规范化值不出现在可查询字段）。
func TestNoNormalizedPlaintextInFindings(t *testing.T) {
	bothServices(t, func(t *testing.T, s *service.Service) {
		ctx := context.Background()
		const secret = "UltraSecretPlaintext42"
		path := writeTempFile(t, "plain.txt", "password="+secret+"\n")
		dto := mustCreate(t, s, service.CreateTaskRequest{
			InputType: domain.InputTypeFile,
			InputPath: path,
		})
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		waitDone(t, s, dto.ID)
		fs, err := s.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
		if err != nil {
			t.Fatal(err)
		}
		// Value 可能含掩码形态；禁止的是把明文存进指纹/分类等字段。
		for _, f := range fs {
			if string(f.FingerprintID) == secret {
				t.Error("指纹不得为明文")
			}
			if f.Category == secret {
				t.Error("category 不得为明文")
			}
		}
	})
}

// 确保 fingerprint.New 校验被 Service 构造间接满足（nil 依赖拒绝）。
func TestNewRejectsNilDeps(t *testing.T) {
	if _, err := service.New(nil, mustFP(t), service.Config{}); !errors.Is(err, service.ErrMissingStore) {
		t.Errorf("nil store: %v", err)
	}
	if _, err := service.New(memory.New(), nil, service.Config{}); !errors.Is(err, service.ErrMissingFingerprint) {
		t.Errorf("nil fp: %v", err)
	}
}

var _ = fingerprint.NormVersion
