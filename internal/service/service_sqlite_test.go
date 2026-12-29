package service_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/fingerprint"
	"cormorant/internal/service"
	"cormorant/internal/store/sqlite"
)

// 验收：任务历史持久化及重启恢复（SQLite）。
func TestSQLiteHistorySurvivesReopen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cormorant.db")
	key := testSecret()

	st1, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s1, err := service.New(st1, mustFP(t), service.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	filePath := writeTempFile(t, "persist.txt", "password=PersistSecret1\n")
	dto := mustCreate(t, s1, service.CreateTaskRequest{
		Name:      "persist",
		InputType: domain.InputTypeFile,
		InputPath: filePath,
	})
	if err := s1.StartScan(ctx, dto.ID); err != nil {
		t.Fatal(err)
	}
	waitDone(t, s1, dto.ID)
	before, err := s1.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := st1.Close(); err != nil {
		t.Fatal(err)
	}

	// 重新打开
	st2, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = st2.Close()
		_ = os.Remove(path)
		_ = os.Remove(path + "-wal")
		_ = os.Remove(path + "-shm")
	}()
	fp2, err := fingerprint.New(key)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := service.New(st2, fp2, service.Config{})
	if err != nil {
		t.Fatal(err)
	}
	after, err := s2.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatalf("重启后 GetTask: %v", err)
	}
	if after.Status != before.Status {
		t.Errorf("status 不一致: %s vs %s", after.Status, before.Status)
	}
	if after.TotalFindings != before.TotalFindings {
		t.Errorf("findings 不一致: %d vs %d", after.TotalFindings, before.TotalFindings)
	}
	list, err := s2.ListTasks(ctx, domain.TaskFilter{})
	if err != nil || len(list) == 0 {
		t.Fatalf("重启后历史: %v %d", err, len(list))
	}
	fs, err := s2.ListFindings(ctx, domain.FindingFilter{TaskID: dto.ID})
	if err != nil || len(fs) != before.TotalFindings {
		t.Fatalf("重启后 findings: %v %d want %d", err, len(fs), before.TotalFindings)
	}
}

// 验收：崩溃恢复——手动把 Running 写入库，Reopen 后应 Failed(interrupted)。
func TestSQLiteCrashRecovery(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cormorant.db")
	st1, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	u, err := st1.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	task, err := domain.NewScanTask(domain.ScanTaskOption{
		Name:           "crashy",
		InputType:      domain.InputTypeFile,
		InputPath:      "x",
		EngineVersion:  "0.3.0",
		RuleSetVersion: "v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Start(); err != nil {
		t.Fatal(err)
	}
	if err := u.Tasks().Create(ctx, task); err != nil {
		t.Fatal(err)
	}
	if err := u.Tasks().Save(ctx, task); err != nil {
		t.Fatal(err)
	}
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}
	// 不 Close 干净，直接再 Open 模拟崩溃后恢复路径（Open 会 MarkInterrupted）。
	// 这里正常 Close 也不影响：Open 的恢复逻辑仍会处理 Running。
	if err := st1.Close(); err != nil {
		t.Fatal(err)
	}

	st2, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = st2.Close()
		_ = os.Remove(path)
		_ = os.Remove(path + "-wal")
		_ = os.Remove(path + "-shm")
	}()
	s2, err := service.New(st2, mustFP(t), service.Config{})
	if err != nil {
		t.Fatal(err)
	}
	d, err := s2.GetTask(ctx, task.ID())
	if err != nil {
		t.Fatal(err)
	}
	if d.Status != domain.TaskStatusFailed {
		t.Fatalf("崩溃恢复后 status = %s", d.Status)
	}
	if d.FailReason != domain.FailReasonInterrupted {
		t.Errorf("fail_reason = %q", d.FailReason)
	}
	// Service.Recover 幂等
	n, err := s2.Recover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("Recover 幂等应 0，实际 %d", n)
	}
}
