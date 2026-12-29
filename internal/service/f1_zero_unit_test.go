package service_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/service"
)

// F1：零单元语义收窄——只有显式全部排除（InitialWarnings 标记且
// resolveInputs 无自身告警）才 Completed 空结果；带初始告警但仍有真实
// 输入加载失败时必须 Failed，错误与 warnings 保留原因。
func TestF1ZeroUnitExplicitEmptyVsRealFailure(t *testing.T) {
	s := newMemService(t, service.Config{})
	ctx := context.Background()

	// 显式全部排除：无文本载荷 + InitialWarnings → Completed、TotalFiles=0、
	// warnings 持久化、会话 Filled 空快照可读（非 ErrSessionNoSnapshot）。
	dto := mustCreate(t, s, service.CreateTaskRequest{
		InputType:       domain.InputTypeText,
		InitialWarnings: []string{"全部输入已被排除或跳过，无可扫描内容（以下为空结果）", ".env 已排除 1 个"},
	})
	sid, err := s.StartScanWithSession(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Wait(ctx, dto.ID); err != nil {
		t.Fatalf("显式全部排除 Wait 应 nil，实际 %v", err)
	}
	d, err := s.GetTask(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d.Status != domain.TaskStatusCompleted || d.TotalFiles != 0 || len(d.Warnings) != 2 {
		t.Fatalf("显式全部排除应 Completed/TotalFiles=0/warnings 保留，实际 status=%s total=%d warnings=%v", d.Status, d.TotalFiles, d.Warnings)
	}
	res, err := s.SessionFindings(ctx, dto.ID, sid, service.SessionFindingsOption{})
	if err != nil {
		t.Fatalf("显式全部排除会话应可读空快照，实际 %v", err)
	}
	if res.State != service.SessionStateFilled || !res.ScanComplete || res.Sources != 0 || len(res.Findings) != 0 {
		t.Fatalf("显式全部排除会话应 Filled/ScanComplete/Sources=0/无发现，实际 %+v", res)
	}

	// 部分排除统计（InitialWarnings）+ 剩余根真实加载失败：不得吞成 Completed。
	missing := filepath.Join(t.TempDir(), "f1_missing_root.txt")
	dto2 := mustCreate(t, s, service.CreateTaskRequest{
		InputPaths:      []string{missing},
		InitialWarnings: []string{".env 已排除 1 个"},
	})
	if err := s.StartScan(ctx, dto2.ID); err != nil {
		t.Fatal(err)
	}
	werr := s.Wait(ctx, dto2.ID)
	if !errors.Is(werr, service.ErrNoInputs) {
		t.Fatalf("真实加载失败零单元 Wait 应 ErrNoInputs，实际 %v", werr)
	}
	if !strings.Contains(werr.Error(), "f1_missing_root.txt") || !strings.Contains(werr.Error(), ".env 已排除") {
		t.Fatalf("零单元错误应含加载失败与初始告警原因，实际 %v", werr)
	}
	d2, err := s.GetTask(ctx, dto2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d2.Status != domain.TaskStatusFailed || d2.FailReason == "" || len(d2.Warnings) == 0 {
		t.Fatalf("真实加载失败应 Failed 且 FailReason/warnings 非空，实际 status=%s fail=%q warnings=%v", d2.Status, d2.FailReason, d2.Warnings)
	}
}

// 空/纯空白显式文件与纯空白内联统一 completed 0 findings + warning；
// 目录全空/全空白、二进制显式文件仍 ErrNoInputs 失败关闭。
func TestEmptyExplicitFileAndInlineVsDirBinary(t *testing.T) {
	s := newMemService(t, service.Config{})
	ctx := context.Background()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	emptyFile := write("empty.txt", nil)
	spaceFile := write("space.txt", []byte("  \n\t\n"))
	binFile := write("bin.dat", []byte{0, 1, 2, 0, 3, 0, 4, 5, 0, 6})
	emptyDir := filepath.Join(dir, "onlyempty")
	if err := os.MkdirAll(emptyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(emptyDir, "a.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(emptyDir, "b.txt"), []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}

	run := func(req service.CreateTaskRequest, specs []service.InputSpec) (*service.TaskDetail, error) {
		t.Helper()
		dto := mustCreate(t, s, req)
		if len(specs) > 0 {
			if _, err := s.AddInputs(ctx, dto.ID, specs); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.StartScan(ctx, dto.ID); err != nil {
			t.Fatal(err)
		}
		werr := s.Wait(ctx, dto.ID)
		d, err := s.GetTask(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		return d, werr
	}
	hasEmptyWarn := func(d *service.TaskDetail) bool {
		for _, w := range d.Warnings {
			if strings.Contains(w, service.EmptyInputWarning) {
				return true
			}
		}
		return false
	}

	for _, tc := range []struct {
		name string
		req  service.CreateTaskRequest
		spec []service.InputSpec
	}{
		{"empty-file", service.CreateTaskRequest{InputPaths: []string{emptyFile}}, nil},
		{"whitespace-file", service.CreateTaskRequest{InputPaths: []string{spaceFile}}, nil},
		{"whitespace-inline", service.CreateTaskRequest{InputType: domain.InputTypeText},
			[]service.InputSpec{{Path: "a.txt", Text: "  \n"}}},
	} {
		d, werr := run(tc.req, tc.spec)
		if werr != nil || d.Status != domain.TaskStatusCompleted || d.TotalFindings != 0 || !hasEmptyWarn(d) {
			t.Errorf("%s 应 completed 0 findings + 空输入 warning，实际 status=%s findings=%d warnings=%v werr=%v",
				tc.name, d.Status, d.TotalFindings, d.Warnings, werr)
		}
	}
	for _, tc := range []struct {
		name string
		req  service.CreateTaskRequest
	}{
		{"empty-dir", service.CreateTaskRequest{InputPaths: []string{emptyDir}}},
		{"binary-file", service.CreateTaskRequest{InputPaths: []string{binFile}}},
		// 目录预展开的空文件不按显式文件处理。
		{"expanded-dir-empty", service.CreateTaskRequest{
			InputPaths: []string{emptyFile}, ExpandedDirFiles: []string{emptyFile}}},
	} {
		d, werr := run(tc.req, nil)
		if !errors.Is(werr, service.ErrNoInputs) || d.Status != domain.TaskStatusFailed {
			t.Errorf("%s 应 ErrNoInputs 失败关闭，实际 status=%s werr=%v warnings=%v",
				tc.name, d.Status, werr, d.Warnings)
		}
	}
}
