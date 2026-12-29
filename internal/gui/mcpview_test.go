package gui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cormorant/internal/app"
	"cormorant/internal/domain"
	"cormorant/internal/present"
	"cormorant/internal/service"
)

func scanIntoDB(t *testing.T, dbPath, name, text string) domain.TaskID {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		t.Fatal(err)
	}
	rt, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	res, err := rt.RunScan(context.Background(), app.ScanRequest{
		Name: name, Texts: []app.TextInput{{Path: "a.js", Text: text}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return res.TaskID
}

// GUI 只读合并 MCP 任务：默认路径发现、任务/结果/双状态只读载入、
// 标记禁用、损坏库不拖垮、不存在静默。
func TestLoadMCPViewReadOnly(t *testing.T) {
	dir := t.TempDir()
	sec := filepath.Join(dir, "sec")
	t.Setenv("CORMORANT_SECRET_DIR", sec)
	t.Setenv("LOCALAPPDATA", "")

	// 不存在时静默
	tasks, _, st := loadMCPView(20)
	if len(tasks) != 0 || st.Exists || st.Readable || !strings.Contains(st.Note, "未发现") {
		t.Fatalf("不存在应静默: tasks=%v st=%+v", tasks, st)
	}

	mcpDB := filepath.Join(sec, "mcp", "mcp.db")
	taskID := scanIntoDB(t, mcpDB, "mcp-task", `$.post(ctx + "/comm/save.do", {color: c}); var m="13800138000";`)
	before, err := os.Stat(mcpDB)
	if err != nil {
		t.Fatal(err)
	}

	tasks, reg, st := loadMCPView(20)
	if !st.Exists || !st.Readable || st.Path != mcpDB {
		t.Fatalf("状态错误: %+v", st)
	}
	if len(tasks) != 1 || tasks[0].ID != taskID || tasks[0].Source != taskSourceMCP || tasks[0].sourceLabel() != "MCP" {
		t.Fatalf("任务合并错误: %+v", tasks)
	}
	if len(reg) == 0 {
		t.Fatal("注册表应只读载入")
	}
	rep, reg2, err := loadMCPTaskReport(taskID)
	if err != nil || rep == nil || len(rep.Findings) == 0 || len(reg2) == 0 {
		t.Fatalf("只读载入结果失败: rep=%v reg=%d err=%v", rep, len(reg2), err)
	}
	// 只读打开不改库文件（大小与修改时间不变）
	after, err := os.Stat(mcpDB)
	if err != nil {
		t.Fatal(err)
	}
	if after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		t.Errorf("只读查看改动了 mcp.db: before=%v/%v after=%v/%v",
			before.Size(), before.ModTime(), after.Size(), after.ModTime())
	}
	// 标记禁用
	if err := checkMarkAllowed(taskSourceMCP); err == nil || !strings.Contains(err.Error(), "只读") {
		t.Errorf("MCP 标记应禁用: %v", err)
	}
	if err := checkMarkAllowed(taskSourceLocal); err != nil {
		t.Errorf("本机标记不应禁用: %v", err)
	}

	// 损坏库：不拖垮、固定提示
	if err := os.WriteFile(mcpDB, []byte("not a sqlite db at all........"), 0o600); err != nil {
		t.Fatal(err)
	}
	tasks, _, st = loadMCPView(20)
	if len(tasks) != 0 || !st.Exists || st.Readable || !strings.Contains(st.Note, "只读打开失败") {
		t.Fatalf("损坏库处理错误: tasks=%v st=%+v", tasks, st)
	}
}

func TestMergeTaskEntriesAndRegistryStats(t *testing.T) {
	base := time.Date(2026, 12, 28, 17, 0, 0, 0, time.UTC)
	local := []present.SafeTaskSummaryDTO{
		{ID: "b", CreatedAt: base},
		{ID: "a", CreatedAt: base.Add(time.Hour)},
	}
	mcp := []taskEntry{
		{SafeTaskSummaryDTO: present.SafeTaskSummaryDTO{ID: "c", CreatedAt: base.Add(2 * time.Hour)}, Source: taskSourceMCP},
	}
	merged := mergeTaskEntries(local, mcp, 40)
	if len(merged) != 3 || merged[0].ID != "c" || merged[0].Source != taskSourceMCP ||
		merged[1].ID != "a" || merged[2].ID != "b" {
		t.Fatalf("合并排序错误: %+v", merged)
	}
	reg := []service.RegistryDTO{
		{Key: "k1", Severity: domain.SeverityHigh, Verdict: domain.VerdictConfirmed, ReportStatus: domain.ReportReady},
		{Key: "k1", Severity: domain.SeverityHigh, Verdict: domain.VerdictConfirmed, ReportStatus: domain.ReportReady},
		{Key: "k2", Severity: domain.SeverityLow},
	}
	st := countRegistry(reg)
	if st.Total != 2 || st.ALevel != 1 || st.Confirmed != 1 || st.Ready != 1 {
		t.Fatalf("注册表计数应按去重键: %+v", st)
	}
	// 默认路径：LOCALAPPDATA 分支
	t.Setenv("CORMORANT_SECRET_DIR", "")
	la := t.TempDir()
	t.Setenv("LOCALAPPDATA", la)
	p, err := defaultMCPDBPath()
	if err != nil || p != filepath.Join(la, "Cormorant", "mcp", "mcp.db") {
		t.Fatalf("默认路径错误: %s %v", p, err)
	}
}
