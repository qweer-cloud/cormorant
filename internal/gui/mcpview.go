package gui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"cormorant/internal/app"
	"cormorant/internal/domain"
	"cormorant/internal/present"
	"cormorant/internal/report"
	"cormorant/internal/service"
)

// GUI 只读查看 MCP 独立库：MCP 继续独立写 mcp.db，GUI 只以
// OpenReadOnly 短暂打开读取任务/结果/双状态，绝不写入、不触发恢复。
// 只自动识别默认路径；自定义 --db 的库 GUI 不知道，如实说明。

const (
	taskSourceLocal = "local"
	taskSourceMCP   = "mcp"
)

type taskEntry struct {
	present.SafeTaskSummaryDTO
	Source string // local / mcp
}

func (t taskEntry) sourceLabel() string {
	if t.Source == taskSourceMCP {
		return "MCP"
	}
	return "本机"
}

type mcpDBStatus struct {
	Path     string
	Exists   bool
	Readable bool
	Note     string
}

// defaultMCPDBPath 与 MCP 默认路径一致：
// CORMORANT_SECRET_DIR/mcp/mcp.db，否则 LOCALAPPDATA/Cormorant/mcp/mcp.db。
func defaultMCPDBPath() (string, error) {
	if sd := strings.TrimSpace(os.Getenv("CORMORANT_SECRET_DIR")); sd != "" {
		if !filepath.IsAbs(sd) {
			return "", errors.New("CORMORANT_SECRET_DIR 不是绝对路径")
		}
		return filepath.Join(sd, "mcp", "mcp.db"), nil
	}
	if la := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); la != "" {
		if !filepath.IsAbs(la) {
			return "", errors.New("LOCALAPPDATA 不是绝对路径")
		}
		return filepath.Join(la, "Cormorant", "mcp", "mcp.db"), nil
	}
	return "", errors.New("无法确定默认 mcp.db 路径")
}

// loadMCPView 只读载入默认 MCP 库的任务与注册表；文件不存在静默返回空，
// 损坏/不可读只给固定提示（不带底层错误细节），不拖垮 GUI。
// 每次调用打开后立即关闭，不长期占用。
func loadMCPView(limit int) ([]taskEntry, []service.RegistryDTO, mcpDBStatus) {
	path, err := defaultMCPDBPath()
	if err != nil {
		return nil, nil, mcpDBStatus{Note: "无法确定默认 MCP 数据库路径（环境变量未设置），GUI 无法自动识别 MCP 任务。"}
	}
	st := mcpDBStatus{Path: path}
	if _, err := os.Lstat(path); err != nil {
		st.Note = "未发现默认 MCP 数据库（MCP 尚未运行，或配置了自定义 --db 路径；GUI 只自动识别默认路径）。"
		return nil, nil, st
	}
	st.Exists = true
	rt, err := app.OpenReadOnly(path)
	if err != nil {
		st.Note = "MCP 数据库存在但只读打开失败（可能损坏、版本不兼容或密钥不一致），已跳过 MCP 数据，不影响本机数据。"
		return nil, nil, st
	}
	defer rt.Close()
	tasks, err := rt.HistoryView(context.Background(), limit)
	if err != nil {
		st.Note = "MCP 数据库任务读取失败，已跳过 MCP 数据，不影响本机数据。"
		return nil, nil, st
	}
	reg, _ := rt.ListRegistry(context.Background(), domain.RegistryFilter{})
	st.Readable = true
	st.Note = "GUI 以只读方式查看 MCP 独立库任务与结果；标记与报告门禁对 MCP 任务禁用，MCP 仍独立写入该库。"
	out := make([]taskEntry, 0, len(tasks))
	for _, t := range tasks {
		out = append(out, taskEntry{SafeTaskSummaryDTO: t, Source: taskSourceMCP})
	}
	return out, reg, st
}

// loadMCPTaskReport 只读载入单个 MCP 任务的报告与双状态，打开后立即关闭。
func loadMCPTaskReport(taskID domain.TaskID) (*report.Report, []service.RegistryDTO, error) {
	path, err := defaultMCPDBPath()
	if err != nil {
		return nil, nil, fmt.Errorf("无法确定默认 MCP 数据库路径。")
	}
	rt, err := app.OpenReadOnly(path)
	if err != nil {
		return nil, nil, fmt.Errorf("只读打开 MCP 数据库失败（可能损坏、版本不兼容或密钥不一致）。")
	}
	defer rt.Close()
	rep, err := rt.TaskReport(context.Background(), taskID)
	if err != nil {
		return nil, nil, fmt.Errorf("读取 MCP 任务失败。")
	}
	reg, _ := rt.ListRegistry(context.Background(), domain.RegistryFilter{TaskID: taskID})
	return rep, reg, nil
}

// mergeTaskEntries 合并本机与 MCP 任务，按创建时间倒序（同刻按 ID 倒序）。
func mergeTaskEntries(local []present.SafeTaskSummaryDTO, mcp []taskEntry, limit int) []taskEntry {
	out := make([]taskEntry, 0, len(local)+len(mcp))
	for _, t := range local {
		out = append(out, taskEntry{SafeTaskSummaryDTO: t, Source: taskSourceLocal})
	}
	out = append(out, mcp...)
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID > out[j].ID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

type registryStats struct {
	Total, ALevel, Confirmed, Ready int
}

// countRegistry 按去重键计数单个来源的注册表统计。
func countRegistry(reg []service.RegistryDTO) registryStats {
	var st registryStats
	seen := map[domain.DedupKey]bool{}
	for _, r := range reg {
		if seen[r.Key] {
			continue
		}
		seen[r.Key] = true
		st.Total++
		if r.Severity == domain.SeverityHigh || r.Severity == domain.SeverityCritical {
			st.ALevel++
		}
		if r.Verdict == domain.VerdictConfirmed {
			st.Confirmed++
		}
		if r.ReportStatus == domain.ReportReady {
			st.Ready++
		}
	}
	return st
}

const mcpReadOnlyNote = "MCP 任务为只读查看：标记与报告门禁已禁用，避免 GUI 写入 MCP 独立库；请通过 MCP 工具 mark_finding_status 标记。"

// checkMarkAllowed MCP 来源任务禁止一切标记/门禁写入。
func checkMarkAllowed(source string) error {
	if source == taskSourceMCP {
		return errors.New(mcpReadOnlyNote)
	}
	return nil
}
