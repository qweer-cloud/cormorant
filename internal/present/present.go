// Package present 提供跨 CLI / GUI / App 共用的展示 DTO 与转换函数。
// 展示 DTO 与 SQLite 持久化 DTO 解耦：SafeTaskSummaryDTO 只是精简任务元数据视图，
// 在 Raw-First 下直接保留原始字段内容（不再承担自动掩码职责）。
package present

import (
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/service"
)

// SafeTaskSummaryDTO 是历史任务的展示 DTO（JSON 字段名与结构保持稳定）。
// 字段原样复制自持久化 TaskSummary，不做脱敏或文本掩码。
type SafeTaskSummaryDTO struct {
	ID             domain.TaskID     `json:"id"`
	Name           string            `json:"name"`
	Status         domain.TaskStatus `json:"status"`
	InputType      domain.InputType  `json:"input_type"`
	InputPath      string            `json:"input_path"`
	CreatedAt      time.Time         `json:"created_at"`
	StartedAt      *time.Time        `json:"started_at,omitempty"`
	FinishedAt     *time.Time        `json:"finished_at,omitempty"`
	TotalFindings  int               `json:"total_findings"`
	TotalRawHits   int               `json:"total_raw_hits"`
	TotalFiles     int               `json:"total_files"`
	ScannedFiles   int               `json:"scanned_files"`
	EngineVersion  string            `json:"engine_version"`
	RuleSetVersion string            `json:"rule_set_version"`
	FailReason     string            `json:"fail_reason,omitempty"`
	Warnings       []string          `json:"warnings,omitempty"`
}

// TaskSummary 从持久化任务摘要构造展示副本（深拷贝切片，不修改入参，不做掩码）。
func TaskSummary(in service.TaskSummary) SafeTaskSummaryDTO {
	return SafeTaskSummaryDTO{
		ID:             in.ID,
		Name:           in.Name,
		Status:         in.Status,
		InputType:      in.InputType,
		InputPath:      in.InputPath,
		CreatedAt:      in.CreatedAt,
		StartedAt:      cloneTimePtr(in.StartedAt),
		FinishedAt:     cloneTimePtr(in.FinishedAt),
		TotalFindings:  in.TotalFindings,
		TotalRawHits:   in.TotalRawHits,
		TotalFiles:     in.TotalFiles,
		ScannedFiles:   in.ScannedFiles,
		EngineVersion:  in.EngineVersion,
		RuleSetVersion: in.RuleSetVersion,
		FailReason:     in.FailReason,
		Warnings:       append([]string(nil), in.Warnings...),
	}
}

// TaskSummaries 批量构造展示副本；空输入返回非 nil 空切片以保证 JSON 为 []。
func TaskSummaries(in []service.TaskSummary) []SafeTaskSummaryDTO {
	out := make([]SafeTaskSummaryDTO, 0, len(in))
	for _, item := range in {
		out = append(out, TaskSummary(item))
	}
	return out
}

func cloneTimePtr(p *time.Time) *time.Time {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
