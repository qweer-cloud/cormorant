package mcp

import "strings"

// fail_reason_category 是 L0（默认不返回诊断原文）下仍可见的稳定失败分类：
// 只输出固定枚举，绝不拼接 fail_reason/warnings 的任何子串，不含路径与原文。
// 原文权限不变：仍须 --allow-raw-values 且显式 include_fail_reason=true。
const (
	failCatInterrupted      = "interrupted"
	failCatNoScannableInput = "no_scannable_input"
	failCatInputNotFound    = "input_not_found"
	failCatPermissionDenied = "permission_denied"
	failCatInputTooLarge    = "input_too_large"
	failCatParseError       = "parse_error"
	failCatInternalError    = "internal_error"
	failCatUnknown          = "unknown"
)

// failReasonCategory 按任务状态与持久化诊断原文分类。非 failed 任务恒为 nil
// （含 cancelled：取消原因不做失败分类）；failed 必给出一个分类，无法识别
// 或旧记录无原因时为 unknown。
func failReasonCategory(status, raw string, warnings []string) *string {
	if status != "failed" {
		return nil
	}
	cat := classifyFailReason(raw, warnings)
	return &cat
}

func classifyFailReason(raw string, warnings []string) string {
	if strings.TrimSpace(raw) == failCatInterrupted {
		return failCatInterrupted
	}
	hay := strings.ToLower(raw + "\n" + strings.Join(warnings, "\n"))
	switch {
	case containsAny(hay, "permission denied", "access is denied", "拒绝访问", "权限不足"):
		return failCatPermissionDenied
	case containsAny(hay, "no such file", "cannot find", "file not found",
		"无法找到指定的文件", "输入路径不存在", "文件不存在"):
		return failCatInputNotFound
	case containsAny(hay, "资源预算耗尽", "超过上限", "大小上限", "文件超过",
		"input too large", "too large", "errbudgetexceeded"):
		return failCatInputTooLarge
	case containsAny(hay, "har 解析失败", "解析失败", "parse error", "parse failure"):
		return failCatParseError
	case containsAny(hay, "没有可扫描的输入", "没有可扫描内容", "无可分析内容",
		"no analyzable", "no scannable"):
		return failCatNoScannableInput
	case containsAny(hay, "panic", "终态落库失败", "输入身份", "identity conflict",
		"sqlite", "数据库"):
		return failCatInternalError
	default:
		return failCatUnknown
	}
}
