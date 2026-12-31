package mcp

import (
	"context"
	"fmt"
	"strings"
)

// 工具等级只决定 --mcp-profile 下工具是否暴露/可分发；原始值披露仍由
// raw scope（--allow-raw-values / --allow-raw-evidence）正交控制，
// 等级与 profile 都不授予 raw 权限。
type toolTier string

const (
	// tierRead 只读查询。带 raw 字段投影开关的查询工具（include_values /
	// include_fail_reason）默认只返回元数据、原文须另开 raw scope，仍归 read。
	tierRead      toolTier = "read"
	tierWrite     toolTier = "write"     // 改状态/落库
	tierSensitive toolTier = "sensitive" // 返回原始秘密，或读本地文件提取秘密；须写一行理由
)

func (t toolTier) valid() bool {
	switch t {
	case tierRead, tierWrite, tierSensitive:
		return true
	default:
		return false
	}
}

// mcpProfile 对应 --mcp-profile。零值 "" 视为 standard，兼容 ScopeConfig 零值。
type mcpProfile string

const (
	profileReadonly mcpProfile = "readonly" // 只暴露 read 等级工具
	// standard 为默认值：全部等级按既有 scope 规则注册，与已验收行为一致。
	profileStandard mcpProfile = "standard"
	// full 显式全部等级，当前可见性与 standard 相同；区别是 full 表示
	// “全部工具”，与 --read-only 组合视为冲突拒绝启动。未来新增
	// sensitive 工具是否进入 standard 须显式决策，full 始终包含全部。
	profileFull mcpProfile = "full"
)

// parseMCPProfile 只接受三个小写字面值，不做别名/大小写归一。
func parseMCPProfile(s string) (mcpProfile, error) {
	switch mcpProfile(s) {
	case profileReadonly, profileStandard, profileFull:
		return mcpProfile(s), nil
	default:
		return "", fmt.Errorf("--mcp-profile 必须是 readonly、standard 或 full，收到 %q", s)
	}
}

// effective 把零值 "" 归一为 standard，其余原样返回。
func (p mcpProfile) effective() mcpProfile {
	if p == "" {
		return profileStandard
	}
	return p
}

func (p mcpProfile) valid() bool {
	switch p.effective() {
	case profileReadonly, profileStandard, profileFull:
		return true
	default:
		return false
	}
}

// admits 判断 profile 是否放行某等级；非法 profile/等级一律不放行。
func (p mcpProfile) admits(t toolTier) bool {
	if !t.valid() {
		return false
	}
	switch p.effective() {
	case profileReadonly:
		return t == tierRead
	case profileStandard, profileFull:
		return true
	default:
		return false
	}
}

// 工具规范名：注册表、Server 注册与分发门禁共用，避免别名绕过查等级。
const (
	toolNameAnalyze           = "analyze"
	toolNameGetTaskStatus     = "get_task_status"
	toolNameCancelTask        = "cancel_task"
	toolNameListTasks         = "list_tasks"
	toolNameListFindings      = "list_findings"
	toolNameGetFinding        = "get_finding"
	toolNameGetEvidence       = "get_evidence"
	toolNameListRules         = "list_rules"
	toolNameListFindingStatus = "list_finding_status"
	toolNameCheckReportGate   = "check_report_gate"
	toolNameMarkFindingStatus = "mark_finding_status"
	toolNameSetTarget         = "set_target"
	toolNameListTargets       = "list_targets"
	toolNameGetContext        = "get_context"
)

type toolRegistration struct {
	Name            string
	Tier            toolTier
	SensitiveReason string
}

// toolRegistry 顺序与 NewServer 注册顺序一致。新增工具必须先在此登记
// 等级，否则强制归类测试变红、分发门禁按未归类拒绝。
var toolRegistry = []toolRegistration{
	// analyze 虽受 --allow-read-root 白名单约束、路径并非无限制任意读，
	// 但调用方可在白名单内任意挑选文件/目录（含 .env）读取并把提取的
	// 原始秘密落库，兼具创建任务的写状态，超出普通 write，按 sensitive。
	{Name: toolNameAnalyze, Tier: tierSensitive, SensitiveReason: "按调用方指定路径读取白名单内本地文件/目录，提取原始秘密落库并创建任务"},
	{Name: toolNameGetTaskStatus, Tier: tierRead},
	{Name: toolNameCancelTask, Tier: tierWrite},
	{Name: toolNameListTasks, Tier: tierRead},
	// list_findings/get_finding 默认 value/meta 为 null，原始值须
	// include_values=true 且服务端开启 raw:findings 才返回，归 read；
	// 明文披露权由 raw scope 决定，不由等级决定。
	{Name: toolNameListFindings, Tier: tierRead},
	{Name: toolNameGetFinding, Tier: tierRead},
	// get_evidence 没有元数据模式，调用即为读原始 context/req_url 明文
	// （仍须 raw:evidence scope），归 sensitive。
	{Name: toolNameGetEvidence, Tier: tierSensitive, SensitiveReason: "唯一用途是返回原始 Evidence context/req_url 明文，无元数据模式"},
	{Name: toolNameListRules, Tier: tierRead},
	// list_finding_status 只返回双状态元数据（去重键/规则/严重度/状态/
	// 次数），不含原始值、来源路径与备注，归 read。
	{Name: toolNameListFindingStatus, Tier: tierRead},
	// check_report_gate 只做确定性检查不写状态，输出不含原始值，归 read；
	// 写 ready 必须走 write 等级的 mark_finding_status 门禁路径。
	{Name: toolNameCheckReportGate, Tier: tierRead},
	// mark_finding_status 改双状态落库（真实性记 AI 标记、报告进度流转、
	// 门禁通过写 ready），归 write；--read-only 下与 cancel_task 一样不注册。
	{Name: toolNameMarkFindingStatus, Tier: tierWrite},
	// set_target 改连接绑定并可认领暂存/存备注，归 write。
	{Name: toolNameSetTarget, Tier: tierWrite},
	{Name: toolNameListTargets, Tier: tierRead},
	{Name: toolNameGetContext, Tier: tierRead},
}

func lookupToolRegistration(name string) (toolRegistration, bool) {
	for _, reg := range toolRegistry {
		if reg.Name == name {
			return reg, true
		}
	}
	return toolRegistration{}, false
}

// validateToolRegistry 校验：名字非空不重复、等级合法（空即未归类）、
// sensitive 理由非空且一行。
func validateToolRegistry(reg []toolRegistration) error {
	if len(reg) == 0 {
		return fmt.Errorf("mcp: 工具注册表为空")
	}
	seen := make(map[string]bool, len(reg))
	for _, r := range reg {
		if strings.TrimSpace(r.Name) == "" {
			return fmt.Errorf("mcp: 工具注册表存在空工具名")
		}
		if seen[r.Name] {
			return fmt.Errorf("mcp: 工具 %q 在注册表中重复登记", r.Name)
		}
		seen[r.Name] = true
		if !r.Tier.valid() {
			return fmt.Errorf("mcp: 工具 %q 未归类或等级非法（tier=%q），必须登记为 read/write/sensitive 之一", r.Name, string(r.Tier))
		}
		if strings.ContainsAny(r.SensitiveReason, "\r\n") {
			return fmt.Errorf("mcp: 工具 %q 的 sensitive 理由必须是一行", r.Name)
		}
		if r.Tier == tierSensitive && strings.TrimSpace(r.SensitiveReason) == "" {
			return fmt.Errorf("mcp: sensitive 工具 %q 必须写明一行敏感理由", r.Name)
		}
	}
	return nil
}

func (c ScopeConfig) effectiveProfile() mcpProfile {
	return c.Profile.effective()
}

// toolVisible 判断工具在当前 profile 下是否注册（tools/list 可见），
// 未登记工具不可见。既有 scope 可见性规则在此之上叠加，不被替代。
func (b *Backend) toolVisible(name string) bool {
	reg, ok := lookupToolRegistration(name)
	if !ok {
		return false
	}
	return b.cfg.Scopes.effectiveProfile().admits(reg.Tier)
}

// requireToolTier 是分发前门禁：Backend 工具方法入口按规范名查等级，
// profile 不放行或未归类返回 PERMISSION_DENIED 并写 deny 审计。
// 绕过 tools/list 直调 Backend 同样在此被拒。
func (b *Backend) requireToolTier(ctx context.Context, name string) *toolError {
	reg, ok := lookupToolRegistration(name)
	if !ok {
		return b.permissionErrorCtx(ctx, name, "tool-tier:unclassified", "")
	}
	if !b.cfg.Scopes.effectiveProfile().admits(reg.Tier) {
		return b.permissionErrorCtx(ctx, name, "tool-tier:"+string(reg.Tier), "--mcp-profile=standard")
	}
	return nil
}
