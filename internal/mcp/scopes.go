package mcp

// MCP 权限 Scope 名称（§10.2 B.1）。与底层 Raw-First 存储解耦，只控制出口字段投影与工具可见性。
const (
	scopeMetaRead    = "meta:read"
	scopeTaskOps     = "task:ops"
	scopeRawFindings = "raw:findings"
	scopeRawEvidence = "raw:evidence"
)

// ScopeConfig 是 MCP Server 启动时由人类用户配置决定的权限范围（Agent 参数不能自行提权）。
type ScopeConfig struct {
	// AllowRawValues 对应启动参数 --allow-raw-values（或组合 --allow-raw），开启 raw:findings。
	AllowRawValues bool
	// AllowRawEvidence 对应启动参数 --allow-raw-evidence（或组合 --allow-raw），开启 raw:evidence。
	AllowRawEvidence bool
	// ReadOnly 对应 --read-only：仅不注册 analyze/cancel_task 写任务工具，不表示 DB 或文件系统只读。
	ReadOnly bool
	// Profile 对应 --mcp-profile（见 tooltiers.go），零值等价 standard。
	// 不授予 raw scope；与 ReadOnly 叠加取更严，full+ReadOnly 构造时拒绝。
	Profile mcpProfile
}

// HasScope 判断给定 Scope 是否已被服务端启动配置授权。
func (c ScopeConfig) HasScope(scope string) bool {
	switch scope {
	case scopeMetaRead:
		return true
	case scopeTaskOps:
		return !c.ReadOnly
	case scopeRawFindings:
		return c.AllowRawValues
	case scopeRawEvidence:
		return c.AllowRawEvidence
	default:
		return false
	}
}
