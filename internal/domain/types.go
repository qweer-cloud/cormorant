package domain

// ---- 任务状态 ----

// TaskStatus 任务生命周期状态。只允许状态机方法流转，见 ScanTask。
type TaskStatus string

const (
	// TaskStatusPending 已创建，等待执行。
	TaskStatusPending TaskStatus = "pending"
	// TaskStatusRunning 扫描进行中。
	TaskStatusRunning TaskStatus = "running"
	// TaskStatusCompleted 正常完成。
	TaskStatusCompleted TaskStatus = "completed"
	// TaskStatusFailed 失败（含崩溃恢复 interrupted）。
	TaskStatusFailed TaskStatus = "failed"
	// TaskStatusCancelled 取消（保留已产生结果）。
	TaskStatusCancelled TaskStatus = "cancelled"
)

// Valid 判断是否为合法状态取值。
func (s TaskStatus) Valid() bool {
	switch s {
	case TaskStatusPending, TaskStatusRunning, TaskStatusCompleted, TaskStatusFailed, TaskStatusCancelled:
		return true
	}
	return false
}

// IsTerminal 判断是否为终态（Completed/Failed/Cancelled）。
func (s TaskStatus) IsTerminal() bool {
	return s == TaskStatusCompleted || s == TaskStatusFailed || s == TaskStatusCancelled
}

// FailReasonInterrupted 崩溃恢复的失败原因语义（不是新增状态）。
const FailReasonInterrupted = "interrupted"

// ---- 输入类型 ----

// InputType 扫描输入类型。
type InputType string

const (
	// InputTypeFile 单文件。
	InputTypeFile InputType = "file"
	// InputTypeDirectory 目录。
	InputTypeDirectory InputType = "directory"
	// InputTypeHAR HAR 流量包。
	InputTypeHAR InputType = "har"
	// InputTypeText 文本片段。
	InputTypeText InputType = "text"
	// InputTypeStdin 管道输入。
	InputTypeStdin InputType = "stdin"
	// InputTypeJSON JSON 数据。
	InputTypeJSON InputType = "json"
)

// Valid 判断是否为合法取值。
func (t InputType) Valid() bool {
	switch t {
	case InputTypeFile, InputTypeDirectory, InputTypeHAR, InputTypeText, InputTypeStdin, InputTypeJSON:
		return true
	}
	return false
}

// ---- 规则分级 ----

// Tier 规则固有分级（A 结构型 / B 上下文型 / C 模糊型）。
type Tier string

const (
	// TierA 结构型：校验位/结构约束强，反例应 0 命中。
	TierA Tier = "A"
	// TierB 上下文型：依赖关键词与形态。
	TierB Tier = "B"
	// TierC 模糊型：天然有歧义，只作线索。
	TierC Tier = "C"
)

// Valid 判断是否为合法取值。
func (t Tier) Valid() bool {
	return t == TierA || t == TierB || t == TierC
}

// ---- 风险等级（独立维度，禁止由 Confidence 推导）----

// Severity 安全风险等级，由策略引擎产出。
type Severity string

const (
	// SeverityCritical 严重。
	SeverityCritical Severity = "critical"
	// SeverityHigh 高。
	SeverityHigh Severity = "high"
	// SeverityMedium 中。
	SeverityMedium Severity = "medium"
	// SeverityLow 低。
	SeverityLow Severity = "low"
	// SeverityInfo 提示。
	SeverityInfo Severity = "info"
)

// Valid 判断是否为合法取值。
func (s Severity) Valid() bool {
	switch s {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
		return true
	}
	return false
}

var severityOrder = map[Severity]int{
	SeverityInfo:     0,
	SeverityLow:      1,
	SeverityMedium:   2,
	SeverityHigh:     3,
	SeverityCritical: 4,
}

// AtLeast 判断是否达到阈值（供 --fail-on-severity 语义使用）。
func (s Severity) AtLeast(min Severity) bool {
	// 非法值 fail-closed：不得把未知严重性当作达到阈值放行。
	if !s.Valid() || !min.Valid() {
		return false
	}
	return severityOrder[s] >= severityOrder[min]
}

// ---- 验证状态（独立维度）----

// ValidationStatus 验证状态。
type ValidationStatus string

const (
	// ValidationUnverified 未经验证。
	ValidationUnverified ValidationStatus = "unverified"
	// ValidationFormatValid 仅格式合法。
	ValidationFormatValid ValidationStatus = "format-valid"
	// ValidationChecksumValid 校验位通过。
	ValidationChecksumValid ValidationStatus = "checksum-valid"
	// ValidationVerifiedAuthorized 经合法授权验证（仅人工+审计可置位）。
	ValidationVerifiedAuthorized ValidationStatus = "verified-authorized"
)

// Valid 判断是否为合法取值。
func (v ValidationStatus) Valid() bool {
	switch v {
	case ValidationUnverified, ValidationFormatValid, ValidationChecksumValid, ValidationVerifiedAuthorized:
		return true
	}
	return false
}

// ---- 人工处置状态 ----

// FindingStatus Finding 的人工处置状态，与扫描变化（Diff 派生）正交。
type FindingStatus string

const (
	// FindingOpen 待处置。
	FindingOpen FindingStatus = "open"
	// FindingConfirmed 已确认。
	FindingConfirmed FindingStatus = "confirmed"
	// FindingFalsePositive 误报。
	FindingFalsePositive FindingStatus = "false_positive"
	// FindingResolved 已处理。
	FindingResolved FindingStatus = "resolved"
)

// Valid 判断是否为合法取值。
func (s FindingStatus) Valid() bool {
	switch s {
	case FindingOpen, FindingConfirmed, FindingFalsePositive, FindingResolved:
		return true
	}
	return false
}

// ---- 暴露面 ----

// ExposureContext 暴露环境与范围，由归一化层从出处推导。
type ExposureContext string

const (
	// ExposureInternal 内部来源。
	ExposureInternal ExposureContext = "internal"
	// ExposureIntranetOnly 仅内网可达。
	ExposureIntranetOnly ExposureContext = "intranet-only"
	// ExposurePublicResponse 公网响应体。
	ExposurePublicResponse ExposureContext = "public-response"
	// ExposureRepo 代码仓库。
	ExposureRepo ExposureContext = "repo"
	// ExposureConfig 配置文件。
	ExposureConfig ExposureContext = "config"
)

// Valid 判断暴露面是否为合法取值（空值不合法；未知保持未知由调用方显式处理）。
func (e ExposureContext) Valid() bool {
	switch e {
	case ExposureInternal, ExposureIntranetOnly, ExposurePublicResponse, ExposureRepo, ExposureConfig:
		return true
	}
	return false
}

// ---- 输入清单附属 ----

// ChunkKind 片段来源类型。
type ChunkKind string

const (
	// ChunkHAREntry HAR 记录条目。
	ChunkHAREntry ChunkKind = "har-entry"
	// ChunkText 文本片段。
	ChunkText ChunkKind = "text"
	// ChunkFile 文件。
	ChunkFile ChunkKind = "file"
)

// Valid 判断是否为合法取值。
func (c ChunkKind) Valid() bool {
	return c == ChunkHAREntry || c == ChunkText || c == ChunkFile
}

// InputEncoding 输入编码/解码标记。
type InputEncoding string

const (
	// EncodingUTF8 UTF-8。
	EncodingUTF8 InputEncoding = "utf-8"
	// EncodingGB18030 GB18030（已转码 UTF-8 后扫描）。
	EncodingGB18030 InputEncoding = "gb18030"
	// EncodingBase64Decoded base64 解码后内容。
	EncodingBase64Decoded InputEncoding = "base64-decoded"
	// EncodingBinarySkipped 二进制内容跳过。
	EncodingBinarySkipped InputEncoding = "binary-skipped"
)

// Valid 判断编码标记是否为已知取值（空表示未记录，由构造器决定是否放行）。
func (e InputEncoding) Valid() bool {
	switch e {
	case EncodingUTF8, EncodingGB18030, EncodingBase64Decoded, EncodingBinarySkipped:
		return true
	}
	return false
}

// ---- 证据定位 ----

// Part 命中所在部位。
type EvidencePart string

const (
	// PartReqURL 请求 URL。
	PartReqURL EvidencePart = "req.url"
	// PartReqHeaders 请求头。
	PartReqHeaders EvidencePart = "req.headers"
	// PartReqBody 请求体。
	PartReqBody EvidencePart = "req.body"
	// PartRespHeaders 响应头。
	PartRespHeaders EvidencePart = "resp.headers"
	// PartRespBody 响应体。
	PartRespBody EvidencePart = "resp.body"
	// PartText 纯文本/文件内容。
	PartText EvidencePart = "text"
	// PartScript HTML 内联 script 块。
	PartScript EvidencePart = "script"
)

// Valid 判断是否为合法取值。
func (p EvidencePart) Valid() bool {
	switch p {
	case PartReqURL, PartReqHeaders, PartReqBody, PartRespHeaders, PartRespBody, PartText, PartScript:
		return true
	}
	return false
}

// ---- 资产 ----

// AssetType 资产线索类型。
type AssetType string

const (
	// AssetHost 主机名。
	AssetHost AssetType = "host"
	// AssetIP IP 地址。
	AssetIP AssetType = "ip"
	// AssetBucket 存储桶。
	AssetBucket AssetType = "bucket"
	// AssetEndpoint 服务端点。
	AssetEndpoint AssetType = "endpoint"
	// AssetDSNHost 数据库连接主机（高敏标识，关联规范化标识或 HMAC 摘要）。
	AssetDSNHost AssetType = "dsn-host"
	// AssetCloudAccountClue 云账号线索（高敏标识，关联规范化标识或 HMAC 摘要）。
	AssetCloudAccountClue AssetType = "cloud-account-clue"
)

// Valid 判断是否为合法取值。
func (a AssetType) Valid() bool {
	switch a {
	case AssetHost, AssetIP, AssetBucket, AssetEndpoint, AssetDSNHost, AssetCloudAccountClue:
		return true
	}
	return false
}

// SensitiveIdentifier 判断该资产类型的标识是否属于高敏（不得落明文标识）。
func (a AssetType) SensitiveIdentifier() bool {
	return a == AssetDSNHost || a == AssetCloudAccountClue
}

// ---- 关系 ----

// EntityKind 关系端点的实体种类（多态引用）。
type EntityKind string

const (
	// EntityFinding 发现。
	EntityFinding EntityKind = "finding"
	// EntityAsset 资产。
	EntityAsset EntityKind = "asset"
	// EntityTask 任务。
	EntityTask EntityKind = "task"
	// EntityFingerprint 指纹。
	EntityFingerprint EntityKind = "fingerprint"
)

// Valid 判断是否为合法取值。
func (k EntityKind) Valid() bool {
	switch k {
	case EntityFinding, EntityAsset, EntityTask, EntityFingerprint:
		return true
	}
	return false
}

// RelType 关系类型。
type RelType string

const (
	// RelSameFingerprint 同指纹。
	RelSameFingerprint RelType = "same_fingerprint"
	// RelFoundIn 发现于（finding→task/asset）。
	RelFoundIn RelType = "found_in"
	// RelDiscoveredBy 发现来源。
	RelDiscoveredBy RelType = "discovered_by"
	// RelResolvesTo 解析指向。
	RelResolvesTo RelType = "resolves_to"
	// RelSameCred 同凭据（P2 Credential Fingerprint 专用，只读关联）。
	RelSameCred RelType = "same_cred"
)

// Valid 判断是否为合法取值。
func (r RelType) Valid() bool {
	switch r {
	case RelSameFingerprint, RelFoundIn, RelDiscoveredBy, RelResolvesTo, RelSameCred:
		return true
	}
	return false
}

// ---- 审计 ----

// Actor 审计操作者。
type Actor string

const (
	// ActorUser 人工用户。
	ActorUser Actor = "user"
	// ActorCLI 命令行。
	ActorCLI Actor = "cli"
	// ActorGUI 图形界面。
	ActorGUI Actor = "gui"
	// ActorMCP MCP 集成。
	ActorMCP Actor = "mcp"
	// ActorSystem 系统（如崩溃恢复）。
	ActorSystem Actor = "system"
)

// Valid 判断是否为合法取值。
func (a Actor) Valid() bool {
	switch a {
	case ActorUser, ActorCLI, ActorGUI, ActorMCP, ActorSystem:
		return true
	}
	return false
}

// AuditAction 审计动作（开放集合，以下为已定义动作）。
type AuditAction string

const (
	// AuditTaskCreated 任务创建。
	AuditTaskCreated AuditAction = "task.created"
	// AuditTaskStatusChanged 任务状态变化。
	AuditTaskStatusChanged AuditAction = "task.status_changed"
	// AuditTaskRemoved 任务删除（task rm）。
	AuditTaskRemoved AuditAction = "task.removed"
	// AuditFindingStatusChanged Finding 人工处置状态变化。
	AuditFindingStatusChanged AuditAction = "finding.status_changed"
	// AuditFindingVerdictChanged 注册表真实性变化（AI 标记/人的裁决，detail 区分）。
	AuditFindingVerdictChanged AuditAction = "finding.verdict_changed"
	// AuditFindingReportChanged 注册表报告进度变化（含门禁写入 ready）。
	AuditFindingReportChanged AuditAction = "finding.report_status_changed"
	// AuditRelationshipPurged 关系清理（task rm 同事务）。
	AuditRelationshipPurged AuditAction = "relationship.purged"
	// AuditExportPlaintext 明文导出（需二次确认）。
	AuditExportPlaintext AuditAction = "export.plaintext"
	// AuditDBMigrated 数据库迁移。
	AuditDBMigrated AuditAction = "db.migrated"
	// AuditAuditPruned 审计瘦身（显式 prune-audit）。
	AuditAuditPruned AuditAction = "audit.pruned"
)
