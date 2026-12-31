package domain

import (
	"context"
	"time"
)

// 仓储接口（ports）。由 store 包实现（SQLite/内存），service 经 UnitOfWork 使用。
//
// 设计约束（design-architecture.md v1.1 §1.3/§3.2）：
//   - 只表达业务存取语义，不暴露 SQL、SQLite 或具体数据库类型；
//   - Finding 按任务独立，无跨任务合并接口（注册表是叠加索引，不合并 Finding）；
//   - Evidence 只增：无 Update/Delete（删除仅随 finding/task/input 级联）；
//   - Finding/Input 无独立删除接口（生命周期与 task 绑定，task rm 级联）；
//   - Relationship 内容只增不改，task rm 同事务经 PurgeForTask 清理悬空引用；
//   - AuditEvent 只增不改，不随 task rm 删除，仅显式 Prune 可瘦身（操作自身需另写审计）。

// ---- 查询过滤 ----

// TaskFilter 任务查询条件。
type TaskFilter struct {
	Statuses []TaskStatus // 空 = 不限
	Target   string       // 空 = 不限；"unassigned" 只看未声明暂存
	Limit    int          // 0 = 不限
}

// FindingFilter 发现查询条件。
type FindingFilter struct {
	TaskID        TaskID // 空 = 全部任务
	RuleIDs       []string
	Tiers         []Tier
	Severities    []Severity
	Statuses      []FindingStatus
	MinConfidence int    // 0 = 不限
	Target        string // 空 = 不限；按所属任务 target 过滤
	Limit         int
	// Verdicts / ReportStatuses 按跨任务注册表双状态过滤（批次 2）：
	// 经 finding_dedup_links 关联，任一关联键命中即保留该 Finding。
	// 无注册表关联的旧 Finding 在设置本过滤时不返回（先回填注册表）。
	Verdicts       []Verdict
	ReportStatuses []ReportStatus
}

// AssetFilter 资产查询条件。
type AssetFilter struct {
	Types         []AssetType
	FingerprintID FingerprintValue // 空 = 不限
	Limit         int
}

// AuditFilter 审计查询条件。
type AuditFilter struct {
	Actions    []AuditAction
	TargetKind string
	TargetID   string
	After      *time.Time
	Before     *time.Time
	Limit      int
}

// ---- 仓储接口 ----

// TaskRepository 任务仓储。
type TaskRepository interface {
	// Create 持久化新任务。
	Create(ctx context.Context, t *ScanTask) error
	// Get 按标识取任务；不存在返回 ErrNotFound。
	Get(ctx context.Context, id TaskID) (*ScanTask, error)
	// List 按条件列出任务（按创建时间倒序由实现保证）。
	List(ctx context.Context, f TaskFilter) ([]*ScanTask, error)
	// Save 持久化任务状态变化与进度（与数据写入同事务的语义由 UnitOfWork 表达）。
	Save(ctx context.Context, t *ScanTask) error
	// RetargetUnassigned 把 unassigned 暂存任务认领到 target，返回迁移条数。
	RetargetUnassigned(ctx context.Context, target string) (int, error)
	// Delete 是 task rm 的唯一业务入口（B3 契约）。调用方须在同一
	// UnitOfWork 事务内调用。原子性语义（F3 定案）：
	//   - 语句级：实现须保证下列各步整体原子——任一步失败不得留下部分删除；
	//   - 事务级：Delete 返回错误后调用方必须 Rollback 整个事务
	//     （fail-stop 约定，不得 Commit）。
	// 各步：
	//  1. 级联删除该任务的 scan_inputs / findings / evidence；
	//  2. 清理 relationships（双端点检查，B4）：凡 from/to 端点引用被删
	//     finding、或端点为该任务本身（from_kind/to_kind='task'）、
	//     或 evidence_ref 指向被删 evidence 的行；
	//  3. 置空 fingerprints.first/last_task_id 指向该任务的值（行本身保留）；
	//  4. 写审计：relationship.purged（含清理条数）与 task.removed——
	//     这两个审计事件的唯一责任方就是 Delete，其他接口不写（避免重复/遗漏）；
	//  5. 不删 audit_events。
	// 实现可经 RelationshipRepository.PurgeForTask 完成第 2 步，
	// 但该方法只清理不写审计（见其注释）。
	Delete(ctx context.Context, id TaskID) error
}

// ScanInputRepository 输入清单仓储。无独立删除（生命周期与 task 绑定）。
type ScanInputRepository interface {
	Create(ctx context.Context, in *ScanInput) error
	Get(ctx context.Context, id InputID) (*ScanInput, error)
	ListByTask(ctx context.Context, taskID TaskID) ([]*ScanInput, error)
}

// FindingRepository 发现仓储。
// 唯一允许的更新是人工处置状态；无 Delete（随 task rm 级联）。
type FindingRepository interface {
	Create(ctx context.Context, f *Finding) error
	Get(ctx context.Context, id FindingID) (*Finding, error)
	List(ctx context.Context, f FindingFilter) ([]*Finding, error)
	ListByTask(ctx context.Context, taskID TaskID) ([]*Finding, error)
	// UpdateStatus 流转人工处置状态（不得用于表达扫描变化）。
	UpdateStatus(ctx context.Context, id FindingID, status FindingStatus) error
}

// EvidenceRepository 证据仓储。创建后不可变：只有 Create，无 Update/Delete。
type EvidenceRepository interface {
	Create(ctx context.Context, e *Evidence) error
	Get(ctx context.Context, id EvidenceID) (*Evidence, error)
	ListByFinding(ctx context.Context, findingID FindingID) ([]*Evidence, error)
	ListByTask(ctx context.Context, taskID TaskID) ([]*Evidence, error)
}

// FingerprintRepository 指纹仓储（共享实体，独立生命周期）。
type FingerprintRepository interface {
	Get(ctx context.Context, value FingerprintValue) (*Fingerprint, error)
	// Upsert 持久化指纹（新建或累计后的状态）。
	Upsert(ctx context.Context, f *Fingerprint) error
	// ClearTaskPointers task rm 时置空指向该任务的历史指针（行本身保留）。
	ClearTaskPointers(ctx context.Context, taskID TaskID) error
}

// AssetRepository 资产仓储（P2 起使用逻辑，接口先行）。
type AssetRepository interface {
	Create(ctx context.Context, a *Asset) error
	Get(ctx context.Context, id AssetID) (*Asset, error)
	List(ctx context.Context, f AssetFilter) ([]*Asset, error)
}

// RelationshipRepository 关系仓储。内容只增不改；删除仅按生命周期清理。
type RelationshipRepository interface {
	Create(ctx context.Context, r *Relationship) error
	Get(ctx context.Context, id RelationshipID) (*Relationship, error)
	// ListByEntity 列出与该实体相关的全部关系（from 或 to 命中）。
	ListByEntity(ctx context.Context, kind EntityKind, id string) ([]*Relationship, error)
	// PurgeForTask 清理引用该任务的关系行（B4，双端点检查）：
	// from/to 端点引用该任务的 finding、或端点为该任务本身（kind='task'）、
	// 或 evidence_ref 指向该任务的 evidence。返回清理条数。
	// 这是 TaskRepository.Delete 的实现构件：只做清理、不写审计——
	// relationship.purged 审计由 TaskRepository.Delete 统一写入（唯一责任方，B3）。
	PurgeForTask(ctx context.Context, taskID TaskID) (int, error)
}

// AuditEventRepository 审计仓储。只增不改；不随 task rm 删除。
type AuditEventRepository interface {
	Create(ctx context.Context, e *AuditEvent) error
	List(ctx context.Context, f AuditFilter) ([]*AuditEvent, error)
	// Prune 显式审计瘦身（cormorant db prune-audit）；调用方须为该操作另写审计。
	Prune(ctx context.Context, before time.Time) (int, error)
}

// RegistryRepository 跨任务 finding 注册表仓储（批次 2）。
// 注册表行以去重键为身份，跨扫描保留双状态；task rm 只删关联并清空
// 无剩余关联行的原始值/来源，行与状态保留（重扫同键恢复展示字段）。
type RegistryRepository interface {
	// Observe 记录一次扫描观察：新键建行（双状态默认 pending/none），
	// 已有键更新 last_seen/出现次数/最近任务与 finding/展示字段，
	// 不新增行、不动双状态。同一 Finding 对同一键重复观察不重复计数。
	// Backfill 观察只补关联（行不存在时按 SeenAt 建行）。
	// 同时写入 finding_dedup_links 关联（幂等）。
	Observe(ctx context.Context, obs RegistryObservation) error
	// Get 按去重键取注册表行；不存在返回 ErrNotFound。
	Get(ctx context.Context, key DedupKey) (*RegistryRecord, error)
	// List 按条件列出注册表行（按 last_seen 倒序由实现保证）。
	List(ctx context.Context, f RegistryFilter) ([]RegistryRecord, error)
	// Save 持久化注册表行状态变化（双状态/备注/时间）；行不存在返回 ErrNotFound。
	// 出现统计与展示字段以 Observe 为准，Save 不得改写 first_seen/seen_count 语义，
	// 实现按整行更新，调用方须以 Get 结果为基底修改。
	Save(ctx context.Context, rec RegistryRecord) error
	// KeysByFinding 列出某 Finding 关联的全部去重键（旧 Finding 可能为空）。
	KeysByFinding(ctx context.Context, findingID FindingID) ([]DedupKey, error)
	// FindingsByKey 列出某去重键关联的全部 Finding（等价类展开用：
	// 同一 finding 的多个来源键互为等价，状态操作作用于整组）。
	FindingsByKey(ctx context.Context, key DedupKey) ([]FindingID, error)
}

// TargetRecord 目标分区登记（进度备注供 agent 重连续作）。任务/发现条数由查询聚合，不存冗余计数。
type TargetRecord struct {
	Name      string
	Note      string
	UpdatedAt time.Time
}

// TargetRepository 目标登记仓储。
type TargetRepository interface {
	Upsert(ctx context.Context, rec TargetRecord) error
	Get(ctx context.Context, name string) (*TargetRecord, error)
	List(ctx context.Context) ([]TargetRecord, error)
}

// UnitOfWork 一个事务边界内的全部仓储访问。Commit/Rollback 结束事务。
//
// 并发契约（F2）：同一 UnitOfWork 上的并发调用安全——实现须将仓储操作与
// Commit/Rollback 互斥串行（进行中的操作先完成/纳入或拒绝，之后的操作在
// 事务结束后一律失败），保证提交后不可能再经本句柄修改已提交数据。
//
// 错误契约（F3）：任何仓储操作返回错误后，调用方必须 Rollback 整个事务
// （fail-stop 约定，不得 Commit）；不得假设失败操作已自动回滚其修改。
type UnitOfWork interface {
	Tasks() TaskRepository
	Inputs() ScanInputRepository
	Findings() FindingRepository
	Evidence() EvidenceRepository
	Fingerprints() FingerprintRepository
	Assets() AssetRepository
	Relationships() RelationshipRepository
	Audit() AuditEventRepository
	Registry() RegistryRepository
	Targets() TargetRepository
	Commit() error
	Rollback() error
}

// Store 是仓储实现的入口，开启事务单元。
type Store interface {
	Begin(ctx context.Context) (UnitOfWork, error)
}

// ReadOnlyStore 是可选的纯读事务入口：deferred/read-only 事务读一致快照，
// 不取写锁、不占单写者名额，外部写者持锁时仍可读旧快照（WAL）。
// 只读单元以 Rollback 结束；对其 Commit 必须失败关闭，写操作不得经此入口。
type ReadOnlyStore interface {
	BeginReadOnly(ctx context.Context) (UnitOfWork, error)
}

// SecretProvider 提供 HMAC 指纹本地密钥（local_secret，32 字节）。
// 密钥存储由实现负责（Windows 凭据管理器 / Portable 模式 secret.bin），
// 注入 normalize 用于指纹计算；domain 不关心其存放介质。
type SecretProvider interface {
	Secret() ([]byte, error)
}
