package domain

import (
	"fmt"
	"time"
)

// ScanTask 是一次扫描任务。
//
// 可变性：状态仅经状态机方法流转；元数据（name/input/引擎版本/config 等）创建后不改写；
// 进度字段仅 Running 期间经 RecordProgress/SetTotalFiles 更新；终态后整体冻结。
//
// 时间语义（B2 修订）：createdAt=创建时刻（NewScanTask 定，不改写）；
// startedAt=实际开始时刻（Pending 时为 nil，Start() 置位）；finishedAt=终态时刻。
// 三者互不混用——任务耗时应以 finishedAt-startedAt 计，排队时间不计入。
// Pending→Cancelled（P1.3-G1 排队取消）无 startedAt。
//
// 状态机（P1.3-G1）：
//
//	Pending → Running | Cancelled | Failed(interrupted，仅崩溃恢复)
//	Running → Completed | Failed | Cancelled
type ScanTask struct {
	// 标识与业务字段（创建后不可变）
	id             TaskID
	name           string
	target         string // 归一化目标（如 example.edu.cn）；空=未声明，落库为 unassigned
	sessionID      string // 创建任务的 MCP 连接会话，区分同目标多对话来源
	inputType      InputType
	inputPath      string
	engineVersion  string
	ruleSetVersion string
	configSnapshot string
	schemaVersion  int
	createdAt      time.Time // 创建时刻（进入 Pending 时刻），创建后不改写

	// 生命周期字段（仅状态机方法可写）
	status     TaskStatus
	startedAt  *time.Time // 实际开始时刻，Pending 时 nil，Start() 置位
	finishedAt *time.Time
	failReason string

	// 进度/统计（仅 Running 期间更新）
	totalFiles    int
	scannedFiles  int
	totalRawHits  int
	totalFindings int
	// warnings 扫描输入/解析告警（Running 期间写入，终态后随记录持久化供历史查看）
	warnings []string
}

// ScanTaskOption 创建任务的业务参数（不含标识与生命周期字段）。
type ScanTaskOption struct {
	Name           string
	Target         string
	SessionID      string
	InputType      InputType
	InputPath      string
	EngineVersion  string
	RuleSetVersion string
	ConfigSnapshot string
	SchemaVersion  int
	TotalFiles     int
}

// ScanTaskRecord 是 ScanTask 的持久化载体（DTO）。仓储层据此读写，
// 不是数据库行结构——字段语义以领域模型为准。
//
// 时间字段与领域一致：CreatedAt 必填；StartedAt 在 Pending 时为 nil；
// FinishedAt 仅终态非 nil。P1.2 负责向 scan_tasks 表的映射/迁移
// （旧 started_at 列向 created_at/started_at 的映射策略届时确定）。
type ScanTaskRecord struct {
	ID             TaskID
	Name           string
	Target         string
	SessionID      string
	Status         TaskStatus
	InputType      InputType
	InputPath      string
	CreatedAt      time.Time
	StartedAt      *time.Time
	FinishedAt     *time.Time
	TotalFiles     int
	ScannedFiles   int
	TotalRawHits   int
	TotalFindings  int
	EngineVersion  string
	RuleSetVersion string
	ConfigSnapshot string
	FailReason     string
	Warnings       []string
	SchemaVersion  int
}

// NewScanTask 创建任务，初始状态 Pending。
func NewScanTask(opt ScanTaskOption) (*ScanTask, error) {
	if !opt.InputType.Valid() {
		return nil, fmt.Errorf("%w: 未知 input_type %q", ErrInvalidArgument, opt.InputType)
	}
	if opt.EngineVersion == "" {
		return nil, fmt.Errorf("%w: engine_version 必填", ErrInvalidArgument)
	}
	if opt.RuleSetVersion == "" {
		return nil, fmt.Errorf("%w: rule_set_version 必填", ErrInvalidArgument)
	}
	if opt.TotalFiles < 0 {
		return nil, fmt.Errorf("%w: total_files 不能为负", ErrInvalidArgument)
	}
	if opt.SchemaVersion < 0 {
		return nil, fmt.Errorf("%w: schema_version 不能为负", ErrInvalidArgument)
	}
	return &ScanTask{
		id:             TaskID(NewULID()),
		name:           opt.Name,
		target:         opt.Target,
		sessionID:      opt.SessionID,
		inputType:      opt.InputType,
		inputPath:      opt.InputPath,
		engineVersion:  opt.EngineVersion,
		ruleSetVersion: opt.RuleSetVersion,
		configSnapshot: opt.ConfigSnapshot,
		schemaVersion:  opt.SchemaVersion,
		createdAt:      time.Now(), // 创建时刻（B2）；startedAt 留待 Start()
		status:         TaskStatusPending,
		totalFiles:     opt.TotalFiles,
	}, nil
}

// ScanTaskFromRecord 从持久化载体重建任务（仓储加载用）。
// 校验状态与生命周期字段的一致性（含三时间语义 B2 与负数进度 B7），但不做状态转换。
// 严格版：新写入路径（Create/Save 前校验）必须用它，撕裂记录一律拒绝。
func ScanTaskFromRecord(r ScanTaskRecord) (*ScanTask, error) {
	return scanTaskFromRecord(r, false)
}

// ScanTaskFromLegacyRecord 从旧库/既有持久化行重建任务（只读展示用）。
//
// 与严格版的唯一差别：fail_reason 与状态的撕裂组合不再拒绝整行——
// 旧库可能存在 completed+fail_reason（或 failed/cancelled 缺原因），
// 读取时原样保留 fail_reason 供 history 等展示，不清理、不伪造；
// 其余校验（状态/类型枚举、时间一致性、负数进度）与严格版一致。
// 旧行实体若再经仓储 Save 写回，仍会被严格版校验拒绝（新写入严格）。
func ScanTaskFromLegacyRecord(r ScanTaskRecord) (*ScanTask, error) {
	return scanTaskFromRecord(r, true)
}

func scanTaskFromRecord(r ScanTaskRecord, legacy bool) (*ScanTask, error) {
	if r.ID == "" {
		return nil, fmt.Errorf("%w: 任务 id 必填", ErrInvalidArgument)
	}
	if !r.Status.Valid() {
		return nil, fmt.Errorf("%w: 未知状态 %q", ErrInvalidArgument, r.Status)
	}
	if !r.InputType.Valid() {
		return nil, fmt.Errorf("%w: 未知 input_type %q", ErrInvalidArgument, r.InputType)
	}
	if r.CreatedAt.IsZero() {
		return nil, fmt.Errorf("%w: created_at 必填", ErrInvalidArgument)
	}
	if r.TotalFiles < 0 || r.ScannedFiles < 0 || r.TotalRawHits < 0 || r.TotalFindings < 0 {
		return nil, fmt.Errorf("%w: 进度/统计不能为负", ErrInvalidArgument)
	}
	if r.SchemaVersion < 0 {
		return nil, fmt.Errorf("%w: schema_version 不能为负", ErrInvalidArgument)
	}
	if r.TotalFiles > 0 && r.ScannedFiles > r.TotalFiles {
		return nil, fmt.Errorf("%w: scanned_files 不能超过 total_files", ErrInvalidArgument)
	}
	// fail_reason 仅 Failed/Cancelled 可携带；Pending/Running/Completed 携带即撕裂。
	// legacy 读取宽容：原样保留展示，不因一行撕裂让 history 整体失败。
	if !legacy && r.FailReason != "" && r.Status != TaskStatusFailed && r.Status != TaskStatusCancelled {
		return nil, fmt.Errorf("%w: 状态 %s 不得携带 fail_reason", ErrInvalidArgument, r.Status)
	}
	// 时间一致性：Pending 不得有 started/finished；Running 必有 started 且无 finished；
	// 终态两者皆有。时序 created ≤ started ≤ finished。
	// 例外：Pending→Cancelled 的排队取消与 Pending→Failed(interrupted) 的崩溃恢复
	// 从未启动，允许无 started_at；Completed 与普通 Failed 必须有 started_at。
	started := clonePtrTime(r.StartedAt)
	finished := clonePtrTime(r.FinishedAt)
	switch {
	case r.Status == TaskStatusPending:
		if started != nil {
			return nil, fmt.Errorf("%w: pending 不得有 started_at", ErrInvalidArgument)
		}
		if finished != nil {
			return nil, fmt.Errorf("%w: 非终态 %s 不得有 finished_at", ErrInvalidArgument, r.Status)
		}
	case r.Status == TaskStatusRunning:
		if started == nil {
			return nil, fmt.Errorf("%w: running 必须有 started_at", ErrInvalidArgument)
		}
		if finished != nil {
			return nil, fmt.Errorf("%w: 非终态 %s 不得有 finished_at", ErrInvalidArgument, r.Status)
		}
	case r.Status.IsTerminal():
		neverStarted := r.Status == TaskStatusCancelled ||
			(r.Status == TaskStatusFailed && r.FailReason == FailReasonInterrupted)
		if started == nil && !neverStarted {
			return nil, fmt.Errorf("%w: 终态 %s 必须有 started_at", ErrInvalidArgument, r.Status)
		}
		if finished == nil {
			return nil, fmt.Errorf("%w: 终态 %s 必须有 finished_at", ErrInvalidArgument, r.Status)
		}
		if !legacy && r.FailReason == "" && r.Status != TaskStatusCompleted {
			return nil, fmt.Errorf("%w: 终态 %s 必须记录原因", ErrInvalidArgument, r.Status)
		}
	}
	if started != nil && started.Before(r.CreatedAt) {
		return nil, fmt.Errorf("%w: started_at 不得早于 created_at", ErrInvalidArgument)
	}
	if started != nil && finished != nil && finished.Before(*started) {
		return nil, fmt.Errorf("%w: finished_at 不得早于 started_at", ErrInvalidArgument)
	}
	// 排队取消（无 started_at）：finished_at 不得早于 created_at。
	if started == nil && finished != nil && finished.Before(r.CreatedAt) {
		return nil, fmt.Errorf("%w: finished_at 不得早于 created_at", ErrInvalidArgument)
	}
	return &ScanTask{
		id:             r.ID,
		name:           r.Name,
		target:         r.Target,
		sessionID:      r.SessionID,
		inputType:      r.InputType,
		inputPath:      r.InputPath,
		engineVersion:  r.EngineVersion,
		ruleSetVersion: r.RuleSetVersion,
		configSnapshot: r.ConfigSnapshot,
		schemaVersion:  r.SchemaVersion,
		createdAt:      r.CreatedAt,
		status:         r.Status,
		startedAt:      started,
		finishedAt:     finished,
		failReason:     r.FailReason,
		totalFiles:     r.TotalFiles,
		scannedFiles:   r.ScannedFiles,
		totalRawHits:   r.TotalRawHits,
		totalFindings:  r.TotalFindings,
		warnings:       cloneStrings(r.Warnings),
	}, nil
}

// ID 返回任务标识。
func (t *ScanTask) ID() TaskID { return t.id }

// Target 返回任务归属目标（空表示未声明/旧库）。
func (t *ScanTask) Target() string { return t.target }

// SessionID 返回创建任务的会话标识。
func (t *ScanTask) SessionID() string { return t.sessionID }

// Status 返回当前状态。
func (t *ScanTask) Status() TaskStatus { return t.status }

// FailReason 返回失败/取消原因（终态时有值）。
func (t *ScanTask) FailReason() string { return t.failReason }

// CreatedAt 返回创建时刻（创建后不改写）。
func (t *ScanTask) CreatedAt() time.Time { return t.createdAt }

// StartedAt 返回实际开始时刻；Pending 时为 nil（B2）。
func (t *ScanTask) StartedAt() *time.Time { return clonePtrTime(t.startedAt) }

// FinishedAt 返回结束时间（终态时非 nil）。
func (t *ScanTask) FinishedAt() *time.Time { return clonePtrTime(t.finishedAt) }

// Start 状态转换：Pending → Running。
func (t *ScanTask) Start() error {
	return t.transition(TaskStatusRunning, "")
}

// Complete 状态转换：Running → Completed。
func (t *ScanTask) Complete() error {
	return t.transition(TaskStatusCompleted, "")
}

// Fail 状态转换：Running → Failed，必须记录失败原因。
func (t *ScanTask) Fail(reason string) error {
	if reason == "" {
		return fmt.Errorf("%w: 失败原因必填", ErrInvalidArgument)
	}
	return t.transition(TaskStatusFailed, reason)
}

// Cancel 状态转换：Pending/Running → Cancelled，保留已产生结果，必须记录取消原因。
// Pending→Cancelled 是排队取消（P1.3-G1）：从未启动，无 started_at，直接进入终态。
// Running→Cancelled 由调用方先取消扫描 Context，再落终态。
func (t *ScanTask) Cancel(reason string) error {
	if reason == "" {
		return fmt.Errorf("%w: 取消原因必填", ErrInvalidArgument)
	}
	return t.transition(TaskStatusCancelled, reason)
}

// MarkInterrupted 崩溃恢复：Pending/Running → Failed(fail_reason=interrupted)。
// interrupted 是失败原因语义，不是新增状态；已写入结果保留。
// Pending 残留（创建后进程崩溃、从未启动）同样收敛为终态释放并发名额，
// 且不伪造 started_at；普通 Fail 仍只允许 Running。
func (t *ScanTask) MarkInterrupted() error {
	if t.status != TaskStatusPending && t.status != TaskStatusRunning {
		return fmt.Errorf("%w: %s → %s", ErrInvalidTransition, t.status, TaskStatusFailed)
	}
	now := time.Now()
	t.status = TaskStatusFailed
	t.finishedAt = &now
	t.failReason = FailReasonInterrupted
	return nil
}

// transition 执行状态机转换。合法转换（架构 §2.2 + P1.3-G1）：
//
//	Pending → Running | Cancelled（排队取消，P1.3-G1 最小缺口修复）
//	Running → Completed | Failed | Cancelled
//
// 其余一律 ErrInvalidTransition（含终态重启与同态空转）。
// 时间语义（B2）：进入 Running 置 startedAt，进入终态置 finishedAt；
// Pending→Cancelled 不置 startedAt（从未实际开始）。
// 非法转换在任何写入前返回，不修改任何时间字段。
func (t *ScanTask) transition(to TaskStatus, reason string) error {
	if !to.Valid() {
		return fmt.Errorf("%w: 未知目标状态 %q", ErrInvalidArgument, to)
	}
	if t.status.IsTerminal() {
		return fmt.Errorf("%w: 终态 %s 不可再转为 %s", ErrInvalidTransition, t.status, to)
	}
	allowed := false
	switch t.status {
	case TaskStatusPending:
		// P1.3-G1：允许排队取消；仍禁止 Pending→Completed/Failed。
		allowed = to == TaskStatusRunning || to == TaskStatusCancelled
	case TaskStatusRunning:
		allowed = to == TaskStatusCompleted || to == TaskStatusFailed || to == TaskStatusCancelled
	}
	if !allowed {
		return fmt.Errorf("%w: %s → %s", ErrInvalidTransition, t.status, to)
	}
	now := time.Now()
	t.status = to
	if to == TaskStatusRunning {
		t.startedAt = &now
	}
	if to.IsTerminal() {
		t.finishedAt = &now
		t.failReason = reason
	}
	return nil
}

// SetTotalFiles 更新输入文件总数（Pending 登记输入时 / Running 目录扫描动态发现）。
// P1.3 整改 D3：AddInputs 后总输入数必须立即正确且持久化，故放行 Pending；
// 终态冻结，不接受更新。
func (t *ScanTask) SetTotalFiles(n int) error {
	if t.status != TaskStatusPending && t.status != TaskStatusRunning {
		return fmt.Errorf("%w: 仅 Pending/Running 可更新 total_files，当前 %s", ErrInvalidTransition, t.status)
	}
	if n < 0 {
		return fmt.Errorf("%w: total_files 不能为负", ErrInvalidArgument)
	}
	if n > 0 && n < t.scannedFiles {
		return fmt.Errorf("%w: total_files 不能小于已扫描数", ErrInvalidArgument)
	}
	t.totalFiles = n
	return nil
}

// SetWarnings 记录扫描/解析告警（Pending/Running 可写；终态冻结）。
func (t *ScanTask) SetWarnings(warnings []string) error {
	if t.status != TaskStatusPending && t.status != TaskStatusRunning {
		return fmt.Errorf("%w: 仅 Pending/Running 可更新告警，当前 %s", ErrInvalidTransition, t.status)
	}
	t.warnings = cloneStrings(warnings)
	return nil
}

// Warnings 返回告警副本。
func (t *ScanTask) Warnings() []string { return cloneStrings(t.warnings) }

func cloneStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

// RecordProgress 记录进度快照（绝对值，仅 Running 期间）。终态后进度冻结。
func (t *ScanTask) RecordProgress(scannedFiles, rawHits, findings int) error {
	if t.status != TaskStatusRunning {
		return fmt.Errorf("%w: 仅 Running 状态可更新进度，当前 %s", ErrInvalidTransition, t.status)
	}
	if scannedFiles < 0 || rawHits < 0 || findings < 0 {
		return fmt.Errorf("%w: 进度值不能为负", ErrInvalidArgument)
	}
	if t.totalFiles > 0 && scannedFiles > t.totalFiles {
		return fmt.Errorf("%w: scanned_files 不能超过 total_files", ErrInvalidArgument)
	}
	t.scannedFiles = scannedFiles
	t.totalRawHits = rawHits
	t.totalFindings = findings
	return nil
}

// Record 返回持久化载体快照（时间指针深拷贝，B1）。
func (t *ScanTask) Record() ScanTaskRecord {
	return ScanTaskRecord{
		ID:             t.id,
		Name:           t.name,
		Target:         t.target,
		SessionID:      t.sessionID,
		Status:         t.status,
		InputType:      t.inputType,
		InputPath:      t.inputPath,
		CreatedAt:      t.createdAt,
		StartedAt:      clonePtrTime(t.startedAt),
		FinishedAt:     clonePtrTime(t.finishedAt),
		TotalFiles:     t.totalFiles,
		ScannedFiles:   t.scannedFiles,
		TotalRawHits:   t.totalRawHits,
		TotalFindings:  t.totalFindings,
		EngineVersion:  t.engineVersion,
		RuleSetVersion: t.ruleSetVersion,
		ConfigSnapshot: t.configSnapshot,
		FailReason:     t.failReason,
		Warnings:       cloneStrings(t.warnings),
		SchemaVersion:  t.schemaVersion,
	}
}
