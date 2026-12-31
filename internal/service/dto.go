package service

import (
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/input"
)

// EmptyInputWarning 显式空/纯空白输入的统一告警文案：任务按
// completed 0 findings 完成（与目录全空/二进制/坏 HAR 的失败关闭区分）。
const EmptyInputWarning = "空/纯空白输入，无可分析内容，已按 0 findings 完成"

// CreateTaskRequest 创建扫描任务参数。
type CreateTaskRequest struct {
	Name      string
	Target    string           // 归一化目标分区；空落 unassigned 暂存
	SessionID string           // 创建方会话（MCP 连接），区分同目标多对话
	InputType domain.InputType // 空则按 InputPath/InputPaths 推断
	InputPath string           // 文件/目录/HAR 根路径；text 任务可为空
	// InputPaths 可选：多根路径（按顺序扫描，任一可为文件/目录/HAR）。非空时优先于
	// InputPath；仅本进程内存保存（任务历史仍可查，重启后不恢复执行）。空则使用 InputPath。
	InputPaths     []string
	ConfigSnapshot string // 空则用 Service 默认快照
	TotalFiles     int    // 0 = 未知，扫描中可 SetTotalFiles
	// InitialWarnings 任务启动前已产生的告警（如目录预展开的排除统计）；
	// 扫描时并入任务 warnings 持久化。它同时是「显式全部排除」的标记：
	// 零单元且 resolveInputs 自身无告警（无真实加载失败/跳过/无内容）时
	// 任务 Completed 空结果；只要仍有真实输入失败或被跳过，零单元仍
	// Failed（ErrNoInputs，错误含跳过原因/统计），不因带初始告警而吞成成功。
	InitialWarnings []string
	// ExpandedDirFiles 是 InputPaths 中由目录预展开得到的文件（app 层选项
	// 展开时填写）：其中的空/纯空白文件按目录内无内容跳过，不按显式文件根
	// 的 completed 0 findings 处理。仅本进程内存保存。
	ExpandedDirFiles []string
}

// InputSpec 单条输入清单项。
//
// Text 非空时表示文本载荷：仅 Path/SHA256/大小等元数据进入 ScanInput；扫描提取出的
// 原始 Finding 与 Evidence 内容按 Raw-First 持久化到 findings/evidence 表。
// ChunkKind 只能为空或 ChunkText。Text 为空时表示文件/HAR 清单元数据项：ChunkKind
// 为空视为 ChunkFile，不允许 ChunkText（Z1：空文本输入不被支持）。
type InputSpec struct {
	Path       string
	Text       string
	SHA256     string // 空则对 Text 计算；仅元数据登记时可显式提供
	SizeBytes  *int64
	Encoding   domain.InputEncoding
	ChunkKind  domain.ChunkKind
	EntryIndex *int
	// SubPath 文本载荷内的定位子路径（如 stdin HAR 的条目路径）；仅内存扫描用，不落库。
	SubPath string
	// HTTP/ByteBase 仅文本载荷用：解析层给出的 HTTP 来源语义与原始字节基址；
	// 不落库（Evidence 侧仍持久化由扫描产生的语义字段）。
	HTTP     *input.HTTPMeta
	ByteBase *int64
	// Warnings 是解析层对该文本载荷产生的告警（如部分损坏 HAR），随任务持久化。
	Warnings []string
}

// Progress 任务进度快照（全部来自持久化字段，不塞无关列）。
type Progress struct {
	TotalInputs int               `json:"total_inputs"` // total_files
	Processed   int               `json:"processed"`    // scanned_files
	Status      domain.TaskStatus `json:"status"`
	Findings    int               `json:"findings"` // total_findings
	RawHits     int               `json:"raw_hits"`
}

// TaskSummary 任务摘要（列表/历史）。
type TaskSummary struct {
	ID             domain.TaskID     `json:"id"`
	Name           string            `json:"name"`
	Target         string            `json:"target,omitempty"`
	SessionID      string            `json:"session_id,omitempty"`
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

// TaskDetail 任务详情（状态 + 进度 + 统计 + 失败原因）。
type TaskDetail struct {
	TaskSummary
	ConfigSnapshot string   `json:"config_snapshot,omitempty"`
	SchemaVersion  int      `json:"schema_version"`
	Progress       Progress `json:"progress"`
}

// FindingDTO Finding 查询视图（Raw-First：包含完整原始发现值）。
type FindingDTO struct {
	ID               domain.FindingID        `json:"id"`
	TaskID           domain.TaskID           `json:"task_id"`
	FingerprintID    domain.FingerprintValue `json:"fingerprint_id"`
	RuleID           string                  `json:"rule_id"`
	Category         string                  `json:"category"`
	Tier             domain.Tier             `json:"tier"`
	MatchConfidence  int                     `json:"match_confidence"`
	Severity         domain.Severity         `json:"severity"`
	ValidationStatus domain.ValidationStatus `json:"validation_status"`
	ExposureContext  domain.ExposureContext  `json:"exposure_context,omitempty"`
	Status           domain.FindingStatus    `json:"status"`
	Value            string                  `json:"value"`
	Meta             map[string]string       `json:"meta,omitempty"`
	Placeholder      bool                    `json:"placeholder"`
	Tentative        bool                    `json:"tentative"`
	// HitCount 过滤后的有效命中总数（不受位置上限影响）；0 表示旧库行未记录。
	HitCount           int  `json:"hit_count"`
	LocationsTruncated bool `json:"locations_truncated,omitempty"`
	// CountUnknown/LocationsTruncatedUnknown 表示旧库行缺少完整统计（hit_count=0）。
	CountUnknown              bool      `json:"count_unknown,omitempty"`
	LocationsTruncatedUnknown bool      `json:"locations_truncated_unknown,omitempty"`
	FoundAt                   time.Time `json:"found_at"`
}

// InputDTO 输入清单项视图。
type InputDTO struct {
	ID         domain.InputID       `json:"id"`
	TaskID     domain.TaskID        `json:"task_id"`
	Path       string               `json:"path"`
	SHA256     string               `json:"sha256"`
	SizeBytes  *int64               `json:"size_bytes,omitempty"`
	Encoding   domain.InputEncoding `json:"encoding,omitempty"`
	ChunkKind  domain.ChunkKind     `json:"chunk_kind,omitempty"`
	EntryIndex *int                 `json:"entry_index,omitempty"`
}

func taskSummary(r domain.ScanTaskRecord) TaskSummary {
	return TaskSummary{
		ID:             r.ID,
		Name:           r.Name,
		Target:         r.Target,
		SessionID:      r.SessionID,
		Status:         r.Status,
		InputType:      r.InputType,
		InputPath:      r.InputPath,
		CreatedAt:      r.CreatedAt,
		StartedAt:      cloneTimePtr(r.StartedAt),
		FinishedAt:     cloneTimePtr(r.FinishedAt),
		TotalFindings:  r.TotalFindings,
		TotalRawHits:   r.TotalRawHits,
		TotalFiles:     r.TotalFiles,
		ScannedFiles:   r.ScannedFiles,
		EngineVersion:  r.EngineVersion,
		RuleSetVersion: r.RuleSetVersion,
		FailReason:     r.FailReason,
		Warnings:       cloneStrings(r.Warnings),
	}
}

func taskDetail(r domain.ScanTaskRecord) *TaskDetail {
	return &TaskDetail{
		TaskSummary:    taskSummary(r),
		ConfigSnapshot: r.ConfigSnapshot,
		SchemaVersion:  r.SchemaVersion,
		Progress: Progress{
			TotalInputs: r.TotalFiles,
			Processed:   r.ScannedFiles,
			Status:      r.Status,
			Findings:    r.TotalFindings,
			RawHits:     r.TotalRawHits,
		},
	}
}

func cloneStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneStringMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func findingDTO(f *domain.Finding) FindingDTO {
	r := f.Record()
	return FindingDTO{
		ID:                        r.ID,
		TaskID:                    r.TaskID,
		FingerprintID:             r.FingerprintID,
		RuleID:                    r.RuleID,
		Category:                  r.Category,
		Tier:                      r.Tier,
		MatchConfidence:           r.MatchConfidence,
		Severity:                  r.Severity,
		ValidationStatus:          r.ValidationStatus,
		ExposureContext:           r.ExposureContext,
		Status:                    r.Status,
		Value:                     r.Value,
		Meta:                      cloneStringMap(r.Meta),
		Placeholder:               r.Placeholder,
		Tentative:                 r.Tentative,
		HitCount:                  r.HitCount,
		LocationsTruncated:        r.LocationsTruncated,
		CountUnknown:              r.HitCount <= 0,
		LocationsTruncatedUnknown: r.HitCount <= 0,
		FoundAt:                   r.FoundAt,
	}
}

func inputDTO(in *domain.ScanInput) InputDTO {
	r := in.Record()
	return InputDTO{
		ID:         r.ID,
		TaskID:     r.TaskID,
		Path:       r.Path,
		SHA256:     r.SHA256,
		SizeBytes:  cloneInt64Ptr(r.SizeBytes),
		Encoding:   r.Encoding,
		ChunkKind:  r.ChunkKind,
		EntryIndex: cloneIntPtr(r.EntryIndex),
	}
}

// EvidenceDTO 证据查询视图（Raw-First：包含完整原始上下文与原始请求 URL）。
type EvidenceDTO struct {
	ID           domain.EvidenceID   `json:"id"`
	FindingID    domain.FindingID    `json:"finding_id"`
	TaskID       domain.TaskID       `json:"task_id"`
	InputID      domain.InputID      `json:"input_id"`
	SourceSHA256 string              `json:"source_sha256"`
	EntryIndex   *int                `json:"entry_index,omitempty"`
	ReqMethod    string              `json:"req_method,omitempty"`
	ReqURL       string              `json:"req_url,omitempty"`
	RespStatus   int                 `json:"resp_status,omitempty"`
	MimeType     string              `json:"mime_type,omitempty"`
	Part         domain.EvidencePart `json:"part,omitempty"`
	JSONPath     string              `json:"json_path,omitempty"`
	Line         int                 `json:"line,omitempty"`
	Column       int                 `json:"column,omitempty"`
	ByteOffset   *int64              `json:"byte_offset,omitempty"`
	Context      string              `json:"context,omitempty"`
	RuleID       string              `json:"rule_id,omitempty"`
	FoundAt      time.Time           `json:"found_at"`
}

// FingerprintDTO 指纹聚合查询视图（共享实体，只含指纹与统计元数据）。
type FingerprintDTO struct {
	Value       domain.FingerprintValue `json:"value"`
	RuleID      string                  `json:"rule_id"`
	NormVersion int                     `json:"norm_version"`
	FirstSeen   time.Time               `json:"first_seen"`
	LastSeen    time.Time               `json:"last_seen"`
	TotalHits   int                     `json:"total_hits"`
	FirstTaskID domain.TaskID           `json:"first_task_id,omitempty"`
	LastTaskID  domain.TaskID           `json:"last_task_id,omitempty"`
}

func evidenceDTO(r domain.EvidenceRecord) EvidenceDTO {
	return EvidenceDTO{
		ID:           r.ID,
		FindingID:    r.FindingID,
		TaskID:       r.TaskID,
		InputID:      r.InputID,
		SourceSHA256: r.SourceSHA256,
		EntryIndex:   cloneIntPtr(r.EntryIndex),
		ReqMethod:    r.ReqMethod,
		ReqURL:       r.ReqURL,
		RespStatus:   r.RespStatus,
		MimeType:     r.MimeType,
		Part:         r.Part,
		JSONPath:     r.JSONPath,
		Line:         r.Line,
		Column:       r.Column,
		ByteOffset:   cloneInt64Ptr(r.ByteOffset),
		Context:      r.Context,
		RuleID:       r.RuleID,
		FoundAt:      r.FoundAt,
	}
}

func fingerprintDTO(r domain.FingerprintRecord) FingerprintDTO {
	return FingerprintDTO{
		Value:       r.Value,
		RuleID:      r.RuleID,
		NormVersion: r.NormVersion,
		FirstSeen:   r.FirstSeen,
		LastSeen:    r.LastSeen,
		TotalHits:   r.TotalHits,
		FirstTaskID: r.FirstTaskID,
		LastTaskID:  r.LastTaskID,
	}
}

func cloneTimePtr(p *time.Time) *time.Time {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
