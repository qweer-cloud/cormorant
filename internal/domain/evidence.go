package domain

import (
	"fmt"
	"time"
)

// Evidence 是一条不可变历史证据：出处、定位与完整原始上下文（Raw-First）。
//
// 可变性：创建后完全不可变（字段不导出、无任何修改方法；
// 仓储层亦无 Update/Delete 接口，删除仅随 finding/task/input 级联）。
// 规则升级、重新扫描、置信度变化都不得修改已有 Evidence。
//
// 归属一致性：FindingID/TaskID 在构造时从所属 Finding 绑定，
// 与设计中的复合外键（evidence(finding_id, task_id) → findings(id, task_id)）对应。
type Evidence struct {
	id           EvidenceID
	findingID    FindingID
	taskID       TaskID // 与 finding.task_id 强制一致
	inputID      InputID
	path         string
	sourceSHA256 string
	entryIndex   *int
	reqMethod    string
	reqURL       string
	respStatus   int
	mimeType     string
	part         EvidencePart
	jsonPath     string
	line         int
	column       int
	byteOffset   *int64
	context      string
	ruleID       string
	foundAt      time.Time
}

// EvidenceOption 创建证据的定位参数（归属标识由所属 Finding 绑定，不出现在参数中）。
type EvidenceOption struct {
	InputID      InputID
	Path         string
	SourceSHA256 string
	EntryIndex   *int
	ReqMethod    string
	ReqURL       string
	RespStatus   int
	MimeType     string
	Part         EvidencePart
	JSONPath     string
	Line         int
	Column       int
	ByteOffset   *int64
	Context      string
	RuleID       string
	FoundAt      time.Time // 空则取当前时间
}

// EvidenceRecord 是 Evidence 的持久化载体。
type EvidenceRecord struct {
	ID           EvidenceID
	FindingID    FindingID
	TaskID       TaskID
	InputID      InputID
	Path         string
	SourceSHA256 string
	EntryIndex   *int
	ReqMethod    string
	ReqURL       string
	RespStatus   int
	MimeType     string
	Part         EvidencePart
	JSONPath     string
	Line         int
	Column       int
	ByteOffset   *int64
	Context      string
	RuleID       string
	FoundAt      time.Time
}

// NewEvidence 为指定 Finding 创建证据。FindingID/TaskID 取自 f，
// 从构造上保证归属一致（evidence.task_id 必须等于 finding.task_id）。
// Context 与 ReqURL 原样保留完整原始内容，不做自动掩码。
func NewEvidence(f *Finding, opt EvidenceOption) (*Evidence, error) {
	if f == nil {
		return nil, fmt.Errorf("%w: evidence 必须关联 finding", ErrInvalidArgument)
	}
	if opt.RespStatus != 0 && (opt.RespStatus < 100 || opt.RespStatus > 599) {
		return nil, fmt.Errorf("%w: resp_status 必须为 0 或 100-599", ErrInvalidArgument)
	}
	if opt.Part != "" && !opt.Part.Valid() {
		return nil, fmt.Errorf("%w: 未知 part %q", ErrInvalidArgument, opt.Part)
	}
	if err := validateEvidenceLocators(opt.EntryIndex, opt.ByteOffset, opt.Line, opt.Column); err != nil {
		return nil, err
	}
	foundAt := opt.FoundAt
	if foundAt.IsZero() {
		foundAt = time.Now()
	}
	return &Evidence{
		id:           EvidenceID(NewULID()),
		findingID:    f.id,
		taskID:       f.taskID,
		inputID:      opt.InputID,
		path:         opt.Path,
		sourceSHA256: opt.SourceSHA256,
		entryIndex:   clonePtrInt(opt.EntryIndex), // B1：输入隔离
		reqMethod:    opt.ReqMethod,
		reqURL:       opt.ReqURL,
		respStatus:   opt.RespStatus,
		mimeType:     opt.MimeType,
		part:         opt.Part,
		jsonPath:     opt.JSONPath,
		line:         opt.Line,
		column:       opt.Column,
		byteOffset:   clonePtrInt64(opt.ByteOffset), // B1：输入隔离
		context:      opt.Context,
		ruleID:       opt.RuleID,
		foundAt:      foundAt,
	}, nil
}

// validateEvidenceLocators 校验定位字段值域（B7：New* 与 FromRecord 共用）。
// 行/列/索引/偏移允许 0（表示未知/起始），拒绝负数。
func validateEvidenceLocators(entryIndex *int, byteOffset *int64, line, column int) error {
	if entryIndex != nil && *entryIndex < 0 {
		return fmt.Errorf("%w: entry_index 不能为负", ErrInvalidArgument)
	}
	if byteOffset != nil && *byteOffset < 0 {
		return fmt.Errorf("%w: byte_offset 不能为负", ErrInvalidArgument)
	}
	if line < 0 || column < 0 {
		return fmt.Errorf("%w: line/column 不能为负", ErrInvalidArgument)
	}
	return nil
}

// EvidenceFromRecord 从持久化载体重建（仓储加载用）。
// 返回数据库中实际保存的 ReqURL 与 Context（含旧库历史值），不做二次掩码。
// 复合归属一致性由存储层复合外键兜底，此处校验必填与值域（B7）。
func EvidenceFromRecord(r EvidenceRecord) (*Evidence, error) {
	if r.ID == "" {
		return nil, fmt.Errorf("%w: evidence id 必填", ErrInvalidArgument)
	}
	if r.FindingID == "" {
		return nil, fmt.Errorf("%w: finding_id 必填", ErrInvalidArgument)
	}
	if r.TaskID == "" {
		return nil, fmt.Errorf("%w: task_id 必填", ErrInvalidArgument)
	}
	if r.RespStatus != 0 && (r.RespStatus < 100 || r.RespStatus > 599) {
		return nil, fmt.Errorf("%w: resp_status 必须为 0 或 100-599", ErrInvalidArgument)
	}
	if r.Part != "" && !r.Part.Valid() {
		return nil, fmt.Errorf("%w: 未知 part %q", ErrInvalidArgument, r.Part)
	}
	if r.FoundAt.IsZero() {
		return nil, fmt.Errorf("%w: found_at 必填", ErrInvalidArgument)
	}
	if err := validateEvidenceLocators(r.EntryIndex, r.ByteOffset, r.Line, r.Column); err != nil {
		return nil, err
	}
	return &Evidence{
		id:           r.ID,
		findingID:    r.FindingID,
		taskID:       r.TaskID,
		inputID:      r.InputID,
		path:         r.Path,
		sourceSHA256: r.SourceSHA256,
		entryIndex:   clonePtrInt(r.EntryIndex), // B1：不共享 Record 指针
		reqMethod:    r.ReqMethod,
		reqURL:       r.ReqURL,
		respStatus:   r.RespStatus,
		mimeType:     r.MimeType,
		part:         r.Part,
		jsonPath:     r.JSONPath,
		line:         r.Line,
		column:       r.Column,
		byteOffset:   clonePtrInt64(r.ByteOffset), // B1
		context:      r.Context,
		ruleID:       r.RuleID,
		foundAt:      r.FoundAt,
	}, nil
}

// ID 返回证据标识。
func (e *Evidence) ID() EvidenceID { return e.id }

// BelongsTo 校验证据与 Finding 的归属一致性（复合外键的领域层对应物）。
func (e *Evidence) BelongsTo(f *Finding) bool {
	if f == nil {
		return false
	}
	return e.findingID == f.id && e.taskID == f.taskID
}

// Record 返回持久化载体快照。
func (e *Evidence) Record() EvidenceRecord {
	var entryIdx *int
	if e.entryIndex != nil {
		v := *e.entryIndex
		entryIdx = &v
	}
	var byteOff *int64
	if e.byteOffset != nil {
		v := *e.byteOffset
		byteOff = &v
	}
	return EvidenceRecord{
		ID:           e.id,
		FindingID:    e.findingID,
		TaskID:       e.taskID,
		InputID:      e.inputID,
		Path:         e.path,
		SourceSHA256: e.sourceSHA256,
		EntryIndex:   entryIdx,
		ReqMethod:    e.reqMethod,
		ReqURL:       e.reqURL,
		RespStatus:   e.respStatus,
		MimeType:     e.mimeType,
		Part:         e.part,
		JSONPath:     e.jsonPath,
		Line:         e.line,
		Column:       e.column,
		ByteOffset:   byteOff,
		Context:      e.context,
		RuleID:       e.ruleID,
		FoundAt:      e.foundAt,
	}
}
