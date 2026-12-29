package domain

import (
	"encoding/hex"
	"fmt"
)

// ScanInput 是任务的输入清单项（文件/片段），创建后不可变。
// 生命周期与 Task 绑定，不提供独立删除。
type ScanInput struct {
	id         InputID
	taskID     TaskID
	path       string
	sha256     string
	sizeBytes  *int64
	encoding   InputEncoding
	chunkKind  ChunkKind
	entryIndex *int
}

// ScanInputOption 创建输入清单项的参数。
type ScanInputOption struct {
	Path       string
	SHA256     string
	SizeBytes  *int64
	Encoding   InputEncoding
	ChunkKind  ChunkKind
	EntryIndex *int
}

// ScanInputRecord 是 ScanInput 的持久化载体。
type ScanInputRecord struct {
	ID         InputID
	TaskID     TaskID
	Path       string
	SHA256     string
	SizeBytes  *int64
	Encoding   InputEncoding
	ChunkKind  ChunkKind
	EntryIndex *int
}

func validateSHA256Hex(v string) error {
	if len(v) != 64 {
		return fmt.Errorf("%w: sha256 必须是 64 位十六进制", ErrInvalidArgument)
	}
	if _, err := hex.DecodeString(v); err != nil {
		return fmt.Errorf("%w: sha256 必须是 64 位十六进制", ErrInvalidArgument)
	}
	return nil
}

// NewScanInput 创建输入清单项。
func NewScanInput(taskID TaskID, opt ScanInputOption) (*ScanInput, error) {
	if taskID == "" {
		return nil, fmt.Errorf("%w: task_id 必填", ErrInvalidArgument)
	}
	if opt.Path == "" {
		return nil, fmt.Errorf("%w: path 必填", ErrInvalidArgument)
	}
	if err := validateSHA256Hex(opt.SHA256); err != nil {
		return nil, err
	}
	if opt.Encoding != "" && !opt.Encoding.Valid() {
		return nil, fmt.Errorf("%w: 未知 encoding %q", ErrInvalidArgument, opt.Encoding)
	}
	if opt.ChunkKind != "" && !opt.ChunkKind.Valid() {
		return nil, fmt.Errorf("%w: 未知 chunk_kind %q", ErrInvalidArgument, opt.ChunkKind)
	}
	if err := validateInputLocators(opt.SizeBytes, opt.EntryIndex); err != nil {
		return nil, err
	}
	return &ScanInput{
		id:         InputID(NewULID()),
		taskID:     taskID,
		path:       opt.Path,
		sha256:     opt.SHA256,
		sizeBytes:  clonePtrInt64(opt.SizeBytes), // B1：输入隔离
		encoding:   opt.Encoding,
		chunkKind:  opt.ChunkKind,
		entryIndex: clonePtrInt(opt.EntryIndex), // B1：输入隔离
	}, nil
}

// validateInputLocators 校验定位/大小值域（B7：New* 与 FromRecord 共用）。
func validateInputLocators(sizeBytes *int64, entryIndex *int) error {
	if sizeBytes != nil && *sizeBytes < 0 {
		return fmt.Errorf("%w: size_bytes 不能为负", ErrInvalidArgument)
	}
	if entryIndex != nil && *entryIndex < 0 {
		return fmt.Errorf("%w: entry_index 不能为负", ErrInvalidArgument)
	}
	return nil
}

// ScanInputFromRecord 从持久化载体重建。
// 严格版：新写入路径（Create 前校验）必须用它，sha256 必须是 64 位十六进制。
func ScanInputFromRecord(r ScanInputRecord) (*ScanInput, error) {
	return scanInputFromRecord(r, false)
}

// ScanInputFromLegacyRecord 从旧库/既有持久化行重建输入清单项（读取用）。
//
// 与严格版的唯一差别：sha256 不做 64 位十六进制校验，原样保留旧库
// 存储值（旧版本可能存了截断/占位哈希），不因一行旧哈希让整表读取
// 失败，也不伪造补全哈希。其余校验与严格版一致。旧行实体若再经
// 仓储 Create 写回，仍会被严格版校验拒绝（新写入严格）。
func ScanInputFromLegacyRecord(r ScanInputRecord) (*ScanInput, error) {
	return scanInputFromRecord(r, true)
}

func scanInputFromRecord(r ScanInputRecord, legacy bool) (*ScanInput, error) {
	if r.ID == "" {
		return nil, fmt.Errorf("%w: input id 必填", ErrInvalidArgument)
	}
	if r.TaskID == "" {
		return nil, fmt.Errorf("%w: task_id 必填", ErrInvalidArgument)
	}
	if r.Path == "" {
		return nil, fmt.Errorf("%w: path 必填", ErrInvalidArgument)
	}
	if !legacy {
		if err := validateSHA256Hex(r.SHA256); err != nil {
			return nil, err
		}
	}
	if r.Encoding != "" && !r.Encoding.Valid() {
		return nil, fmt.Errorf("%w: 未知 encoding %q", ErrInvalidArgument, r.Encoding)
	}
	if r.ChunkKind != "" && !r.ChunkKind.Valid() {
		return nil, fmt.Errorf("%w: 未知 chunk_kind %q", ErrInvalidArgument, r.ChunkKind)
	}
	if err := validateInputLocators(r.SizeBytes, r.EntryIndex); err != nil {
		return nil, err
	}
	return &ScanInput{
		id:         r.ID,
		taskID:     r.TaskID,
		path:       r.Path,
		sha256:     r.SHA256,
		sizeBytes:  clonePtrInt64(r.SizeBytes), // B1：不共享 Record 指针
		encoding:   r.Encoding,
		chunkKind:  r.ChunkKind,
		entryIndex: clonePtrInt(r.EntryIndex), // B1
	}, nil
}

// ID 返回标识。
func (s *ScanInput) ID() InputID { return s.id }

// Record 返回持久化载体快照。
func (s *ScanInput) Record() ScanInputRecord {
	var size *int64
	if s.sizeBytes != nil {
		v := *s.sizeBytes
		size = &v
	}
	var entryIdx *int
	if s.entryIndex != nil {
		v := *s.entryIndex
		entryIdx = &v
	}
	return ScanInputRecord{
		ID:         s.id,
		TaskID:     s.taskID,
		Path:       s.path,
		SHA256:     s.sha256,
		SizeBytes:  size,
		Encoding:   s.encoding,
		ChunkKind:  s.chunkKind,
		EntryIndex: entryIdx,
	}
}
