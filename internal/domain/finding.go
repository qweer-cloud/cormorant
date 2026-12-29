package domain

import (
	"fmt"
	"strings"
	"time"
)

// Finding 是本次扫描的一条发现，按 ScanTask 独立归属（跨任务不共享、不合并）。
//
// 可变性：检测结果字段创建后冻结；仅人工处置状态 status 可经 SetStatus 流转。
// 扫描变化（new/unchanged/changed/disappeared）是 Diff 派生数据，禁止写回本实体。
//
// Raw-First：保存引擎提取到的完整原始值（Value），不做自动掩码；
// value_enc（可选密文，默认 nil）仅用于显式加密保存场景。
type Finding struct {
	id                 FindingID
	taskID             TaskID
	fingerprintID      FingerprintValue
	ruleID             string
	category           string
	tier               Tier
	matchConfidence    int // 匹配可信度 0-100，检测引擎产出
	severity           Severity
	validationStatus   ValidationStatus
	exposureContext    ExposureContext
	status             FindingStatus // 人工处置状态
	value              string
	valueEnc           []byte // 密文，默认 nil；仅显式启用加密保存时写入
	meta               map[string]string
	placeholder        bool
	tentative          bool
	description        string
	hitCount           int  // 过滤后有效命中总数（不受位置上限影响）
	locationsTruncated bool // 位置列表是否因每 Finding 上限被折叠
	foundAt            time.Time
	createdAt          time.Time
}

// FindingOption 创建 Finding 的参数。
//
// 注意：MatchConfidence / Severity / ValidationStatus 是三个独立维度，
// 构造器不互相推导（禁止用 Confidence 推导 Severity）。
type FindingOption struct {
	TaskID           TaskID
	FingerprintID    FingerprintValue
	RuleID           string
	Category         string
	Tier             Tier
	MatchConfidence  int
	Severity         Severity
	ValidationStatus ValidationStatus
	ExposureContext  ExposureContext
	Status           FindingStatus // 空则默认 open
	Value            string        // 完整原始发现值
	ValueEnc         []byte        // 默认 nil
	Meta             map[string]string
	Placeholder      bool
	Tentative        bool
	Description      string
	// HitCount 过滤后的有效命中总数；LocationsTruncated 标记位置列表被上限折叠。
	// 0 表示未提供（兼容旧调用方/旧库行，读取时可按证据条数回退）。
	HitCount           int
	LocationsTruncated bool
	FoundAt            time.Time // 空则取当前时间
}

// FindingRecord 是 Finding 的持久化载体。原始值保存在 Value 字段。
type FindingRecord struct {
	ID                 FindingID
	TaskID             TaskID
	FingerprintID      FingerprintValue
	RuleID             string
	Category           string
	Tier               Tier
	MatchConfidence    int
	Severity           Severity
	ValidationStatus   ValidationStatus
	ExposureContext    ExposureContext
	Status             FindingStatus
	Value              string
	ValueEnc           []byte
	Meta               map[string]string
	Placeholder        bool
	Tentative          bool
	Description        string
	HitCount           int
	LocationsTruncated bool
	FoundAt            time.Time
	CreatedAt          time.Time
}

// NewFinding 创建 Finding，初始人工处置状态默认 open。
func NewFinding(opt FindingOption) (*Finding, error) {
	if opt.TaskID == "" {
		return nil, fmt.Errorf("%w: task_id 必填", ErrInvalidArgument)
	}
	if opt.FingerprintID == "" {
		return nil, fmt.Errorf("%w: fingerprint_id 必填", ErrInvalidArgument)
	}
	if opt.RuleID == "" {
		return nil, fmt.Errorf("%w: rule_id 必填", ErrInvalidArgument)
	}
	if !opt.Tier.Valid() {
		return nil, fmt.Errorf("%w: 未知 tier %q", ErrInvalidArgument, opt.Tier)
	}
	if opt.MatchConfidence < 0 || opt.MatchConfidence > 100 {
		return nil, fmt.Errorf("%w: match_confidence 必须在 0-100", ErrInvalidArgument)
	}
	if opt.HitCount < 0 {
		return nil, fmt.Errorf("%w: hit_count 不能为负", ErrInvalidArgument)
	}
	if !opt.Severity.Valid() {
		return nil, fmt.Errorf("%w: 未知 severity %q", ErrInvalidArgument, opt.Severity)
	}
	if !opt.ValidationStatus.Valid() {
		return nil, fmt.Errorf("%w: 未知 validation_status %q", ErrInvalidArgument, opt.ValidationStatus)
	}
	if opt.ExposureContext != "" && !opt.ExposureContext.Valid() {
		return nil, fmt.Errorf("%w: 未知 exposure_context %q", ErrInvalidArgument, opt.ExposureContext)
	}
	status := opt.Status
	if status == "" {
		status = FindingOpen
	}
	if !status.Valid() {
		return nil, fmt.Errorf("%w: 未知 status %q", ErrInvalidArgument, status)
	}
	if opt.Value == "" {
		return nil, fmt.Errorf("%w: value 必填", ErrInvalidArgument)
	}
	foundAt := opt.FoundAt
	if foundAt.IsZero() {
		foundAt = time.Now()
	}
	return &Finding{
		id:                 FindingID(NewULID()),
		taskID:             opt.TaskID,
		fingerprintID:      opt.FingerprintID,
		ruleID:             opt.RuleID,
		category:           opt.Category,
		tier:               opt.Tier,
		matchConfidence:    opt.MatchConfidence,
		severity:           opt.Severity,
		validationStatus:   opt.ValidationStatus,
		exposureContext:    opt.ExposureContext,
		status:             status,
		value:              opt.Value,
		valueEnc:           cloneBytes(opt.ValueEnc), // B1：输入隔离
		meta:               copyMeta(opt.Meta),
		placeholder:        opt.Placeholder,
		description:        opt.Description,
		tentative:          opt.Tentative,
		hitCount:           opt.HitCount,
		locationsTruncated: opt.LocationsTruncated,
		foundAt:            foundAt,
		createdAt:          time.Now(),
	}, nil
}

// FindingFromRecord 从持久化载体重建（仓储加载用）。
// 返回数据库中实际保存的内容（含旧库历史掩码文本），不做二次掩码也不伪造恢复。
// 严格版：新写入路径（Create 前校验）必须用它，未知枚举一律拒绝。
func FindingFromRecord(r FindingRecord) (*Finding, error) {
	return findingFromRecord(r)
}

// FindingFromLegacyRecord 从旧库/既有持久化行重建 Finding（读取用）。
//
// 与严格版的唯一差别：exposure_context 做旧值规范化——合法值原样保留；
// 旧枚举 "public" 映射为 ExposurePublicResponse；其余未知值映射为空
// （未知，调用方按未知处理），不因一行旧枚举让整表读取失败，
// 也不把未知值伪造成某个具体暴露面。其余校验与严格版一致。
// 数据库中存储的原文不被改写；规范化只发生在读取重建时。
func FindingFromLegacyRecord(r FindingRecord) (*Finding, error) {
	r.ExposureContext = normalizeLegacyExposure(r.ExposureContext)
	return findingFromRecord(r)
}

// normalizeLegacyExposure 旧 exposure_context 值规范化（见 FindingFromLegacyRecord）。
func normalizeLegacyExposure(e ExposureContext) ExposureContext {
	v := ExposureContext(strings.ToLower(strings.TrimSpace(string(e))))
	switch {
	case v == "":
		return ""
	case v.Valid():
		return v
	case v == "public":
		return ExposurePublicResponse
	default:
		return ""
	}
}

func findingFromRecord(r FindingRecord) (*Finding, error) {
	if r.ID == "" {
		return nil, fmt.Errorf("%w: finding id 必填", ErrInvalidArgument)
	}
	if r.TaskID == "" {
		return nil, fmt.Errorf("%w: task_id 必填", ErrInvalidArgument)
	}
	if r.FingerprintID == "" {
		return nil, fmt.Errorf("%w: fingerprint_id 必填", ErrInvalidArgument)
	}
	if r.RuleID == "" {
		return nil, fmt.Errorf("%w: rule_id 必填", ErrInvalidArgument)
	}
	if !r.Tier.Valid() {
		return nil, fmt.Errorf("%w: 未知 tier %q", ErrInvalidArgument, r.Tier)
	}
	if r.MatchConfidence < 0 || r.MatchConfidence > 100 {
		return nil, fmt.Errorf("%w: match_confidence 必须在 0-100", ErrInvalidArgument)
	}
	if r.HitCount < 0 {
		return nil, fmt.Errorf("%w: hit_count 不能为负", ErrInvalidArgument)
	}
	if !r.Severity.Valid() {
		return nil, fmt.Errorf("%w: 未知 severity %q", ErrInvalidArgument, r.Severity)
	}
	if !r.ValidationStatus.Valid() {
		return nil, fmt.Errorf("%w: 未知 validation_status %q", ErrInvalidArgument, r.ValidationStatus)
	}
	if r.ExposureContext != "" && !r.ExposureContext.Valid() {
		return nil, fmt.Errorf("%w: 未知 exposure_context %q", ErrInvalidArgument, r.ExposureContext)
	}
	if !r.Status.Valid() {
		return nil, fmt.Errorf("%w: 未知 status %q", ErrInvalidArgument, r.Status)
	}
	if r.Value == "" {
		return nil, fmt.Errorf("%w: value 必填", ErrInvalidArgument)
	}
	if r.FoundAt.IsZero() {
		return nil, fmt.Errorf("%w: found_at 必填", ErrInvalidArgument)
	}
	if r.CreatedAt.IsZero() {
		return nil, fmt.Errorf("%w: created_at 必填", ErrInvalidArgument)
	}
	return &Finding{
		id:                 r.ID,
		taskID:             r.TaskID,
		fingerprintID:      r.FingerprintID,
		ruleID:             r.RuleID,
		category:           r.Category,
		tier:               r.Tier,
		matchConfidence:    r.MatchConfidence,
		severity:           r.Severity,
		validationStatus:   r.ValidationStatus,
		exposureContext:    r.ExposureContext,
		status:             r.Status,
		value:              r.Value,
		valueEnc:           cloneBytes(r.ValueEnc), // B1：输入隔离
		meta:               copyMeta(r.Meta),
		placeholder:        r.Placeholder,
		description:        r.Description,
		tentative:          r.Tentative,
		hitCount:           r.HitCount,
		locationsTruncated: r.LocationsTruncated,
		foundAt:            r.FoundAt,
		createdAt:          r.CreatedAt,
	}, nil
}

// ID 返回发现标识。
func (f *Finding) ID() FindingID { return f.id }

// TaskID 返回所属任务（Finding 按任务独立归属）。
func (f *Finding) TaskID() TaskID { return f.taskID }

// Status 返回人工处置状态。
func (f *Finding) Status() FindingStatus { return f.status }

// SetStatus 流转人工处置状态（唯一允许的修改）。
// 合法取值间可任意流转（人工处置语义）；同态空转拒绝。
// 注意：不得用此方法表达扫描变化——那是 Diff 派生数据。
func (f *Finding) SetStatus(s FindingStatus) error {
	if !s.Valid() {
		return fmt.Errorf("%w: 未知 status %q", ErrInvalidArgument, s)
	}
	if s == f.status {
		return fmt.Errorf("%w: status 未变化 (%s)", ErrInvalidTransition, s)
	}
	f.status = s
	return nil
}

// Record 返回持久化载体快照（meta 深拷贝）。
func (f *Finding) Record() FindingRecord {
	return FindingRecord{
		ID:                 f.id,
		TaskID:             f.taskID,
		FingerprintID:      f.fingerprintID,
		RuleID:             f.ruleID,
		Category:           f.category,
		Tier:               f.tier,
		MatchConfidence:    f.matchConfidence,
		Severity:           f.severity,
		ValidationStatus:   f.validationStatus,
		ExposureContext:    f.exposureContext,
		Status:             f.status,
		Value:              f.value,
		ValueEnc:           cloneBytes(f.valueEnc), // B1：输出隔离
		Meta:               copyMeta(f.meta),
		Placeholder:        f.placeholder,
		Description:        f.description,
		Tentative:          f.tentative,
		HitCount:           f.hitCount,
		LocationsTruncated: f.locationsTruncated,
		FoundAt:            f.foundAt,
		CreatedAt:          f.createdAt,
	}
}

func copyMeta(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
