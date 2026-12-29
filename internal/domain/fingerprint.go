package domain

import (
	"fmt"
	"time"
)

// Fingerprint 是跨任务稳定的规则内关联键（HMAC 指纹）。
//
// 公式（P1.1 normalize 实现）：HMAC-SHA256(local_secret,
// rule_id || "\x00" || norm_version || "\x00" || normalized_value) 取前 16 字节 hex。
// 保留 rule_id 参与计算：同值不同规则生成不同指纹，防止不同类型敏感数据误合并；
// 跨规则凭据关联是 P2 的 Credential Fingerprint，不得从本公式删除 rule_id。
//
// 可变性：累计字段（total_hits/last_seen/last_task_id）可经 RecordHit 更新；
// first_seen/first_task_id 创建后不改写。指针字段为空字符串表示无
// （task rm 时经 ClearTaskPointers 置空，不设外键——历史指针标签）。
type Fingerprint struct {
	value       FingerprintValue
	ruleID      string
	normVersion int
	firstSeen   time.Time
	lastSeen    time.Time
	totalHits   int
	firstTaskID TaskID
	lastTaskID  TaskID
}

// FingerprintRecord 是 Fingerprint 的持久化载体。
type FingerprintRecord struct {
	Value       FingerprintValue
	RuleID      string
	NormVersion int
	FirstSeen   time.Time
	LastSeen    time.Time
	TotalHits   int
	FirstTaskID TaskID
	LastTaskID  TaskID
}

// NewFingerprint 创建指纹记录（首次命中）。
func NewFingerprint(value FingerprintValue, ruleID string, normVersion int, firstSeen time.Time, firstTaskID TaskID) (*Fingerprint, error) {
	if value == "" {
		return nil, fmt.Errorf("%w: fingerprint 值必填", ErrInvalidArgument)
	}
	if ruleID == "" {
		return nil, fmt.Errorf("%w: rule_id 必填", ErrInvalidArgument)
	}
	if normVersion < 1 {
		return nil, fmt.Errorf("%w: norm_version 必须 ≥1", ErrInvalidArgument)
	}
	if firstSeen.IsZero() {
		return nil, fmt.Errorf("%w: first_seen 必填", ErrInvalidArgument)
	}
	if firstTaskID == "" {
		return nil, fmt.Errorf("%w: first_task_id 必填", ErrInvalidArgument)
	}
	return &Fingerprint{
		value:       value,
		ruleID:      ruleID,
		normVersion: normVersion,
		firstSeen:   firstSeen,
		lastSeen:    firstSeen,
		totalHits:   1,
		firstTaskID: firstTaskID,
		lastTaskID:  firstTaskID,
	}, nil
}

// FingerprintFromRecord 从持久化载体重建。
func FingerprintFromRecord(r FingerprintRecord) (*Fingerprint, error) {
	if r.Value == "" {
		return nil, fmt.Errorf("%w: fingerprint 值必填", ErrInvalidArgument)
	}
	if r.RuleID == "" {
		return nil, fmt.Errorf("%w: rule_id 必填", ErrInvalidArgument)
	}
	if r.NormVersion < 1 {
		return nil, fmt.Errorf("%w: norm_version 必须 ≥1", ErrInvalidArgument)
	}
	if r.TotalHits < 1 {
		return nil, fmt.Errorf("%w: total_hits 必须 ≥1", ErrInvalidArgument)
	}
	if !r.FirstSeen.IsZero() && !r.LastSeen.IsZero() && r.LastSeen.Before(r.FirstSeen) {
		return nil, fmt.Errorf("%w: last_seen 不得早于 first_seen", ErrInvalidArgument)
	}
	if r.FirstSeen.IsZero() || r.LastSeen.IsZero() {
		return nil, fmt.Errorf("%w: first_seen/last_seen 必填", ErrInvalidArgument)
	}
	return &Fingerprint{
		value:       r.Value,
		ruleID:      r.RuleID,
		normVersion: r.NormVersion,
		firstSeen:   r.FirstSeen,
		lastSeen:    r.LastSeen,
		totalHits:   r.TotalHits,
		firstTaskID: r.FirstTaskID,
		lastTaskID:  r.LastTaskID,
	}, nil
}

// Value 返回指纹值。
func (f *Fingerprint) Value() FingerprintValue { return f.value }

// RecordHit 记录一次命中：total_hits++，刷新 last_seen/last_task_id。
// first_seen/first_task_id 不改写。
func (f *Fingerprint) RecordHit(at time.Time, taskID TaskID) error {
	return f.RecordHits(at, taskID, 1)
}

// RecordHits 记录 count 次命中：total_hits 按实际命中数累计（B14），
// last_seen 只前进不倒退，taskID 为空时保留既有 last_task_id。
func (f *Fingerprint) RecordHits(at time.Time, taskID TaskID, count int) error {
	if at.IsZero() {
		return fmt.Errorf("%w: 命中时间必填", ErrInvalidArgument)
	}
	if count < 1 {
		return fmt.Errorf("%w: 命中数必须 ≥1", ErrInvalidArgument)
	}
	f.totalHits += count
	if at.After(f.lastSeen) {
		f.lastSeen = at
	}
	if taskID != "" {
		f.lastTaskID = taskID
	}
	return nil
}

// ClearTaskPointers 在 task rm 时把指向该任务的历史指针置空。
// 指纹行本身保留（共享实体，独立生命周期）。
func (f *Fingerprint) ClearTaskPointers(taskID TaskID) {
	if f.firstTaskID == taskID {
		f.firstTaskID = ""
	}
	if f.lastTaskID == taskID {
		f.lastTaskID = ""
	}
}

// Record 返回持久化载体快照。
func (f *Fingerprint) Record() FingerprintRecord {
	return FingerprintRecord{
		Value:       f.value,
		RuleID:      f.ruleID,
		NormVersion: f.normVersion,
		FirstSeen:   f.firstSeen,
		LastSeen:    f.lastSeen,
		TotalHits:   f.totalHits,
		FirstTaskID: f.firstTaskID,
		LastTaskID:  f.lastTaskID,
	}
}
