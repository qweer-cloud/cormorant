package domain

import (
	"fmt"
	"time"
)

// Asset 是资产线索（P2 起使用逻辑，P1 只建模）。
// 只做证据充分的静态关联，禁止凭字符串推断云权限。
//
// 可变性：first_seen 创建后不改写；last_seen/confidence 可更新。
// 标识关联：高敏类型（dsn-host/cloud-account-clue）的 normalized_identifier
// 由上层传入规范化标识或 HMAC 摘要（与指纹体系一致，属于标识关联而非 Finding 值掩码）。
type Asset struct {
	id                   AssetID
	assetType            AssetType
	normalizedIdentifier string
	fingerprintID        FingerprintValue
	firstSeen            time.Time
	lastSeen             time.Time
	confidence           *int
}

// AssetOption 创建资产的参数。
type AssetOption struct {
	Type                 AssetType
	NormalizedIdentifier string
	FingerprintID        FingerprintValue
	FirstSeen            time.Time // 空则取当前时间
	Confidence           *int
}

// AssetRecord 是 Asset 的持久化载体。
type AssetRecord struct {
	ID                   AssetID
	Type                 AssetType
	NormalizedIdentifier string
	FingerprintID        FingerprintValue
	FirstSeen            time.Time
	LastSeen             time.Time
	Confidence           *int
}

// NewAsset 创建资产线索。
func NewAsset(opt AssetOption) (*Asset, error) {
	if !opt.Type.Valid() {
		return nil, fmt.Errorf("%w: 未知 asset_type %q", ErrInvalidArgument, opt.Type)
	}
	if opt.NormalizedIdentifier == "" {
		return nil, fmt.Errorf("%w: normalized_identifier 必填", ErrInvalidArgument)
	}
	if err := validateAssetConfidence(opt.Confidence); err != nil {
		return nil, err
	}
	first := opt.FirstSeen
	if first.IsZero() {
		first = time.Now()
	}
	return &Asset{
		id:                   AssetID(NewULID()),
		assetType:            opt.Type,
		normalizedIdentifier: opt.NormalizedIdentifier,
		fingerprintID:        opt.FingerprintID,
		firstSeen:            first,
		lastSeen:             first,
		confidence:           clonePtrInt(opt.Confidence), // B1：输入隔离
	}, nil
}

// validateAssetConfidence 校验置信度值域（B7：New* 与 FromRecord 共用）。
func validateAssetConfidence(c *int) error {
	if c != nil && (*c < 0 || *c > 100) {
		return fmt.Errorf("%w: confidence 必须在 0-100", ErrInvalidArgument)
	}
	return nil
}

// AssetFromRecord 从持久化载体重建。
func AssetFromRecord(r AssetRecord) (*Asset, error) {
	if r.ID == "" {
		return nil, fmt.Errorf("%w: asset id 必填", ErrInvalidArgument)
	}
	if !r.Type.Valid() {
		return nil, fmt.Errorf("%w: 未知 asset_type %q", ErrInvalidArgument, r.Type)
	}
	if r.NormalizedIdentifier == "" {
		return nil, fmt.Errorf("%w: normalized_identifier 必填", ErrInvalidArgument)
	}
	if r.FirstSeen.IsZero() || r.LastSeen.IsZero() {
		return nil, fmt.Errorf("%w: first_seen/last_seen 必填", ErrInvalidArgument)
	}
	if err := validateAssetConfidence(r.Confidence); err != nil {
		return nil, err
	}
	return &Asset{
		id:                   r.ID,
		assetType:            r.Type,
		normalizedIdentifier: r.NormalizedIdentifier,
		fingerprintID:        r.FingerprintID,
		firstSeen:            r.FirstSeen,
		lastSeen:             r.LastSeen,
		confidence:           clonePtrInt(r.Confidence), // B1：不共享 Record 指针
	}, nil
}

// ID 返回标识。
func (a *Asset) ID() AssetID { return a.id }

// Touch 刷新 last_seen（first_seen 不改写）。
func (a *Asset) Touch(at time.Time) error {
	if at.IsZero() {
		return fmt.Errorf("%w: 时间必填", ErrInvalidArgument)
	}
	a.lastSeen = at
	return nil
}

// SetConfidence 更新置信度（0-100）。
func (a *Asset) SetConfidence(c int) error {
	if c < 0 || c > 100 {
		return fmt.Errorf("%w: confidence 必须在 0-100", ErrInvalidArgument)
	}
	a.confidence = &c
	return nil
}

// Record 返回持久化载体快照。
func (a *Asset) Record() AssetRecord {
	var conf *int
	if a.confidence != nil {
		v := *a.confidence
		conf = &v
	}
	return AssetRecord{
		ID:                   a.id,
		Type:                 a.assetType,
		NormalizedIdentifier: a.normalizedIdentifier,
		FingerprintID:        a.fingerprintID,
		FirstSeen:            a.firstSeen,
		LastSeen:             a.lastSeen,
		Confidence:           conf,
	}
}
