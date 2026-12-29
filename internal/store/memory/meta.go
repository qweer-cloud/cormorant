package memory

import (
	"context"
	"fmt"

	"cormorant/internal/domain"
)

// meta.go：与 sqlite 后端一致的 fingerprint key_id 绑定与迁移 API
// （C-04）。memory 无落盘，SecureErase 为无操作（进程内存残留边界见报告）。

const metaFingerprintKeyID = "fingerprint_key_id"

// SecureErase 与 sqlite API 对齐：memory 无磁盘副本，直接成功。
func (s *Store) SecureErase(ctx context.Context) error {
	if s == nil {
		return fmt.Errorf("memory: Store 为空")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return ctx.Err()
}

// BindFingerprintKeys 语义与 sqlite.BindFingerprintKeys 一致。
func (s *Store) BindFingerprintKeys(ctx context.Context, currentID string, retiredIDs []string) error {
	if currentID == "" {
		return fmt.Errorf("%w: current key_id 必填", domain.ErrInvalidArgument)
	}
	u, err := s.Begin(ctx)
	if err != nil {
		return err
	}
	un := u.(*unit)
	unlock, err := un.beginOp(ctx)
	if err != nil {
		_ = u.Rollback()
		return err
	}
	bound := un.w.meta[metaFingerprintKeyID]
	switch {
	case bound == "":
		un.w.meta[metaFingerprintKeyID] = currentID
		for v := range un.w.fingerprints {
			if un.w.fpKeyIDs[v] == "" {
				un.w.fpKeyIDs[v] = currentID
			}
		}
	case bound == currentID:
		for v := range un.w.fingerprints {
			if un.w.fpKeyIDs[v] == "" {
				un.w.fpKeyIDs[v] = bound
			}
		}
	case contains(retiredIDs, bound):
		for v := range un.w.fingerprints {
			if un.w.fpKeyIDs[v] == "" {
				un.w.fpKeyIDs[v] = bound
			}
		}
		un.w.meta[metaFingerprintKeyID] = currentID
	default:
		unlock()
		_ = u.Rollback()
		return fmt.Errorf("%w: 数据绑定 key_id=%s，当前钥=%s 且不在退役钥中（密钥可能已丢失/被替换）",
			ErrKeyMismatch, bound, currentID)
	}
	unlock()
	return u.Commit()
}

// VerifyFingerprintKeys 只读校验绑定。
func (s *Store) VerifyFingerprintKeys(ctx context.Context, currentID string, retiredIDs []string) error {
	bound, err := s.BoundFingerprintKeyID(ctx)
	if err != nil {
		return err
	}
	if bound == "" || bound == currentID || contains(retiredIDs, bound) {
		return nil
	}
	return fmt.Errorf("%w: 数据绑定 key_id=%s，当前钥=%s 且不在退役钥中",
		ErrKeyMismatch, bound, currentID)
}

// BoundFingerprintKeyID 返回绑定 key_id（未绑定为空串）。
func (s *Store) BoundFingerprintKeyID(ctx context.Context) (string, error) {
	if s == nil {
		return "", fmt.Errorf("memory: Store 为空")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.committed.meta[metaFingerprintKeyID], nil
}

// FingerprintKeyStats 按 key_id 统计指纹行数。
func (s *Store) FingerprintKeyStats(ctx context.Context) (map[string]int64, error) {
	if s == nil {
		return nil, fmt.Errorf("memory: Store 为空")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]int64)
	for v := range s.committed.fingerprints {
		out[s.committed.fpKeyIDs[v]]++
	}
	return out, nil
}

func contains(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

// MigrateFingerprint 与 sqlite unit 扩展方法语义一致（轮换后旧→新指纹迁移）。
func (u *unit) MigrateFingerprint(ctx context.Context, oldValue, newValue domain.FingerprintValue) error {
	unlock, err := u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if oldValue == "" || newValue == "" {
		return fmt.Errorf("%w: old/new 指纹必填", domain.ErrInvalidArgument)
	}
	if oldValue == newValue {
		return nil
	}
	old, ok := u.w.fingerprints[oldValue]
	if !ok {
		return domain.ErrNotFound
	}
	oldRec := old.Record()
	if existing, ok := u.w.fingerprints[newValue]; ok {
		er := existing.Record()
		if er.RuleID != oldRec.RuleID {
			return fmt.Errorf("%w: 目标指纹已属 rule %s，源属 rule %s",
				ErrFingerprintCollision, er.RuleID, oldRec.RuleID)
		}
		merged := er
		if oldRec.FirstSeen.Before(er.FirstSeen) {
			merged.FirstSeen = oldRec.FirstSeen
			merged.FirstTaskID = oldRec.FirstTaskID
		}
		if oldRec.LastSeen.After(er.LastSeen) {
			merged.LastSeen = oldRec.LastSeen
			merged.LastTaskID = oldRec.LastTaskID
		}
		merged.TotalHits = er.TotalHits + oldRec.TotalHits
		if oldRec.NormVersion > er.NormVersion {
			merged.NormVersion = oldRec.NormVersion
		}
		mc, err := domain.FingerprintFromRecord(merged)
		if err != nil {
			return err
		}
		u.w.fingerprints[newValue] = mc
	} else {
		nr := oldRec
		nr.Value = newValue
		nc, err := domain.FingerprintFromRecord(nr)
		if err != nil {
			return err
		}
		u.w.fingerprints[newValue] = nc
		u.w.fpKeyIDs[newValue] = u.w.meta[metaFingerprintKeyID]
	}
	for id, f := range u.w.findings {
		rec := f.Record()
		if rec.FingerprintID == oldValue {
			rec.FingerprintID = newValue
			nc, err := domain.FindingFromRecord(rec)
			if err != nil {
				return err
			}
			u.w.findings[id] = nc
		}
	}
	for id, a := range u.w.assets {
		rec := a.Record()
		if rec.FingerprintID == oldValue {
			rec.FingerprintID = newValue
			nc, err := domain.AssetFromRecord(rec)
			if err != nil {
				return err
			}
			u.w.assets[id] = nc
		}
	}
	// relationships 去重（与 sqlite 一致）。
	seen := make(map[string]domain.RelationshipID)
	for id, r := range u.w.relationships {
		rec := r.Record()
		if rec.FromKind == domain.EntityFingerprint && rec.FromID == string(oldValue) {
			rec.FromID = string(newValue)
		}
		if rec.ToKind == domain.EntityFingerprint && rec.ToID == string(oldValue) {
			rec.ToID = string(newValue)
		}
		key := fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%s\x00%s",
			rec.FromKind, rec.FromID, rec.ToKind, rec.ToID, rec.Rel, rec.EvidenceRef)
		if _, dup := seen[key]; dup {
			delete(u.w.relationships, id)
			continue
		}
		seen[key] = id
		nc, err := domain.RelationshipFromRecord(rec)
		if err != nil {
			return err
		}
		u.w.relationships[id] = nc
	}
	delete(u.w.fingerprints, oldValue)
	delete(u.w.fpKeyIDs, oldValue)
	return nil
}
