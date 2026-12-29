package service

import (
	"fmt"

	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/fingerprint"
)

// buildFindingBundle 把一条 engine.Finding（已按指纹聚合、含多 Location）
// 组装为一条 domain.Finding + 多条 domain.Evidence。
//
// 只组装不写库。Raw-First：Value 直接取引擎原始发现值 ef.Value，Evidence 的
// Context / ReqURL 直接取 loc.Context / loc.ReqURL，不做任何脱敏或二次掩码；
// Normalized 仅用于 HMAC 指纹计算（不持久化为 Finding.Value）。
func (s *Service) buildFindingBundle(taskID domain.TaskID, bySource map[string]inputRef, ef *engine.Finding) (*findingBundle, error) {
	if ef == nil {
		return nil, nil
	}
	norm := ef.Normalized
	if norm == "" {
		norm = fingerprint.Normalize(ef.Value)
	}
	if fingerprint.Normalize(norm) == "" {
		// B15：无有效规范化值无法计算 HMAC——显式返回哨兵由调用方计数+告警，
		// 不再静默丢弃（session 有、DB 无的撕裂）。
		return nil, ErrFindingDropped
	}
	fpVal, err := s.fp.Compute(ef.RuleID, fingerprint.Normalize(norm))
	if err != nil {
		return nil, fmt.Errorf("service: 指纹计算失败 rule=%s: %w", ef.RuleID, err)
	}

	sev := baselineSeverity(ef.RuleID, ef.Placeholder, ef.Tentative)
	val := baselineValidation(ef.RuleID, ef.Tentative)
	tier := domain.Tier(ef.Tier)
	if !tier.Valid() {
		// B15：非法 Tier 不静默改写为 C 冒充已知分级，显式报错暴露引擎缺陷。
		return nil, fmt.Errorf("%w: 引擎产出未知 tier %q", domain.ErrInvalidArgument, ef.Tier)
	}

	srcHint := ""
	partHint := ""
	if len(ef.Locations) > 0 {
		partHint = ef.Locations[0].Part
		srcHint = ef.Locations[0].Source
		// X2：Source 已是 ScanInput.ID 键；暴露面启发用展示路径，不用身份键。
		if bySource != nil {
			if ref, ok := bySource[srcHint]; ok && ref.path != "" {
				srcHint = ref.path
			}
		}
	}

	f, err := domain.NewFinding(domain.FindingOption{
		TaskID:             taskID,
		FingerprintID:      fpVal,
		RuleID:             ef.RuleID,
		Category:           categoryOrRule(ef.Type, ef.RuleID),
		Tier:               tier,
		MatchConfidence:    ef.Confidence,
		Severity:           sev,
		ValidationStatus:   val,
		ExposureContext:    baselineExposureFor(srcHint, partHint),
		Value:              ef.Value,
		Meta:               ef.Meta,
		Placeholder:        ef.Placeholder,
		Tentative:          ef.Tentative,
		Description:        ef.Description,
		HitCount:           ef.Count,
		LocationsTruncated: ef.LocationsTruncated,
	})
	if err != nil {
		return nil, err
	}

	bundle := &findingBundle{finding: f, normalized: fingerprint.Normalize(norm)}
	for _, loc := range ef.Locations {
		// Y2-a：loc.Source 即进入引擎前绑定的 ScanInput.ID；只按唯一身份查表，
		// 不做 Path/内容推断。查不到即内部一致性错误，拒绝写入空 InputID 证据。
		var ref inputRef
		ok := false
		if bySource != nil {
			ref, ok = bySource[loc.Source]
		}
		if !ok || ref.id == "" {
			return nil, fmt.Errorf("service: 证据来源未绑定 ScanInput 身份: source=%q", loc.Source)
		}
		part := domain.EvidencePart(loc.Part)
		if part == "" {
			part = domain.PartText
		}
		ev, err := domain.NewEvidence(f, domain.EvidenceOption{
			InputID:      ref.id,
			Path:         loc.Path,
			SourceSHA256: ref.sha256,
			EntryIndex:   loc.EntryIndex,
			ReqMethod:    loc.ReqMethod,
			ReqURL:       loc.ReqURL,
			RespStatus:   loc.RespStatus,
			MimeType:     loc.MimeType,
			Part:         part,
			JSONPath:     loc.JSONPath,
			Line:         loc.Line,
			Column:       loc.Column,
			ByteOffset:   loc.ByteOffset,
			Context:      loc.Context,
			RuleID:       ef.RuleID,
		})
		if err != nil {
			return nil, err
		}
		bundle.evidence = append(bundle.evidence, ev)
		// 注册表观察按去重键去重：同一来源多处命中只计一次出现。
		obs := observationFor(f.Record(), ref.path, ev.Record())
		dup := false
		for _, prev := range bundle.observations {
			if prev.Key == obs.Key {
				dup = true
				break
			}
		}
		if !dup {
			bundle.observations = append(bundle.observations, obs)
		}
	}
	return bundle, nil
}

func categoryOrRule(category, ruleID string) string {
	if category != "" {
		return category
	}
	return ruleID
}
