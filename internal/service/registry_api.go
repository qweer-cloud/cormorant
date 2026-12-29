package service

import (
	"context"
	"fmt"
	"strings"
	"time"

	"cormorant/internal/domain"
)

// 跨任务注册表服务层（批次 2）：双状态规则在此强制，不靠 GUI/CLI 约束。
//   - ready 不能手工设，只能经 MarkReportReady（批次 3 门禁专用）写入；
//   - confirmed 必须有关联证据出处（evidence_ref 非空）；
//   - AI 标记与人的裁决分开存，生效真实性以人为准；
//   - 批量标记全有或全无（单事务，任一键不合法整体回滚）。

// MarkActor 标记来源：人的裁决与 AI 标记分开字段存储。
type MarkActor string

const (
	// MarkActorHuman 人的裁决（优先于 AI）。
	MarkActorHuman MarkActor = "human"
	// MarkActorAI AI 标记（不覆盖人的裁决）。
	MarkActorAI MarkActor = "ai"
)

// RegistryDTO 注册表行视图（Raw-First：含完整原始值与规范化来源）。
type RegistryDTO struct {
	Key            domain.DedupKey     `json:"dedup_key"`
	RuleID         string              `json:"rule_id"`
	SourceID       string              `json:"source_id"`
	Value          string              `json:"value"`
	Category       string              `json:"category,omitempty"`
	Severity       domain.Severity     `json:"severity,omitempty"`
	FirstSeen      time.Time           `json:"first_seen"`
	LastSeen       time.Time           `json:"last_seen"`
	SeenCount      int                 `json:"seen_count"`
	FirstTaskID    domain.TaskID       `json:"first_task_id,omitempty"`
	LastTaskID     domain.TaskID       `json:"last_task_id,omitempty"`
	LastFindingID  domain.FindingID    `json:"last_finding_id,omitempty"`
	Verdict        domain.Verdict      `json:"verdict"` // 生效真实性（人优先）
	AIVerdict      domain.Verdict      `json:"ai_verdict"`
	AINote         string              `json:"ai_note,omitempty"`
	HumanVerdict   domain.Verdict      `json:"human_verdict,omitempty"`
	HumanNote      string              `json:"human_note,omitempty"`
	ReportStatus   domain.ReportStatus `json:"report_status"`
	EvidenceRef    string              `json:"evidence_ref,omitempty"`
	LastEntryIndex *int                `json:"last_entry_index,omitempty"`
}

func registryDTO(r domain.RegistryRecord) RegistryDTO {
	return RegistryDTO{
		Key: r.Key, RuleID: r.RuleID, SourceID: r.SourceID, Value: r.Value,
		Category: r.Category, Severity: r.Severity,
		FirstSeen: r.FirstSeen, LastSeen: r.LastSeen, SeenCount: r.SeenCount,
		FirstTaskID: r.FirstTaskID, LastTaskID: r.LastTaskID, LastFindingID: r.LastFindingID,
		Verdict: r.EffectiveVerdict(), AIVerdict: r.AIVerdict, AINote: r.AINote,
		HumanVerdict: r.HumanVerdict, HumanNote: r.HumanNote,
		ReportStatus: r.ReportStatus, EvidenceRef: r.EvidenceRef,
		LastEntryIndex: cloneIntPtr(r.LastEntryIndex),
	}
}

// ListRegistry 查询跨任务注册表（可按生效真实性/报告进度/规则/任务过滤）。
func (s *Service) ListRegistry(ctx context.Context, f domain.RegistryFilter) ([]RegistryDTO, error) {
	var out []RegistryDTO
	err := s.withReadTx(ctx, func(uow domain.UnitOfWork) error {
		recs, err := uow.Registry().List(ctx, f)
		if err != nil {
			return err
		}
		for _, r := range recs {
			out = append(out, registryDTO(r))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// GetRegistry 按去重键取注册表行。
func (s *Service) GetRegistry(ctx context.Context, key domain.DedupKey) (*RegistryDTO, error) {
	var out *RegistryDTO
	err := s.withReadTx(ctx, func(uow domain.UnitOfWork) error {
		rec, err := uow.Registry().Get(ctx, key)
		if err != nil {
			return err
		}
		d := registryDTO(*rec)
		out = &d
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// MarkVerdict 批量标记真实性。actor 决定写 AI 字段还是人的裁决字段；
// 标 confirmed 时每行都必须有关联证据出处，否则整批拒绝。
// 同态重复标记幂等成功（批量操作不因已达目标态失败）。
func (s *Service) MarkVerdict(ctx context.Context, keys []domain.DedupKey, verdict domain.Verdict, actor MarkActor, note string) ([]RegistryDTO, error) {
	if !verdict.Valid() {
		return nil, fmt.Errorf("%w: 未知 verdict %q", domain.ErrInvalidArgument, verdict)
	}
	if actor != MarkActorHuman && actor != MarkActorAI {
		return nil, fmt.Errorf("%w: 未知标记来源 %q（human/ai）", domain.ErrInvalidArgument, actor)
	}
	if len(dedupeKeys(keys)) == 0 {
		return nil, fmt.Errorf("%w: dedup_keys 不能为空", domain.ErrInvalidArgument)
	}
	var out []RegistryDTO
	err := s.withTx(ctx, func(uow domain.UnitOfWork) error {
		now := time.Now()
		for _, key := range dedupeKeys(keys) {
			rec, err := uow.Registry().Get(ctx, key)
			if err != nil {
				return err
			}
			if verdict == domain.VerdictConfirmed && rec.EvidenceRef == "" {
				return fmt.Errorf("%w: dedup_key=%s", ErrConfirmedNeedsEvidence, key)
			}
			from := rec.EffectiveVerdict()
			if actor == MarkActorHuman {
				rec.HumanVerdict, rec.HumanVerdictAt, rec.HumanNote = verdict, &now, note
			} else {
				rec.AIVerdict, rec.AIVerdictAt, rec.AINote = verdict, &now, note
			}
			if err := uow.Registry().Save(ctx, *rec); err != nil {
				return err
			}
			if err := s.audit(uow, ctx, domain.AuditFindingVerdictChanged, "finding_registry", string(key),
				map[string]string{"actor": string(actor), "from": string(from), "to": string(verdict)}); err != nil {
				return err
			}
			out = append(out, registryDTO(*rec))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// MarkReportStatus 手工批量流转报告进度。ready 在此被拒（只能门禁写入）；
// 流转合法性见 domain.CanTransitionReport；同态幂等成功。
func (s *Service) MarkReportStatus(ctx context.Context, keys []domain.DedupKey, status domain.ReportStatus, note string) ([]RegistryDTO, error) {
	if !status.Valid() {
		return nil, fmt.Errorf("%w: 未知 report_status %q", domain.ErrInvalidArgument, status)
	}
	if status == domain.ReportReady {
		return nil, ErrReportReadyGateOnly
	}
	return s.markReport(ctx, keys, status, "manual")
}

// MarkReportReady 报告就绪门禁专用：把 none 流转为 ready。
//
// 批次 3 的确定性门禁检查全部通过后才允许调用本方法；其他调用方
// （CLI/GUI/MCP 手工标记）必须走 MarkReportStatus，ready 会被拒绝。
// 已是 ready 时幂等成功；其他状态（如 submitted）拒绝回退到 ready。
func (s *Service) MarkReportReady(ctx context.Context, keys []domain.DedupKey, gateNote string) ([]RegistryDTO, error) {
	return s.markReport(ctx, keys, domain.ReportReady, "gate")
}

func (s *Service) markReport(ctx context.Context, keys []domain.DedupKey, status domain.ReportStatus, via string) ([]RegistryDTO, error) {
	if len(dedupeKeys(keys)) == 0 {
		return nil, fmt.Errorf("%w: dedup_keys 不能为空", domain.ErrInvalidArgument)
	}
	var out []RegistryDTO
	err := s.withTx(ctx, func(uow domain.UnitOfWork) error {
		now := time.Now()
		for _, key := range dedupeKeys(keys) {
			rec, err := uow.Registry().Get(ctx, key)
			if err != nil {
				return err
			}
			from := rec.ReportStatus
			if from != status && !domain.CanTransitionReport(from, status) {
				return fmt.Errorf("%w: report_status %s -> %s 不合法（dedup_key=%s）",
					domain.ErrInvalidTransition, from, status, key)
			}
			rec.ReportStatus, rec.ReportStatusAt = status, &now
			if err := uow.Registry().Save(ctx, *rec); err != nil {
				return err
			}
			if err := s.audit(uow, ctx, domain.AuditFindingReportChanged, "finding_registry", string(key),
				map[string]string{"via": via, "from": string(from), "to": string(status)}); err != nil {
				return err
			}
			out = append(out, registryDTO(*rec))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// MarkFindingVerdict 按 Finding 批量标记真实性：解析其关联去重键后标记；
// 旧 Finding 无关联时先按证据回填注册表再标记。
func (s *Service) MarkFindingVerdict(ctx context.Context, findingIDs []domain.FindingID, verdict domain.Verdict, actor MarkActor, note string) ([]RegistryDTO, error) {
	keys, err := s.resolveFindingKeys(ctx, findingIDs)
	if err != nil {
		return nil, err
	}
	return s.MarkVerdict(ctx, keys, verdict, actor, note)
}

// MarkFindingReportStatus 按 Finding 批量流转报告进度（ready 同样被拒）。
func (s *Service) MarkFindingReportStatus(ctx context.Context, findingIDs []domain.FindingID, status domain.ReportStatus, note string) ([]RegistryDTO, error) {
	keys, err := s.resolveFindingKeys(ctx, findingIDs)
	if err != nil {
		return nil, err
	}
	return s.MarkReportStatus(ctx, keys, status, note)
}

// resolveFindingKeys 取 Finding 关联键；无关联（旧库）时回填后返回。
func (s *Service) resolveFindingKeys(ctx context.Context, findingIDs []domain.FindingID) ([]domain.DedupKey, error) {
	if len(findingIDs) == 0 {
		return nil, fmt.Errorf("%w: finding_ids 不能为空", domain.ErrInvalidArgument)
	}
	var keys []domain.DedupKey
	err := s.withTx(ctx, func(uow domain.UnitOfWork) error {
		for _, id := range findingIDs {
			f, err := uow.Findings().Get(ctx, id)
			if err != nil {
				return err
			}
			ks, err := uow.Registry().KeysByFinding(ctx, id)
			if err != nil {
				return err
			}
			if len(ks) == 0 {
				ks, err = s.backfillFinding(ctx, uow, f)
				if err != nil {
					return err
				}
			}
			keys = append(keys, ks...)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return dedupeKeys(keys), nil
}

// BackfillRegistry 为全部无注册表关联的旧 Finding 回填注册表行与关联
// （幂等：已有行只补关联，不累加次数）。返回本次回填的 Finding 数。
// 旧库升级后执行一次即可；新扫描自动登记，无需回填。
func (s *Service) BackfillRegistry(ctx context.Context) (int, error) {
	n := 0
	err := s.withTx(ctx, func(uow domain.UnitOfWork) error {
		findings, err := uow.Findings().List(ctx, domain.FindingFilter{})
		if err != nil {
			return err
		}
		for _, f := range findings {
			ks, err := uow.Registry().KeysByFinding(ctx, f.ID())
			if err != nil {
				return err
			}
			if len(ks) > 0 {
				continue
			}
			if _, err := s.backfillFinding(ctx, uow, f); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// backfillFinding 按 Finding 的证据出处计算去重键并回填注册表。
// 无证据的 Finding 以 unknown:<finding_id> 为来源建行、evidence_ref 为空
// （因此不能标 confirmed）；同一 Finding 只建一次（关联幂等）。
func (s *Service) backfillFinding(ctx context.Context, uow domain.UnitOfWork, f *domain.Finding) ([]domain.DedupKey, error) {
	rec := f.Record()
	evs, err := uow.Evidence().ListByFinding(ctx, f.ID())
	if err != nil {
		return nil, err
	}
	inputs, err := uow.Inputs().ListByTask(ctx, rec.TaskID)
	if err != nil {
		return nil, err
	}
	inputPath := make(map[domain.InputID]string, len(inputs))
	for _, in := range inputs {
		r := in.Record()
		inputPath[r.ID] = r.Path
	}

	var observations []domain.RegistryObservation
	seen := map[domain.DedupKey]bool{}
	for _, ev := range evs {
		er := ev.Record()
		obs := observationFor(rec, inputPath[er.InputID], er)
		if seen[obs.Key] {
			continue
		}
		seen[obs.Key] = true
		observations = append(observations, obs)
	}
	if len(observations) == 0 {
		src := "unknown:" + string(rec.ID)
		observations = append(observations, domain.RegistryObservation{
			Key:    domain.ComputeDedupKey(rec.RuleID, src, rec.Value),
			RuleID: rec.RuleID, SourceID: src, Value: rec.Value,
			Category: rec.Category, Severity: rec.Severity,
			TaskID: rec.TaskID, FindingID: rec.ID, SeenAt: rec.FoundAt, Backfill: true,
		})
	}
	var keys []domain.DedupKey
	for _, obs := range observations {
		obs.Backfill = true
		if err := uow.Registry().Observe(ctx, obs); err != nil {
			return nil, err
		}
		keys = append(keys, obs.Key)
	}
	return keys, nil
}

// observationFor 由 Finding + 一条证据构造注册表观察（扫描落库与回填共用）。
// 来源标识取输入路径（文件/HAR 文件/文本标签）+ HAR entry 事务；
// 偏移与 entry 索引只作辅助字段，不进键。
func observationFor(f domain.FindingRecord, inputPath string, ev domain.EvidenceRecord) domain.RegistryObservation {
	// 真实路径先绝对化再规范化：相对/绝对写法扫同一文件应同键；
	// <text> 等展示标签不是路径，原样保留。
	if inputPath != "" && !strings.HasPrefix(inputPath, "<") {
		inputPath = canonicalPath(inputPath)
	}
	src := domain.SourceIdentity{
		Path:        inputPath,
		EntryMethod: ev.ReqMethod,
		EntryURL:    ev.ReqURL,
		Part:        string(ev.Part),
		EntryIndex:  ev.EntryIndex,
	}
	sourceID := src.Normalized()
	evidenceRef := ""
	if inputPath != "" || ev.ReqURL != "" || ev.Path != "" {
		evidenceRef = sourceID
		if ev.Path != "" && ev.ReqURL == "" {
			// 文件内子路径（如 JSON 路径）补进出处描述，不进键。
			evidenceRef = sourceID + "|" + ev.Path
		}
	}
	return domain.RegistryObservation{
		Key:         domain.ComputeDedupKey(f.RuleID, sourceID, f.Value),
		RuleID:      f.RuleID,
		SourceID:    sourceID,
		Value:       f.Value,
		Category:    f.Category,
		Severity:    f.Severity,
		EvidenceRef: evidenceRef,
		TaskID:      f.TaskID,
		FindingID:   f.ID,
		EntryIndex:  ev.EntryIndex,
		ByteOffset:  ev.ByteOffset,
		SeenAt:      f.FoundAt,
	}
}

func dedupeKeys(keys []domain.DedupKey) []domain.DedupKey {
	seen := map[domain.DedupKey]bool{}
	var out []domain.DedupKey
	for _, k := range keys {
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, k)
	}
	return out
}
