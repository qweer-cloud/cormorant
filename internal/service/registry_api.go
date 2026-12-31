package service

import (
	"context"
	"fmt"
	"sort"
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
	Key           domain.DedupKey     `json:"dedup_key"`
	RuleID        string              `json:"rule_id"`
	SourceID      string              `json:"source_id"`
	Value         string              `json:"value"`
	Category      string              `json:"category,omitempty"`
	Severity      domain.Severity     `json:"severity,omitempty"`
	FirstSeen     time.Time           `json:"first_seen"`
	LastSeen      time.Time           `json:"last_seen"`
	SeenCount     int                 `json:"seen_count"`
	FirstTaskID   domain.TaskID       `json:"first_task_id,omitempty"`
	LastTaskID    domain.TaskID       `json:"last_task_id,omitempty"`
	LastFindingID domain.FindingID    `json:"last_finding_id,omitempty"`
	Verdict       domain.Verdict      `json:"verdict"` // 生效真实性（人优先）
	AIVerdict     domain.Verdict      `json:"ai_verdict"`
	AINote        string              `json:"ai_note,omitempty"`
	HumanVerdict  domain.Verdict      `json:"human_verdict,omitempty"`
	HumanNote     string              `json:"human_note,omitempty"`
	ReportStatus  domain.ReportStatus `json:"report_status"`
	EvidenceRef   string              `json:"evidence_ref,omitempty"`
	// GroupKey 等价类代表键（组内最小键）：同一 finding 在多个来源文件
	// 出现时每来源一个 dedup_key，互为等价，状态操作传任意一个作用于
	// 整组；SourceCount 为组内来源数。双状态字段为整组合并值。
	GroupKey       domain.DedupKey `json:"group_key,omitempty"`
	SourceCount    int             `json:"source_count,omitempty"`
	LastEntryIndex *int            `json:"last_entry_index,omitempty"`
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

// ---- 等价类（同一 finding 的多来源键）----
//
// dedup_key 含来源：同一端点在 6 个文件出现 = 6 个键、6 行注册表。
// 但双状态（真实性/报告进度）是对"这个发现"的判断，不是对某个文件
// 出现位置的判断，逐键独立状态只会制造"传哪个键"的歧义和状态漂移。
// 因此状态操作按等价类处理：经 finding_dedup_links 共享同一 finding
// 的键互为等价（传递闭包，覆盖重扫新增来源），传任意一个作用于整组，
// 读取返回整组合并状态。键本身不改：来源仍进键，不同目标/不同文件
// 的同名路径不会被误合并（规范键 hash(rule+value) 会把两所学校同名
// /Logon.do 并成一条，那是错的）；旧库已标记状态原样保留，组内冲突
// 按合并规则读（见 mergeGroupState），下一次标记整组写齐自愈。

// expandKeyGroup 把入参键展开为等价类全集（排序后返回，确定性）。
func expandKeyGroup(ctx context.Context, uow domain.UnitOfWork, keys []domain.DedupKey) ([]domain.DedupKey, error) {
	seen := map[domain.DedupKey]bool{}
	seenFinding := map[domain.FindingID]bool{}
	queue := dedupeKeys(keys)
	for len(queue) > 0 {
		key := queue[0]
		queue = queue[1:]
		if seen[key] {
			continue
		}
		seen[key] = true
		if len(seen) > 10000 {
			return nil, fmt.Errorf("%w: 等价类键数异常（>10000），拒绝展开", domain.ErrInvalidArgument)
		}
		fids, err := uow.Registry().FindingsByKey(ctx, key)
		if err != nil {
			return nil, err
		}
		for _, fid := range fids {
			if seenFinding[fid] {
				continue
			}
			seenFinding[fid] = true
			ks, err := uow.Registry().KeysByFinding(ctx, fid)
			if err != nil {
				return nil, err
			}
			queue = append(queue, ks...)
		}
	}
	out := make([]domain.DedupKey, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

// groupRecords 取等价类全部注册表行（键不存在时 ErrNotFound，与单键语义一致）。
func groupRecords(ctx context.Context, uow domain.UnitOfWork, keys []domain.DedupKey) ([]domain.DedupKey, []domain.RegistryRecord, error) {
	group, err := expandKeyGroup(ctx, uow, keys)
	if err != nil {
		return nil, nil, err
	}
	recs := make([]domain.RegistryRecord, 0, len(group))
	for _, k := range group {
		rec, err := uow.Registry().Get(ctx, k)
		if err != nil {
			return nil, nil, err
		}
		recs = append(recs, *rec)
	}
	return group, recs, nil
}

// partitionGroups 把入参键按等价类分组（同组键只出现一次），
// 每组返回展开后的键集与行。批量标记多个不同发现时逐组判规则，
// 不能把不同发现的合并状态混在一起判。
func partitionGroups(ctx context.Context, uow domain.UnitOfWork, keys []domain.DedupKey) ([][]domain.DedupKey, [][]domain.RegistryRecord, error) {
	var groups [][]domain.DedupKey
	var allRecs [][]domain.RegistryRecord
	claimed := map[domain.DedupKey]bool{}
	for _, k := range dedupeKeys(keys) {
		if claimed[k] {
			continue
		}
		group, recs, err := groupRecords(ctx, uow, []domain.DedupKey{k})
		if err != nil {
			return nil, nil, err
		}
		for _, gk := range group {
			claimed[gk] = true
		}
		groups = append(groups, group)
		allRecs = append(allRecs, recs)
	}
	return groups, allRecs, nil
}

// reportRank 报告进度合并排序：越靠后越"已推进"，终态最高。
func reportRank(s domain.ReportStatus) int {
	switch s {
	case domain.ReportReady:
		return 1
	case domain.ReportSubmitted:
		return 2
	case domain.ReportAccepted, domain.ReportRejected, domain.ReportDuplicate:
		return 3
	}
	return 0
}

// mergeGroupState 合并等价类双状态（旧库组内冲突时的确定性读法）：
// 人的裁决取最近一次（人优先于 AI 的既有规则不变），AI 标记取最近
// 一次，报告进度取推进最远者（已提交不能被同组未提交行拉回）。
func mergeGroupState(recs []domain.RegistryRecord) (ai, human domain.Verdict, report domain.ReportStatus) {
	var aiAt, humanAt, reportAt *time.Time
	report = domain.ReportNone
	for _, r := range recs {
		if r.AIVerdict != "" && (aiAt == nil || (r.AIVerdictAt != nil && r.AIVerdictAt.After(*aiAt))) {
			ai, aiAt = r.AIVerdict, r.AIVerdictAt
		}
		if r.HumanVerdict != "" && (humanAt == nil || (r.HumanVerdictAt != nil && r.HumanVerdictAt.After(*humanAt))) {
			human, humanAt = r.HumanVerdict, r.HumanVerdictAt
		}
		if reportRank(r.ReportStatus) > reportRank(report) ||
			(reportRank(r.ReportStatus) == reportRank(report) && r.ReportStatusAt != nil &&
				(reportAt == nil || r.ReportStatusAt.After(*reportAt))) {
			report, reportAt = r.ReportStatus, r.ReportStatusAt
		}
	}
	if ai == "" {
		ai = domain.VerdictPending
	}
	return ai, human, report
}

// applyGroupState 把合并状态写进 DTO（GroupKey/SourceCount 一并填）。
func applyGroupState(dto *RegistryDTO, group []domain.DedupKey, recs []domain.RegistryRecord) {
	ai, human, report := mergeGroupState(recs)
	dto.AIVerdict, dto.HumanVerdict, dto.ReportStatus = ai, human, report
	dto.Verdict = ai
	if human != "" {
		dto.Verdict = human
	}
	if len(group) > 0 {
		dto.GroupKey = group[0]
		dto.SourceCount = len(group)
	}
	for _, r := range recs {
		if dto.EvidenceRef == "" && r.EvidenceRef != "" {
			dto.EvidenceRef = r.EvidenceRef
		}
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
			dto := registryDTO(r)
			group, grecs, err := groupRecords(ctx, uow, []domain.DedupKey{r.Key})
			if err != nil {
				return err
			}
			applyGroupState(&dto, group, grecs)
			out = append(out, dto)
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
		group, grecs, err := groupRecords(ctx, uow, []domain.DedupKey{key})
		if err != nil {
			return err
		}
		applyGroupState(&d, group, grecs)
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
		// 等价类展开：传任意一个来源键，整组一起标记。
		groups, allRecs, err := partitionGroups(ctx, uow, keys)
		if err != nil {
			return err
		}
		if verdict == domain.VerdictConfirmed {
			for gi, grecs := range allRecs {
				hasEvidence := false
				for _, r := range grecs {
					if r.EvidenceRef != "" {
						hasEvidence = true
						break
					}
				}
				if !hasEvidence {
					return fmt.Errorf("%w: dedup_key=%s", ErrConfirmedNeedsEvidence, groups[gi][0])
				}
			}
		}
		for gi, group := range groups {
			grecs := allRecs[gi]
			for i, key := range group {
				rec := &grecs[i]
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
			}
			// 返回 DTO 带等价类字段（GroupKey/SourceCount/合并状态），
			// 与 ListRegistry/GetRegistry 一致，调用方才能按组折叠。
			for i := range group {
				dto := registryDTO(grecs[i])
				applyGroupState(&dto, group, grecs)
				out = append(out, dto)
			}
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
		// 等价类展开：流转合法性逐组按合并进度判，整组一起写。
		groups, allRecs, err := partitionGroups(ctx, uow, keys)
		if err != nil {
			return err
		}
		for gi, grecs := range allRecs {
			_, _, merged := mergeGroupState(grecs)
			if merged != status && !domain.CanTransitionReport(merged, status) {
				return fmt.Errorf("%w: report_status %s -> %s 不合法（dedup_key=%s）",
					domain.ErrInvalidTransition, merged, status, groups[gi][0])
			}
		}
		for gi, group := range groups {
			grecs := allRecs[gi]
			for i, key := range group {
				rec := &grecs[i]
				from := rec.ReportStatus
				rec.ReportStatus, rec.ReportStatusAt = status, &now
				if err := uow.Registry().Save(ctx, *rec); err != nil {
					return err
				}
				if err := s.audit(uow, ctx, domain.AuditFindingReportChanged, "finding_registry", string(key),
					map[string]string{"via": via, "from": string(from), "to": string(status)}); err != nil {
					return err
				}
			}
			// 同 MarkVerdict：返回带等价类字段，视图与 list 一致。
			for i := range group {
				dto := registryDTO(grecs[i])
				applyGroupState(&dto, group, grecs)
				out = append(out, dto)
			}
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
