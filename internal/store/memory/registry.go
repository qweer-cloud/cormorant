package memory

import (
	"context"
	"fmt"
	"sort"
	"time"

	"cormorant/internal/domain"
)

// ---- RegistryRepository（跨任务注册表，与 sqlite 语义一致）----

type registryRepo struct{ u *unit }

func (r registryRepo) Observe(ctx context.Context, obs domain.RegistryObservation) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if !obs.Key.Valid() || obs.RuleID == "" {
		return fmt.Errorf("%w: registry observe 需要合法 dedup_key 与 rule_id", domain.ErrInvalidArgument)
	}
	seenAt := obs.SeenAt
	if seenAt.IsZero() {
		seenAt = time.Now()
	}
	_, linked := r.u.w.dedupLinks[dedupLink{obs.FindingID, obs.Key}]
	if obs.FindingID == "" {
		linked = false
	}

	rec, exists := r.u.w.registry[obs.Key]
	switch {
	case !exists:
		rec = domain.RegistryRecord{
			Key: obs.Key, RuleID: obs.RuleID, SourceID: obs.SourceID, Value: obs.Value,
			Category: obs.Category, Severity: obs.Severity,
			FirstSeen: seenAt, LastSeen: seenAt, SeenCount: 1,
			FirstTaskID: obs.TaskID, LastTaskID: obs.TaskID, LastFindingID: obs.FindingID,
			AIVerdict: domain.VerdictPending, ReportStatus: domain.ReportNone,
			EvidenceRef: obs.EvidenceRef,
		}
		if obs.EntryIndex != nil {
			v := *obs.EntryIndex
			rec.LastEntryIndex = &v
		}
		if obs.ByteOffset != nil {
			v := *obs.ByteOffset
			rec.LastByteOffset = &v
		}
	case obs.Backfill || linked:
		// 回填/重复观察不计数、不动 last_seen；只补被清空的展示字段。
		if rec.SourceID == "" {
			rec.SourceID = obs.SourceID
		}
		if rec.Value == "" {
			rec.Value = obs.Value
		}
		if rec.EvidenceRef == "" {
			rec.EvidenceRef = obs.EvidenceRef
		}
		if rec.LastTaskID == "" {
			rec.LastTaskID = obs.TaskID
		}
		if rec.LastFindingID == "" {
			rec.LastFindingID = obs.FindingID
		}
	default:
		rec.SourceID = obs.SourceID
		rec.Value = obs.Value
		rec.Category = obs.Category
		rec.Severity = obs.Severity
		if seenAt.After(rec.LastSeen) {
			rec.LastSeen = seenAt
		}
		rec.SeenCount++
		rec.LastTaskID = obs.TaskID
		rec.LastFindingID = obs.FindingID
		if obs.EvidenceRef != "" {
			rec.EvidenceRef = obs.EvidenceRef
		}
		if obs.EntryIndex != nil {
			v := *obs.EntryIndex
			rec.LastEntryIndex = &v
		}
		if obs.ByteOffset != nil {
			v := *obs.ByteOffset
			rec.LastByteOffset = &v
		}
	}
	r.u.w.registry[obs.Key] = cloneRegistryRecord(rec)
	if obs.FindingID != "" {
		r.u.w.dedupLinks[dedupLink{obs.FindingID, obs.Key}] = obs.TaskID
	}
	return nil
}

func (r registryRepo) Get(ctx context.Context, key domain.DedupKey) (*domain.RegistryRecord, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	rec, ok := r.u.w.registry[key]
	if !ok {
		return nil, domain.ErrNotFound
	}
	out := cloneRegistryRecord(rec)
	return &out, nil
}

func (r registryRepo) List(ctx context.Context, f domain.RegistryFilter) ([]domain.RegistryRecord, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	for name, n := range map[string]int{
		"verdicts": len(f.Verdicts), "report_statuses": len(f.ReportStatuses), "rule_ids": len(f.RuleIDs),
	} {
		if err := checkFilterLen(name, n); err != nil {
			return nil, err
		}
	}
	var out []domain.RegistryRecord
	for _, rec := range r.u.w.registry {
		if len(f.Verdicts) > 0 && !containsVerdict(f.Verdicts, rec.EffectiveVerdict()) {
			continue
		}
		if len(f.ReportStatuses) > 0 && !containsReportStatus(f.ReportStatuses, rec.ReportStatus) {
			continue
		}
		if len(f.RuleIDs) > 0 && !containsStr(f.RuleIDs, rec.RuleID) {
			continue
		}
		if f.TaskID != "" && !r.linkedToTask(rec.Key, f.TaskID) {
			continue
		}
		if f.Target != "" && !r.linkedToTarget(rec.Key, f.Target) {
			continue
		}
		out = append(out, cloneRegistryRecord(rec))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].LastSeen.After(out[j].LastSeen)
		}
		return out[i].Key < out[j].Key
	})
	if err := checkCapped(f.Limit, len(out)); err != nil {
		return nil, err
	}
	if f.Limit > 0 && f.Limit <= maxListRows && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

func (r registryRepo) linkedToTask(key domain.DedupKey, taskID domain.TaskID) bool {
	for link, tid := range r.u.w.dedupLinks {
		if link.key == key && tid == taskID {
			return true
		}
	}
	return false
}

func (r registryRepo) Save(ctx context.Context, rec domain.RegistryRecord) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if err := rec.Validate(); err != nil {
		return err
	}
	cur, ok := r.u.w.registry[rec.Key]
	if !ok {
		return domain.ErrNotFound
	}
	// 与 sqlite 一致：Save 只写双状态字段，统计/展示以 Observe 为准。
	cur.AIVerdict, cur.AIVerdictAt, cur.AINote = rec.AIVerdict, rec.AIVerdictAt, rec.AINote
	cur.HumanVerdict, cur.HumanVerdictAt, cur.HumanNote = rec.HumanVerdict, rec.HumanVerdictAt, rec.HumanNote
	cur.ReportStatus, cur.ReportStatusAt = rec.ReportStatus, rec.ReportStatusAt
	r.u.w.registry[rec.Key] = cloneRegistryRecord(cur)
	return nil
}

func (r registryRepo) KeysByFinding(ctx context.Context, findingID domain.FindingID) ([]domain.DedupKey, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	var out []domain.DedupKey
	for link := range r.u.w.dedupLinks {
		if link.findingID == findingID {
			out = append(out, link.key)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

func (r registryRepo) FindingsByKey(ctx context.Context, key domain.DedupKey) ([]domain.FindingID, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	var out []domain.FindingID
	for link := range r.u.w.dedupLinks {
		if link.key == key {
			out = append(out, link.findingID)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

// matchRegistryState 双状态过滤：任一关联键命中即保留（与 sqlite EXISTS 一致）。
func (r findingRepo) matchRegistryState(id domain.FindingID, verdicts []domain.Verdict, reports []domain.ReportStatus) bool {
	for link := range r.u.w.dedupLinks {
		if link.findingID != id {
			continue
		}
		rec, ok := r.u.w.registry[link.key]
		if !ok {
			continue
		}
		if len(verdicts) > 0 && !containsVerdict(verdicts, rec.EffectiveVerdict()) {
			continue
		}
		if len(reports) > 0 && !containsReportStatus(reports, rec.ReportStatus) {
			continue
		}
		return true
	}
	return false
}

func containsVerdict(ss []domain.Verdict, v domain.Verdict) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

func containsReportStatus(ss []domain.ReportStatus, v domain.ReportStatus) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

func (r registryRepo) linkedToTarget(key domain.DedupKey, target string) bool {
	for link, tid := range r.u.w.dedupLinks {
		if link.key != key {
			continue
		}
		if tk, ok := r.u.w.tasks[tid]; ok && taskTarget(tk) == target {
			return true
		}
	}
	return false
}
