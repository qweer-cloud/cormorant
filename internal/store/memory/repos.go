package memory

import (
	"context"
	"fmt"
	"sort"
	"time"
	"unicode/utf8"

	"cormorant/internal/domain"
)

func validateUTF8Strings(ss []string) error {
	for _, v := range ss {
		if !utf8.ValidString(v) {
			return fmt.Errorf("%w: 字符串含无效 UTF-8", domain.ErrInvalidArgument)
		}
	}
	return nil
}

func validateUTF8Map(m map[string]string) error {
	for k, v := range m {
		if !utf8.ValidString(k) || !utf8.ValidString(v) {
			return fmt.Errorf("%w: 字符串含无效 UTF-8", domain.ErrInvalidArgument)
		}
	}
	return nil
}

// ---- TaskRepository ----

type taskRepo struct{ u *unit }

var (
	_ domain.TaskRepository         = taskRepo{}
	_ domain.ScanInputRepository    = inputRepo{}
	_ domain.FindingRepository      = findingRepo{}
	_ domain.EvidenceRepository     = evidenceRepo{}
	_ domain.FingerprintRepository  = fingerprintRepo{}
	_ domain.AssetRepository        = assetRepo{}
	_ domain.RelationshipRepository = relRepo{}
	_ domain.AuditEventRepository   = auditRepo{}
	_ domain.RegistryRepository     = registryRepo{}
	_ domain.TargetRepository       = targetRepo{}
)

func (r taskRepo) Create(ctx context.Context, t *domain.ScanTask) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if t == nil {
		return fmt.Errorf("%w: task 必填", domain.ErrInvalidArgument)
	}
	if err := validateUTF8Strings(t.Record().Warnings); err != nil {
		return err
	}
	c, err := cloneTask(t)
	if err != nil {
		return err
	}
	id := c.ID()
	if _, ok := r.u.w.tasks[id]; ok {
		return fmt.Errorf("%w: task %s 已存在", domain.ErrInvalidArgument, id)
	}
	r.u.w.tasks[id] = c
	return nil
}

func (r taskRepo) Get(ctx context.Context, id domain.TaskID) (*domain.ScanTask, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	t, ok := r.u.w.tasks[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return cloneTask(t)
}

func (r taskRepo) List(ctx context.Context, f domain.TaskFilter) ([]*domain.ScanTask, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := checkFilterLen("statuses", len(f.Statuses)); err != nil {
		return nil, err
	}
	var out []*domain.ScanTask
	for _, t := range r.u.w.tasks {
		if len(f.Statuses) > 0 && !containsStatus(f.Statuses, t.Status()) {
			continue
		}
		if f.Target != "" && taskTarget(t) != f.Target {
			continue
		}
		c, err := cloneTask(t)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	// 按创建时间倒序（接口约定），同刻按 ID 倒序保证稳定。
	sort.Slice(out, func(i, j int) bool {
		ci, cj := out[i].CreatedAt(), out[j].CreatedAt()
		if !ci.Equal(cj) {
			return ci.After(cj)
		}
		return out[i].ID() > out[j].ID()
	})
	if err := checkCapped(f.Limit, len(out)); err != nil {
		return nil, err
	}
	if f.Limit > 0 && f.Limit <= maxListRows && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

func (r taskRepo) Save(ctx context.Context, t *domain.ScanTask) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if t == nil {
		return fmt.Errorf("%w: task 必填", domain.ErrInvalidArgument)
	}
	if err := validateUTF8Strings(t.Record().Warnings); err != nil {
		return err
	}
	c, err := cloneTask(t)
	if err != nil {
		return err
	}
	id := c.ID()
	if _, ok := r.u.w.tasks[id]; !ok {
		return domain.ErrNotFound
	}
	r.u.w.tasks[id] = c
	return nil
}

// taskTarget 任务目标归一：空视为 unassigned（与 sqlite 落库口径一致）。
func taskTarget(t *domain.ScanTask) string {
	if t.Target() == "" {
		return "unassigned"
	}
	return t.Target()
}

// RetargetUnassigned 认领暂存任务（与 sqlite 同语义）。
func (r taskRepo) RetargetUnassigned(ctx context.Context, target string) (int, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return 0, err
	}
	defer unlock()
	if target == "" || target == "unassigned" {
		return 0, fmt.Errorf("%w: target 必填且不能为 unassigned", domain.ErrInvalidArgument)
	}
	n := 0
	for id, t := range r.u.w.tasks {
		if taskTarget(t) != "unassigned" {
			continue
		}
		rec := t.Record()
		rec.Target = target
		nt, err := domain.ScanTaskFromLegacyRecord(rec)
		if err != nil {
			return 0, err
		}
		r.u.w.tasks[id] = nt
		n++
	}
	return n, nil
}

// ---- TargetRepository ----

type targetRepo struct{ u *unit }

func (r targetRepo) Upsert(ctx context.Context, rec domain.TargetRecord) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if rec.Name == "" {
		return fmt.Errorf("%w: target name 必填", domain.ErrInvalidArgument)
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = time.Now()
	}
	if r.u.w.targets == nil {
		r.u.w.targets = map[string]domain.TargetRecord{}
	}
	r.u.w.targets[rec.Name] = rec
	return nil
}

func (r targetRepo) Get(ctx context.Context, name string) (*domain.TargetRecord, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	rec, ok := r.u.w.targets[name]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return &rec, nil
}

func (r targetRepo) List(ctx context.Context) ([]domain.TargetRecord, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	out := make([]domain.TargetRecord, 0, len(r.u.w.targets))
	for _, rec := range r.u.w.targets {
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Delete 见 domain.TaskRepository 契约（B3/B4），实现见 delete.go。
func (r taskRepo) Delete(ctx context.Context, id domain.TaskID) error {
	return deleteTask(r.u, ctx, id)
}

// ---- ScanInputRepository ----

type inputRepo struct{ u *unit }

func (r inputRepo) Create(ctx context.Context, in *domain.ScanInput) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if in == nil {
		return fmt.Errorf("%w: input 必填", domain.ErrInvalidArgument)
	}
	rec := in.Record()
	c, err := cloneInput(in)
	if err != nil {
		return err
	}
	if _, ok := r.u.w.tasks[rec.TaskID]; !ok {
		return fmt.Errorf("%w: 所属任务 %s 不存在", domain.ErrOwnershipMismatch, rec.TaskID)
	}
	if _, ok := r.u.w.inputs[rec.ID]; ok {
		return fmt.Errorf("%w: input %s 已存在", domain.ErrInvalidArgument, rec.ID)
	}
	r.u.w.inputs[rec.ID] = c
	return nil
}

func (r inputRepo) Get(ctx context.Context, id domain.InputID) (*domain.ScanInput, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	in, ok := r.u.w.inputs[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return cloneInput(in)
}

func (r inputRepo) ListByTask(ctx context.Context, taskID domain.TaskID) ([]*domain.ScanInput, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	var out []*domain.ScanInput
	for _, in := range r.u.w.inputs {
		if in.Record().TaskID != taskID {
			continue
		}
		c, err := cloneInput(in)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if err := checkCapped(0, len(out)); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID() < out[j].ID() })
	return out, nil
}

// ---- FindingRepository ----

type findingRepo struct{ u *unit }

func (r findingRepo) Create(ctx context.Context, f *domain.Finding) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if f == nil {
		return fmt.Errorf("%w: finding 必填", domain.ErrInvalidArgument)
	}
	rec := f.Record()
	if err := validateUTF8Map(rec.Meta); err != nil {
		return err
	}
	c, err := cloneFinding(f)
	if err != nil {
		return err
	}
	if _, ok := r.u.w.tasks[rec.TaskID]; !ok {
		return fmt.Errorf("%w: 所属任务 %s 不存在", domain.ErrOwnershipMismatch, rec.TaskID)
	}
	// 引用完整性（F1）：fingerprint_id 必须指向已存在指纹，
	// 与 SQLite 外键 findings.fingerprint_id → fingerprints 对齐。
	if _, ok := r.u.w.fingerprints[rec.FingerprintID]; !ok {
		return fmt.Errorf("%w: fingerprint %s 不存在", domain.ErrOwnershipMismatch, rec.FingerprintID)
	}
	if _, ok := r.u.w.findings[rec.ID]; ok {
		return fmt.Errorf("%w: finding %s 已存在", domain.ErrInvalidArgument, rec.ID)
	}
	r.u.w.findings[rec.ID] = c
	return nil
}

func (r findingRepo) Get(ctx context.Context, id domain.FindingID) (*domain.Finding, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	f, ok := r.u.w.findings[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return cloneFinding(f)
}

func (r findingRepo) List(ctx context.Context, f domain.FindingFilter) ([]*domain.Finding, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	for name, n := range map[string]int{
		"rule_ids": len(f.RuleIDs), "tiers": len(f.Tiers),
		"severities": len(f.Severities), "statuses": len(f.Statuses),
		"verdicts": len(f.Verdicts), "report_statuses": len(f.ReportStatuses),
	} {
		if err := checkFilterLen(name, n); err != nil {
			return nil, err
		}
	}
	var out []*domain.Finding
	for _, it := range r.u.w.findings {
		rec := it.Record()
		if f.TaskID != "" && rec.TaskID != f.TaskID {
			continue
		}
		if len(f.RuleIDs) > 0 && !containsStr(f.RuleIDs, rec.RuleID) {
			continue
		}
		if len(f.Tiers) > 0 && !containsTier(f.Tiers, rec.Tier) {
			continue
		}
		if len(f.Severities) > 0 && !containsSeverity(f.Severities, rec.Severity) {
			continue
		}
		if len(f.Statuses) > 0 && !containsFStatus(f.Statuses, rec.Status) {
			continue
		}
		if f.MinConfidence > 0 && rec.MatchConfidence < f.MinConfidence {
			continue
		}
		if f.Target != "" {
			tk, ok := r.u.w.tasks[rec.TaskID]
			if !ok || taskTarget(tk) != f.Target {
				continue
			}
		}
		if (len(f.Verdicts) > 0 || len(f.ReportStatuses) > 0) &&
			!r.matchRegistryState(rec.ID, f.Verdicts, f.ReportStatuses) {
			continue
		}
		c, err := cloneFinding(it)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		fi, fj := out[i].Record(), out[j].Record()
		if !fi.FoundAt.Equal(fj.FoundAt) {
			return fi.FoundAt.Before(fj.FoundAt)
		}
		return out[i].ID() < out[j].ID()
	})
	if err := checkCapped(f.Limit, len(out)); err != nil {
		return nil, err
	}
	if f.Limit > 0 && f.Limit <= maxListRows && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

func (r findingRepo) ListByTask(ctx context.Context, taskID domain.TaskID) ([]*domain.Finding, error) {
	return r.List(ctx, domain.FindingFilter{TaskID: taskID})
}

func (r findingRepo) UpdateStatus(ctx context.Context, id domain.FindingID, status domain.FindingStatus) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	f, ok := r.u.w.findings[id]
	if !ok {
		return domain.ErrNotFound
	}
	c, err := cloneFinding(f)
	if err != nil {
		return err
	}
	if err := c.SetStatus(status); err != nil {
		return err
	}
	r.u.w.findings[id] = c
	return nil
}

// ---- EvidenceRepository ----

type evidenceRepo struct{ u *unit }

func (r evidenceRepo) Create(ctx context.Context, e *domain.Evidence) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if e == nil {
		return fmt.Errorf("%w: evidence 必填", domain.ErrInvalidArgument)
	}
	rec := e.Record()
	c, err := cloneEvidence(e)
	if err != nil {
		return err
	}
	f, ok := r.u.w.findings[rec.FindingID]
	if !ok {
		return fmt.Errorf("%w: 所属 finding %s 不存在", domain.ErrOwnershipMismatch, rec.FindingID)
	}
	if f.TaskID() != rec.TaskID {
		return fmt.Errorf("%w: evidence.task_id 与 finding.task_id 不一致", domain.ErrOwnershipMismatch)
	}
	if rec.InputID != "" {
		in, ok := r.u.w.inputs[rec.InputID]
		if !ok {
			return fmt.Errorf("%w: 所属 input %s 不存在", domain.ErrOwnershipMismatch, rec.InputID)
		}
		if in.Record().TaskID != rec.TaskID {
			return fmt.Errorf("%w: evidence.input_id 属于其他任务", domain.ErrOwnershipMismatch)
		}
	}
	if _, ok := r.u.w.evidence[rec.ID]; ok {
		return fmt.Errorf("%w: evidence %s 已存在", domain.ErrInvalidArgument, rec.ID)
	}
	r.u.w.evidence[rec.ID] = c
	return nil
}

func (r evidenceRepo) Get(ctx context.Context, id domain.EvidenceID) (*domain.Evidence, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	e, ok := r.u.w.evidence[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return cloneEvidence(e)
}

func (r evidenceRepo) ListByFinding(ctx context.Context, findingID domain.FindingID) ([]*domain.Evidence, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	var out []*domain.Evidence
	for _, e := range r.u.w.evidence {
		if e.Record().FindingID != findingID {
			continue
		}
		c, err := cloneEvidence(e)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if err := checkCapped(0, len(out)); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID() < out[j].ID() })
	return out, nil
}

func (r evidenceRepo) ListByTask(ctx context.Context, taskID domain.TaskID) ([]*domain.Evidence, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	var out []*domain.Evidence
	for _, e := range r.u.w.evidence {
		if e.Record().TaskID != taskID {
			continue
		}
		c, err := cloneEvidence(e)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if err := checkCapped(0, len(out)); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID() < out[j].ID() })
	return out, nil
}

// ---- FingerprintRepository ----

type fingerprintRepo struct{ u *unit }

func (r fingerprintRepo) Get(ctx context.Context, value domain.FingerprintValue) (*domain.Fingerprint, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	f, ok := r.u.w.fingerprints[value]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return cloneFingerprint(f)
}

func (r fingerprintRepo) Upsert(ctx context.Context, f *domain.Fingerprint) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if f == nil {
		return fmt.Errorf("%w: fingerprint 必填", domain.ErrInvalidArgument)
	}
	c, err := cloneFingerprint(f)
	if err != nil {
		return err
	}
	rec := c.Record()
	if existing, ok := r.u.w.fingerprints[rec.Value]; ok {
		er := existing.Record()
		if er.RuleID != rec.RuleID {
			return fmt.Errorf("%w: %s 已属 rule %s，拒绝以 rule %s 覆盖",
				ErrFingerprintCollision, rec.Value, er.RuleID, rec.RuleID)
		}
		merged := er
		if rec.FirstSeen.Before(er.FirstSeen) {
			merged.FirstSeen = rec.FirstSeen
			merged.FirstTaskID = rec.FirstTaskID
		}
		if rec.LastSeen.After(er.LastSeen) {
			merged.LastSeen = rec.LastSeen
			merged.LastTaskID = rec.LastTaskID
		}
		if rec.TotalHits > er.TotalHits {
			merged.TotalHits = rec.TotalHits
		}
		if rec.NormVersion > er.NormVersion {
			merged.NormVersion = rec.NormVersion
		}
		mc, err := domain.FingerprintFromRecord(merged)
		if err != nil {
			return err
		}
		r.u.w.fingerprints[rec.Value] = mc
		return nil
	}
	r.u.w.fingerprints[rec.Value] = c
	if r.u.w.fpKeyIDs[rec.Value] == "" {
		r.u.w.fpKeyIDs[rec.Value] = r.u.w.meta[metaFingerprintKeyID]
	}
	return nil
}

func (r fingerprintRepo) ClearTaskPointers(ctx context.Context, taskID domain.TaskID) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	for v, f := range r.u.w.fingerprints {
		c, err := cloneFingerprint(f)
		if err != nil {
			return err
		}
		c.ClearTaskPointers(taskID)
		r.u.w.fingerprints[v] = c
	}
	return nil
}

// ---- AssetRepository ----

type assetRepo struct{ u *unit }

func (r assetRepo) Create(ctx context.Context, a *domain.Asset) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if a == nil {
		return fmt.Errorf("%w: asset 必填", domain.ErrInvalidArgument)
	}
	c, err := cloneAsset(a)
	if err != nil {
		return err
	}
	if fp := c.Record().FingerprintID; fp != "" {
		if _, ok := r.u.w.fingerprints[fp]; !ok {
			return fmt.Errorf("%w: fingerprint %s 不存在", domain.ErrOwnershipMismatch, fp)
		}
	}
	id := c.ID()
	if _, ok := r.u.w.assets[id]; ok {
		return fmt.Errorf("%w: asset %s 已存在", domain.ErrInvalidArgument, id)
	}
	// (type, identifier) 唯一，与 sqlite UNIQUE 一致（C-12/C-23）。
	for _, other := range r.u.w.assets {
		or := other.Record()
		if or.Type == c.Record().Type && or.NormalizedIdentifier == c.Record().NormalizedIdentifier {
			return fmt.Errorf("%w: asset %s/%s 已存在", domain.ErrInvalidArgument, or.Type, or.NormalizedIdentifier)
		}
	}
	r.u.w.assets[id] = c
	return nil
}

func (r assetRepo) Get(ctx context.Context, id domain.AssetID) (*domain.Asset, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	a, ok := r.u.w.assets[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return cloneAsset(a)
}

func (r assetRepo) List(ctx context.Context, f domain.AssetFilter) ([]*domain.Asset, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := checkFilterLen("types", len(f.Types)); err != nil {
		return nil, err
	}
	var out []*domain.Asset
	for _, a := range r.u.w.assets {
		rec := a.Record()
		if len(f.Types) > 0 && !containsAssetType(f.Types, rec.Type) {
			continue
		}
		if f.FingerprintID != "" && rec.FingerprintID != f.FingerprintID {
			continue
		}
		c, err := cloneAsset(a)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID() < out[j].ID() })
	if err := checkCapped(f.Limit, len(out)); err != nil {
		return nil, err
	}
	if f.Limit > 0 && f.Limit <= maxListRows && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

// ---- RelationshipRepository ----

type relRepo struct{ u *unit }

func (r relRepo) Create(ctx context.Context, rel *domain.Relationship) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if rel == nil {
		return fmt.Errorf("%w: relationship 必填", domain.ErrInvalidArgument)
	}
	rec := rel.Record()
	c, err := cloneRelationship(rel)
	if err != nil {
		return err
	}
	if rec.FromKind == rec.ToKind && rec.FromID == rec.ToID {
		return fmt.Errorf("%w: relationship 不得自环", domain.ErrInvalidArgument)
	}
	// 端点存在性检查（多态外键由应用层保证，B4；顺序与 sqlite 一致）。
	if err := r.u.checkEndpoint(rec.FromKind, rec.FromID); err != nil {
		return err
	}
	if err := r.u.checkEndpoint(rec.ToKind, rec.ToID); err != nil {
		return err
	}
	if _, ok := r.u.w.evidence[rec.EvidenceRef]; !ok {
		return fmt.Errorf("%w: evidence_ref %s 不存在（无证据不建关系）", domain.ErrOwnershipMismatch, rec.EvidenceRef)
	}
	if _, ok := r.u.w.relationships[rec.ID]; ok {
		return fmt.Errorf("%w: relationship %s 已存在", domain.ErrInvalidArgument, rec.ID)
	}
	// 复合唯一与 sqlite 一致（C-12/C-23）。
	for _, other := range r.u.w.relationships {
		or := other.Record()
		if or.FromKind == rec.FromKind && or.FromID == rec.FromID &&
			or.ToKind == rec.ToKind && or.ToID == rec.ToID &&
			or.Rel == rec.Rel && or.EvidenceRef == rec.EvidenceRef {
			return fmt.Errorf("%w: relationship 已存在（相同端点/类型/证据）", domain.ErrInvalidArgument)
		}
	}
	r.u.w.relationships[rec.ID] = c
	return nil
}

// checkEndpoint 校验关系端点实体存在于本事务视图。
func (u *unit) checkEndpoint(kind domain.EntityKind, id string) error {
	switch kind {
	case domain.EntityTask:
		if _, ok := u.w.tasks[domain.TaskID(id)]; !ok {
			return fmt.Errorf("%w: 端点 task %s 不存在", domain.ErrOwnershipMismatch, id)
		}
	case domain.EntityFinding:
		if _, ok := u.w.findings[domain.FindingID(id)]; !ok {
			return fmt.Errorf("%w: 端点 finding %s 不存在", domain.ErrOwnershipMismatch, id)
		}
	case domain.EntityAsset:
		if _, ok := u.w.assets[domain.AssetID(id)]; !ok {
			return fmt.Errorf("%w: 端点 asset %s 不存在", domain.ErrOwnershipMismatch, id)
		}
	case domain.EntityFingerprint:
		if _, ok := u.w.fingerprints[domain.FingerprintValue(id)]; !ok {
			return fmt.Errorf("%w: 端点 fingerprint %s 不存在", domain.ErrOwnershipMismatch, id)
		}
	default:
		return fmt.Errorf("%w: 未知端点种类 %q", domain.ErrInvalidArgument, kind)
	}
	return nil
}

func (r relRepo) Get(ctx context.Context, id domain.RelationshipID) (*domain.Relationship, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	rel, ok := r.u.w.relationships[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return cloneRelationship(rel)
}

func (r relRepo) ListByEntity(ctx context.Context, kind domain.EntityKind, id string) ([]*domain.Relationship, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	var out []*domain.Relationship
	for _, rel := range r.u.w.relationships {
		rec := rel.Record()
		hit := (rec.FromKind == kind && rec.FromID == id) || (rec.ToKind == kind && rec.ToID == id)
		if !hit {
			continue
		}
		c, err := cloneRelationship(rel)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if err := checkCapped(0, len(out)); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID() < out[j].ID() })
	return out, nil
}

// PurgeForTask 见 domain 契约：双端点清理，只清理不写审计（B3/B4）。
func (r relRepo) PurgeForTask(ctx context.Context, taskID domain.TaskID) (int, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return 0, err
	}
	defer unlock()
	return purgeRelationsForTask(r.u.w, taskID), nil
}

// ---- AuditEventRepository ----

type auditRepo struct{ u *unit }

func (r auditRepo) Create(ctx context.Context, e *domain.AuditEvent) error {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if e == nil {
		return fmt.Errorf("%w: audit 必填", domain.ErrInvalidArgument)
	}
	if err := validateUTF8Map(e.Record().Detail); err != nil {
		return err
	}
	c, err := cloneAudit(e)
	if err != nil {
		return err
	}
	id := c.ID()
	if _, ok := r.u.w.audits[id]; ok {
		return fmt.Errorf("%w: audit %s 已存在", domain.ErrInvalidArgument, id)
	}
	r.u.w.audits[id] = c
	return nil
}

func (r auditRepo) List(ctx context.Context, f domain.AuditFilter) ([]*domain.AuditEvent, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := checkFilterLen("actions", len(f.Actions)); err != nil {
		return nil, err
	}
	var out []*domain.AuditEvent
	for _, e := range r.u.w.audits {
		rec := e.Record()
		if len(f.Actions) > 0 && !containsAction(f.Actions, rec.Action) {
			continue
		}
		if f.TargetKind != "" && rec.TargetKind != f.TargetKind {
			continue
		}
		if f.TargetID != "" && rec.TargetID != f.TargetID {
			continue
		}
		if f.After != nil && rec.At.Before(*f.After) {
			continue
		}
		if f.Before != nil && !rec.At.Before(*f.Before) {
			continue
		}
		c, err := cloneAudit(e)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		ai, aj := out[i].Record(), out[j].Record()
		if !ai.At.Equal(aj.At) {
			return ai.At.Before(aj.At)
		}
		return out[i].ID() < out[j].ID()
	})
	if err := checkCapped(f.Limit, len(out)); err != nil {
		return nil, err
	}
	if f.Limit > 0 && f.Limit <= maxListRows && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

func (r auditRepo) Prune(ctx context.Context, before time.Time) (int, error) {
	unlock, err := r.u.beginOp(ctx)
	if err != nil {
		return 0, err
	}
	defer unlock()
	if before.IsZero() {
		return 0, fmt.Errorf("%w: before 必填", domain.ErrInvalidArgument)
	}
	n := 0
	for id, e := range r.u.w.audits {
		if e.Record().At.Before(before) {
			delete(r.u.w.audits, id)
			n++
		}
	}
	return n, nil
}

// ---- filter helpers ----

func containsStr(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

func containsStatus(ss []domain.TaskStatus, v domain.TaskStatus) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

func containsTier(ss []domain.Tier, v domain.Tier) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

func containsSeverity(ss []domain.Severity, v domain.Severity) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

func containsFStatus(ss []domain.FindingStatus, v domain.FindingStatus) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

func containsAssetType(ss []domain.AssetType, v domain.AssetType) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

func containsAction(ss []domain.AuditAction, v domain.AuditAction) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}
