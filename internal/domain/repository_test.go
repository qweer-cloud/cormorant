package domain_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"cormorant/internal/domain"
)

// ---- 接口约束（反射检查）----

func methodNames(t reflect.Type) []string {
	var out []string
	for i := 0; i < t.NumMethod(); i++ {
		out = append(out, t.Method(i).Name)
	}
	return out
}

func hasMethod(typ reflect.Type, name string) bool {
	_, ok := typ.MethodByName(name)
	return ok
}

// Evidence 不可变：仓储接口不得暴露 Update/Delete/Save。
func TestEvidenceRepositoryHasNoMutation(t *testing.T) {
	typ := reflect.TypeOf((*domain.EvidenceRepository)(nil)).Elem()
	for _, bad := range []string{"Update", "UpdateStatus", "Save", "Delete", "Set"} {
		if hasMethod(typ, bad) {
			t.Errorf("EvidenceRepository 不得暴露 %s（证据不可变）", bad)
		}
	}
	if !hasMethod(typ, "Create") || !hasMethod(typ, "Get") || !hasMethod(typ, "ListByFinding") {
		t.Errorf("EvidenceRepository 缺少基本存取方法: %v", methodNames(typ))
	}
}

// Finding 无独立删除（随 task rm 级联）；更新仅限人工处置状态。
func TestFindingRepositorySurface(t *testing.T) {
	typ := reflect.TypeOf((*domain.FindingRepository)(nil)).Elem()
	if hasMethod(typ, "Delete") {
		t.Error("FindingRepository 不得暴露 Delete（随 task rm 级联）")
	}
	if !hasMethod(typ, "UpdateStatus") {
		t.Error("FindingRepository 必须支持人工处置状态流转")
	}
	for _, bad := range []string{"Update", "Save", "Merge"} {
		if hasMethod(typ, bad) {
			t.Errorf("FindingRepository 不得暴露 %s（检测字段冻结；无跨任务合并）", bad)
		}
	}
}

// Audit 只增不改，独立保留。
func TestAuditRepositorySurface(t *testing.T) {
	typ := reflect.TypeOf((*domain.AuditEventRepository)(nil)).Elem()
	for _, bad := range []string{"Update", "Delete", "Save"} {
		if hasMethod(typ, bad) {
			t.Errorf("AuditEventRepository 不得暴露 %s", bad)
		}
	}
	if !hasMethod(typ, "Prune") {
		t.Error("审计瘦身须走显式 Prune")
	}
}

// ---- 假实现：证明接口可表达领域存取行为（验收 10）----

type fakeStore struct {
	tasks        map[domain.TaskID]*domain.ScanTask
	inputs       map[domain.InputID]*domain.ScanInput
	findings     map[domain.FindingID]*domain.Finding
	evidence     map[domain.EvidenceID]*domain.Evidence
	fingerprints map[domain.FingerprintValue]*domain.Fingerprint
	assets       map[domain.AssetID]*domain.Asset
	relations    map[domain.RelationshipID]*domain.Relationship
	audits       map[domain.AuditEventID]*domain.AuditEvent
	registry     map[domain.DedupKey]domain.RegistryRecord
	targets      map[string]domain.TargetRecord
	committed    bool
	purged       int
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		tasks:        map[domain.TaskID]*domain.ScanTask{},
		inputs:       map[domain.InputID]*domain.ScanInput{},
		findings:     map[domain.FindingID]*domain.Finding{},
		evidence:     map[domain.EvidenceID]*domain.Evidence{},
		fingerprints: map[domain.FingerprintValue]*domain.Fingerprint{},
		assets:       map[domain.AssetID]*domain.Asset{},
		relations:    map[domain.RelationshipID]*domain.Relationship{},
		audits:       map[domain.AuditEventID]*domain.AuditEvent{},
	}
}

type fakeUoW struct{ s *fakeStore }

func (u *fakeUoW) Tasks() domain.TaskRepository        { return taskRepo{u.s} }
func (u *fakeUoW) Inputs() domain.ScanInputRepository  { return inputRepo{u.s} }
func (u *fakeUoW) Findings() domain.FindingRepository  { return findingRepo{u.s} }
func (u *fakeUoW) Evidence() domain.EvidenceRepository { return evidenceRepo{u.s} }
func (u *fakeUoW) Fingerprints() domain.FingerprintRepository {
	return fpRepo{u.s}
}
func (u *fakeUoW) Assets() domain.AssetRepository { return assetRepo{u.s} }
func (u *fakeUoW) Relationships() domain.RelationshipRepository {
	return relRepo{u.s}
}
func (u *fakeUoW) Audit() domain.AuditEventRepository { return auditRepo{u.s} }
func (u *fakeUoW) Registry() domain.RegistryRepository {
	return registryRepo{u.s}
}
func (u *fakeUoW) Targets() domain.TargetRepository { return targetRepo{u.s} }

type targetRepo struct{ s *fakeStore }

func (r targetRepo) Upsert(_ context.Context, rec domain.TargetRecord) error {
	if r.s.targets == nil {
		r.s.targets = map[string]domain.TargetRecord{}
	}
	r.s.targets[rec.Name] = rec
	return nil
}
func (r targetRepo) Get(_ context.Context, name string) (*domain.TargetRecord, error) {
	rec, ok := r.s.targets[name]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return &rec, nil
}
func (r targetRepo) List(_ context.Context) ([]domain.TargetRecord, error) {
	out := make([]domain.TargetRecord, 0, len(r.s.targets))
	for _, rec := range r.s.targets {
		out = append(out, rec)
	}
	return out, nil
}

type registryRepo struct{ s *fakeStore }

func (r registryRepo) Observe(_ context.Context, obs domain.RegistryObservation) error {
	if r.s.registry == nil {
		r.s.registry = map[domain.DedupKey]domain.RegistryRecord{}
	}
	rec, ok := r.s.registry[obs.Key]
	if !ok {
		rec = domain.RegistryRecord{Key: obs.Key, RuleID: obs.RuleID, SourceID: obs.SourceID,
			Value: obs.Value, FirstSeen: obs.SeenAt, LastSeen: obs.SeenAt,
			AIVerdict: domain.VerdictPending, ReportStatus: domain.ReportNone,
			EvidenceRef: obs.EvidenceRef}
	}
	rec.SeenCount++
	rec.LastSeen = obs.SeenAt
	r.s.registry[obs.Key] = rec
	return nil
}
func (r registryRepo) Get(_ context.Context, key domain.DedupKey) (*domain.RegistryRecord, error) {
	rec, ok := r.s.registry[key]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return &rec, nil
}
func (r registryRepo) List(_ context.Context, _ domain.RegistryFilter) ([]domain.RegistryRecord, error) {
	var out []domain.RegistryRecord
	for _, rec := range r.s.registry {
		out = append(out, rec)
	}
	return out, nil
}
func (r registryRepo) Save(_ context.Context, rec domain.RegistryRecord) error {
	if _, ok := r.s.registry[rec.Key]; !ok {
		return domain.ErrNotFound
	}
	r.s.registry[rec.Key] = rec
	return nil
}
func (r registryRepo) KeysByFinding(_ context.Context, _ domain.FindingID) ([]domain.DedupKey, error) {
	return nil, nil
}
func (u *fakeUoW) Commit() error   { u.s.committed = true; return nil }
func (u *fakeUoW) Rollback() error { return nil }

func (s *fakeStore) Begin(context.Context) (domain.UnitOfWork, error) { return &fakeUoW{s}, nil }

type taskRepo struct{ s *fakeStore }

func (r taskRepo) Create(_ context.Context, t *domain.ScanTask) error {
	r.s.tasks[t.ID()] = t
	return nil
}
func (r taskRepo) Get(_ context.Context, id domain.TaskID) (*domain.ScanTask, error) {
	t, ok := r.s.tasks[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return t, nil
}
func (r taskRepo) List(_ context.Context, f domain.TaskFilter) ([]*domain.ScanTask, error) {
	var out []*domain.ScanTask
	for _, t := range r.s.tasks {
		if len(f.Statuses) > 0 {
			match := false
			for _, s := range f.Statuses {
				if t.Status() == s {
					match = true
				}
			}
			if !match {
				continue
			}
		}
		out = append(out, t)
	}
	return out, nil
}
func (r taskRepo) Save(_ context.Context, t *domain.ScanTask) error {
	r.s.tasks[t.ID()] = t
	return nil
}

// Delete 实现 task rm 语义（B3 契约唯一入口）：级联 + 双端点关系清理 +
// 指纹指针置空 + 写 relationship.purged / task.removed 审计（唯一责任方）。
func (r taskRepo) RetargetUnassigned(_ context.Context, target string) (int, error) {
	n := 0
	for id, t := range r.s.tasks {
		if t.Target() == "" || t.Target() == "unassigned" {
			rec := t.Record()
			rec.Target = target
			nt, err := domain.ScanTaskFromLegacyRecord(rec)
			if err != nil {
				return 0, err
			}
			r.s.tasks[id] = nt
			n++
		}
	}
	return n, nil
}
func (r taskRepo) Delete(_ context.Context, id domain.TaskID) error {
	if _, ok := r.s.tasks[id]; !ok {
		return domain.ErrNotFound
	}
	delete(r.s.tasks, id)
	for iid, in := range r.s.inputs {
		if in.Record().TaskID == id {
			delete(r.s.inputs, iid)
		}
	}
	for fid, f := range r.s.findings {
		if f.TaskID() == id {
			delete(r.s.findings, fid)
		}
	}
	for eid, e := range r.s.evidence {
		if e.Record().TaskID == id {
			delete(r.s.evidence, eid)
		}
	}
	// B4：双端点清理（PurgeForTask 语义），Delete 负责写审计
	purged := purgeRelationsForTask(r.s, id)
	r.s.purged += purged
	detail := map[string]string{"task": string(id), "purged": fmt.Sprint(purged)}
	if ev, err := domain.NewAuditEvent(domain.AuditEventOption{
		Actor: domain.ActorSystem, Action: domain.AuditRelationshipPurged, Detail: detail,
	}); err == nil {
		r.s.audits[ev.ID()] = ev
	}
	if ev, err := domain.NewAuditEvent(domain.AuditEventOption{
		Actor: domain.ActorSystem, Action: domain.AuditTaskRemoved,
		Detail: map[string]string{"task": string(id)},
	}); err == nil {
		r.s.audits[ev.ID()] = ev
	}
	for v, fp := range r.s.fingerprints {
		fp.ClearTaskPointers(id)
		r.s.fingerprints[v] = fp
	}
	return nil
}

// purgeRelationsForTask 清理引用该任务的关系行（B4 双端点规则）：
// from/to 端点为该任务本身（kind=task）、或引用该任务的 finding、
// 或 evidence_ref 指向该任务的 evidence。不写审计。
func purgeRelationsForTask(s *fakeStore, taskID domain.TaskID) int {
	n := 0
	for rid, rel := range s.relations {
		rec := rel.Record()
		_, fromFinding := s.findings[domain.FindingID(rec.FromID)]
		_, toFinding := s.findings[domain.FindingID(rec.ToID)]
		_, evExists := s.evidence[rec.EvidenceRef]
		taskHit := (rec.FromKind == domain.EntityTask && rec.FromID == string(taskID)) ||
			(rec.ToKind == domain.EntityTask && rec.ToID == string(taskID))
		findingHit := (rec.FromKind == domain.EntityFinding && !fromFinding) ||
			(rec.ToKind == domain.EntityFinding && !toFinding)
		if taskHit || findingHit || !evExists {
			delete(s.relations, rid)
			n++
		}
	}
	return n
}

type inputRepo struct{ s *fakeStore }

func (r inputRepo) Create(_ context.Context, in *domain.ScanInput) error {
	r.s.inputs[in.ID()] = in
	return nil
}
func (r inputRepo) Get(_ context.Context, id domain.InputID) (*domain.ScanInput, error) {
	in, ok := r.s.inputs[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return in, nil
}
func (r inputRepo) ListByTask(_ context.Context, taskID domain.TaskID) ([]*domain.ScanInput, error) {
	var out []*domain.ScanInput
	for _, in := range r.s.inputs {
		if in.Record().TaskID == taskID {
			out = append(out, in)
		}
	}
	return out, nil
}

type findingRepo struct{ s *fakeStore }

func (r findingRepo) Create(_ context.Context, f *domain.Finding) error {
	r.s.findings[f.ID()] = f
	return nil
}
func (r findingRepo) Get(_ context.Context, id domain.FindingID) (*domain.Finding, error) {
	f, ok := r.s.findings[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return f, nil
}
func (r findingRepo) List(_ context.Context, f domain.FindingFilter) ([]*domain.Finding, error) {
	var out []*domain.Finding
	for _, x := range r.s.findings {
		rec := x.Record()
		if f.TaskID != "" && rec.TaskID != f.TaskID {
			continue
		}
		if f.MinConfidence > 0 && rec.MatchConfidence < f.MinConfidence {
			continue
		}
		out = append(out, x)
	}
	return out, nil
}
func (r findingRepo) ListByTask(_ context.Context, taskID domain.TaskID) ([]*domain.Finding, error) {
	var out []*domain.Finding
	for _, x := range r.s.findings {
		if x.TaskID() == taskID {
			out = append(out, x)
		}
	}
	return out, nil
}
func (r findingRepo) UpdateStatus(_ context.Context, id domain.FindingID, status domain.FindingStatus) error {
	f, ok := r.s.findings[id]
	if !ok {
		return domain.ErrNotFound
	}
	return f.SetStatus(status)
}

type evidenceRepo struct{ s *fakeStore }

func (r evidenceRepo) Create(_ context.Context, e *domain.Evidence) error {
	r.s.evidence[e.ID()] = e
	return nil
}
func (r evidenceRepo) Get(_ context.Context, id domain.EvidenceID) (*domain.Evidence, error) {
	e, ok := r.s.evidence[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return e, nil
}
func (r evidenceRepo) ListByFinding(_ context.Context, fid domain.FindingID) ([]*domain.Evidence, error) {
	var out []*domain.Evidence
	for _, e := range r.s.evidence {
		if e.Record().FindingID == fid {
			out = append(out, e)
		}
	}
	return out, nil
}
func (r evidenceRepo) ListByTask(_ context.Context, taskID domain.TaskID) ([]*domain.Evidence, error) {
	var out []*domain.Evidence
	for _, e := range r.s.evidence {
		if e.Record().TaskID == taskID {
			out = append(out, e)
		}
	}
	return out, nil
}

type fpRepo struct{ s *fakeStore }

func (r fpRepo) Get(_ context.Context, v domain.FingerprintValue) (*domain.Fingerprint, error) {
	f, ok := r.s.fingerprints[v]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return f, nil
}
func (r fpRepo) Upsert(_ context.Context, f *domain.Fingerprint) error {
	r.s.fingerprints[f.Value()] = f
	return nil
}
func (r fpRepo) ClearTaskPointers(_ context.Context, taskID domain.TaskID) error {
	for v, f := range r.s.fingerprints {
		f.ClearTaskPointers(taskID)
		r.s.fingerprints[v] = f
	}
	return nil
}

type assetRepo struct{ s *fakeStore }

func (r assetRepo) Create(_ context.Context, a *domain.Asset) error {
	r.s.assets[a.ID()] = a
	return nil
}
func (r assetRepo) Get(_ context.Context, id domain.AssetID) (*domain.Asset, error) {
	a, ok := r.s.assets[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return a, nil
}
func (r assetRepo) List(_ context.Context, f domain.AssetFilter) ([]*domain.Asset, error) {
	var out []*domain.Asset
	for _, a := range r.s.assets {
		out = append(out, a)
	}
	return out, nil
}

type relRepo struct{ s *fakeStore }

func (r relRepo) Create(_ context.Context, rel *domain.Relationship) error {
	r.s.relations[rel.ID()] = rel
	return nil
}
func (r relRepo) Get(_ context.Context, id domain.RelationshipID) (*domain.Relationship, error) {
	rel, ok := r.s.relations[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return rel, nil
}
func (r relRepo) ListByEntity(_ context.Context, kind domain.EntityKind, id string) ([]*domain.Relationship, error) {
	var out []*domain.Relationship
	for _, rel := range r.s.relations {
		rec := rel.Record()
		if (rec.FromKind == kind && rec.FromID == id) || (rec.ToKind == kind && rec.ToID == id) {
			out = append(out, rel)
		}
	}
	return out, nil
}

// PurgeForTask 只做清理（B4 双端点规则），不写审计——审计由 Delete 写入（B3）。
func (r relRepo) PurgeForTask(_ context.Context, taskID domain.TaskID) (int, error) {
	return purgeRelationsForTask(r.s, taskID), nil
}

type auditRepo struct{ s *fakeStore }

func (r auditRepo) Create(_ context.Context, e *domain.AuditEvent) error {
	r.s.audits[e.ID()] = e
	return nil
}
func (r auditRepo) List(_ context.Context, f domain.AuditFilter) ([]*domain.AuditEvent, error) {
	var out []*domain.AuditEvent
	for _, e := range r.s.audits {
		out = append(out, e)
	}
	return out, nil
}
func (r auditRepo) Prune(_ context.Context, _ time.Time) (int, error) { return 0, nil }

// 验收 10：接口能表达领域所需的存取行为（完整业务流）。
func TestRepositoryInterfacesCoverDomainFlow(t *testing.T) {
	ctx := context.Background()
	store := newFakeStore()
	uow, err := store.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// 1. 创建任务并启动
	task := mustTask(t)
	if err := uow.Tasks().Create(ctx, task); err != nil {
		t.Fatal(err)
	}
	if err := task.Start(); err != nil {
		t.Fatal(err)
	}
	if err := uow.Tasks().Save(ctx, task); err != nil {
		t.Fatal(err)
	}

	// 2. 输入清单
	in, err := domain.NewScanInput(task.ID(), domain.ScanInputOption{
		Path:   "config.yaml",
		SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := uow.Inputs().Create(ctx, in); err != nil {
		t.Fatal(err)
	}

	// 3. 指纹 + Finding（按任务独立）
	fp, err := domain.NewFingerprint("ffeeddccbbaa99887766554433221100", "hardcoded_cred", 2, task.CreatedAt(), task.ID())
	if err != nil {
		t.Fatal(err)
	}
	if err := uow.Fingerprints().Upsert(ctx, fp); err != nil {
		t.Fatal(err)
	}
	fo := findingOpt(task.ID())
	f, err := domain.NewFinding(fo)
	if err != nil {
		t.Fatal(err)
	}
	if err := uow.Findings().Create(ctx, f); err != nil {
		t.Fatal(err)
	}

	// 4. Evidence 归属一致
	ev, err := domain.NewEvidence(f, domain.EvidenceOption{
		InputID: in.ID(),
		Part:    domain.PartText,
		Context: "password = \"***\"",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := uow.Evidence().Create(ctx, ev); err != nil {
		t.Fatal(err)
	}

	// 5. 关系（无证据不建关系）
	rel, err := domain.NewRelationship(domain.RelationshipOption{
		FromKind:    domain.EntityFinding,
		FromID:      string(f.ID()),
		ToKind:      domain.EntityFingerprint,
		ToID:        string(fp.Value()),
		Rel:         domain.RelSameFingerprint,
		EvidenceRef: ev.ID(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := uow.Relationships().Create(ctx, rel); err != nil {
		t.Fatal(err)
	}

	// 6. 人工处置状态流转
	if err := uow.Findings().UpdateStatus(ctx, f.ID(), domain.FindingFalsePositive); err != nil {
		t.Fatal(err)
	}

	// 7. 审计
	ae, err := domain.NewAuditEvent(domain.AuditEventOption{
		Actor:  domain.ActorSystem,
		Action: domain.AuditTaskCreated,
		Detail: map[string]string{"task": string(task.ID())},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := uow.Audit().Create(ctx, ae); err != nil {
		t.Fatal(err)
	}

	// 查询验证
	got, err := uow.Findings().ListByTask(ctx, task.ID())
	if err != nil || len(got) != 1 {
		t.Fatalf("ListByTask = %d, %v", len(got), err)
	}
	if got[0].Status() != domain.FindingFalsePositive {
		t.Errorf("状态未持久化到实体: %s", got[0].Status())
	}
	evs, err := uow.Evidence().ListByFinding(ctx, f.ID())
	if err != nil || len(evs) != 1 {
		t.Fatalf("ListByFinding = %d, %v", len(evs), err)
	}
	if !evs[0].BelongsTo(got[0]) {
		t.Error("证据与 Finding 归属必须一致")
	}

	// task rm 语义：级联删除 + 关系清理 + 指纹保留
	if err := uow.Tasks().Delete(ctx, task.ID()); err != nil {
		t.Fatal(err)
	}
	if _, err := uow.Tasks().Get(ctx, task.ID()); !errors.Is(err, domain.ErrNotFound) {
		t.Error("任务应被删除")
	}
	if rest, _ := uow.Findings().ListByTask(ctx, task.ID()); len(rest) != 0 {
		t.Error("Finding 应随任务级联删除")
	}
	if rest, _ := uow.Evidence().ListByTask(ctx, task.ID()); len(rest) != 0 {
		t.Error("Evidence 应随任务级联删除")
	}
	if rest, _ := uow.Relationships().ListByEntity(ctx, domain.EntityFinding, string(f.ID())); len(rest) != 0 {
		t.Error("引用被删 Finding 的关系必须清理（无悬空引用）")
	}
	if fpAfter, err := uow.Fingerprints().Get(ctx, fp.Value()); err != nil {
		t.Error("指纹是共享实体，不得随任务删除")
	} else {
		rec := fpAfter.Record()
		if rec.FirstTaskID != "" || rec.LastTaskID != "" {
			t.Error("task rm 后指纹历史指针应置空")
		}
		if rec.TotalHits != 1 {
			t.Errorf("指纹累计不应被删除重置: %d", rec.TotalHits)
		}
	}
	if err := uow.Commit(); err != nil {
		t.Fatal(err)
	}
	if !store.committed {
		t.Error("Commit 未生效")
	}
}

// SecretProvider 是 domain 定义的密钥端口（normalize 注入点）。
func TestSecretProviderInterface(t *testing.T) {
	typ := reflect.TypeOf((*domain.SecretProvider)(nil)).Elem()
	if typ.NumMethod() != 1 || !hasMethod(typ, "Secret") {
		t.Errorf("SecretProvider 接口应只有 Secret(): %v", methodNames(typ))
	}
	// 可实现性
	var sp domain.SecretProvider = staticSecret{}
	s, err := sp.Secret()
	if err != nil || len(s) != 32 {
		t.Errorf("Secret() = %d bytes, %v", len(s), err)
	}
}

type staticSecret struct{}

func (staticSecret) Secret() ([]byte, error) {
	s := make([]byte, 32)
	return s, nil
}

// Store/UnitOfWork 面必须能被实现（fakeStore/fakeUoW 即证明）。
var (
	_ domain.Store          = (*fakeStore)(nil)
	_ domain.UnitOfWork     = (*fakeUoW)(nil)
	_ domain.TaskRepository = taskRepo{}
)

// ---- B3：task rm 审计契约（责任唯一，不重复不遗漏）----

func countAudit(s *fakeStore, action domain.AuditAction) int {
	n := 0
	for _, e := range s.audits {
		if e.Record().Action == action {
			n++
		}
	}
	return n
}

// B3：Delete 是审计唯一责任方——task.removed 与 relationship.purged 各写恰好一次。
func TestTaskDeleteWritesAuditsOnce(t *testing.T) {
	ctx := context.Background()
	store := newFakeStore()
	uow, _ := store.Begin(ctx)

	task := mustTask(t)
	_ = uow.Tasks().Create(ctx, task)
	f, _ := domain.NewFinding(findingOpt(task.ID()))
	_ = uow.Findings().Create(ctx, f)
	ev, _ := domain.NewEvidence(f, domain.EvidenceOption{Part: domain.PartText, Context: "x"})
	_ = uow.Evidence().Create(ctx, ev)
	// 两条关系（同任务），purged 审计仍应只写一条
	for i := 0; i < 2; i++ {
		rel, _ := domain.NewRelationship(domain.RelationshipOption{
			FromKind: domain.EntityFinding, FromID: string(f.ID()),
			ToKind: domain.EntityAsset, ToID: "ASSETX",
			Rel: domain.RelFoundIn, EvidenceRef: ev.ID(),
		})
		_ = uow.Relationships().Create(ctx, rel)
	}

	if err := uow.Tasks().Delete(ctx, task.ID()); err != nil {
		t.Fatal(err)
	}
	if n := countAudit(store, domain.AuditTaskRemoved); n != 1 {
		t.Errorf("task.removed 应恰好 1 条，实际 %d", n)
	}
	if n := countAudit(store, domain.AuditRelationshipPurged); n != 1 {
		t.Errorf("relationship.purged 应恰好 1 条（多条清理合并为一条事件），实际 %d", n)
	}
	if store.purged != 2 {
		t.Errorf("应清理 2 条关系，实际 %d", store.purged)
	}
}

// B3：PurgeForTask 只清理不写审计（审计责任唯一在 Delete）。
func TestPurgeForTaskWritesNoAudit(t *testing.T) {
	ctx := context.Background()
	store := newFakeStore()
	uow, _ := store.Begin(ctx)

	task := mustTask(t)
	_ = uow.Tasks().Create(ctx, task)
	rel, _ := domain.NewRelationship(domain.RelationshipOption{
		FromKind: domain.EntityTask, FromID: string(task.ID()),
		ToKind: domain.EntityAsset, ToID: "ASSETY",
		Rel: domain.RelFoundIn, EvidenceRef: "EVSOME",
	})
	_ = uow.Relationships().Create(ctx, rel)

	n, err := uow.Relationships().PurgeForTask(ctx, task.ID())
	if err != nil || n != 1 {
		t.Fatalf("PurgeForTask = %d, %v", n, err)
	}
	if len(store.audits) != 0 {
		t.Errorf("PurgeForTask 不得写审计，实际 %d 条", len(store.audits))
	}
}

// ---- B4：Relationship 双端点清理边界 ----

// B4：asset→task / task→asset / finding→task 均清理；无关关系保留。
func TestRelationshipPurgeBothEndpoints(t *testing.T) {
	ctx := context.Background()
	store := newFakeStore()
	uow, _ := store.Begin(ctx)

	taskA := mustTask(t)
	_ = uow.Tasks().Create(ctx, taskA)
	taskB := mustTask(t)
	_ = uow.Tasks().Create(ctx, taskB)

	fA, _ := domain.NewFinding(findingOpt(taskA.ID()))
	_ = uow.Findings().Create(ctx, fA)
	evA, _ := domain.NewEvidence(fA, domain.EvidenceOption{Part: domain.PartText, Context: "a"})
	_ = uow.Evidence().Create(ctx, evA)
	fB, _ := domain.NewFinding(findingOpt(taskB.ID()))
	_ = uow.Findings().Create(ctx, fB)
	evB, _ := domain.NewEvidence(fB, domain.EvidenceOption{Part: domain.PartText, Context: "b"})
	_ = uow.Evidence().Create(ctx, evB)

	mk := func(fromK domain.EntityKind, fromID string, toK domain.EntityKind, toID string, ev domain.EvidenceID) domain.RelationshipID {
		rel, err := domain.NewRelationship(domain.RelationshipOption{
			FromKind: fromK, FromID: fromID, ToKind: toK, ToID: toID,
			Rel: domain.RelFoundIn, EvidenceRef: ev,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := uow.Relationships().Create(ctx, rel); err != nil {
			t.Fatal(err)
		}
		return rel.ID()
	}

	rAssetToTask := mk(domain.EntityAsset, "AST1", domain.EntityTask, string(taskA.ID()), evA.ID())
	rTaskToAsset := mk(domain.EntityTask, string(taskA.ID()), domain.EntityAsset, "AST2", evA.ID())
	rFindingToTask := mk(domain.EntityFinding, string(fA.ID()), domain.EntityTask, string(taskA.ID()), evA.ID())
	rKept := mk(domain.EntityAsset, "AST3", domain.EntityFingerprint, "fp-keep", evB.ID())
	rKeptFinding := mk(domain.EntityFinding, string(fB.ID()), domain.EntityAsset, "AST4", evB.ID())

	if err := uow.Tasks().Delete(ctx, taskA.ID()); err != nil {
		t.Fatal(err)
	}

	for _, id := range []domain.RelationshipID{rAssetToTask, rTaskToAsset, rFindingToTask} {
		if _, err := uow.Relationships().Get(ctx, id); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("关系 %s 引用被删任务/发现，必须清理", id)
		}
	}
	for _, id := range []domain.RelationshipID{rKept, rKeptFinding} {
		if _, err := uow.Relationships().Get(ctx, id); err != nil {
			t.Errorf("关系 %s 两端实体存活且证据在，必须保留: %v", id, err)
		}
	}

	// taskB 的数据不受影响
	if rest, _ := uow.Findings().ListByTask(ctx, taskB.ID()); len(rest) != 1 {
		t.Error("taskB 的 Finding 不受影响")
	}
}

func (r registryRepo) FindingsByKey(_ context.Context, _ domain.DedupKey) ([]domain.FindingID, error) {
	return nil, nil
}
