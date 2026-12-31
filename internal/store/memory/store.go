// Package memory 实现 domain 仓储接口的内存版 Store（P1.1）。
//
// 事务模型（正确性优先，见交付报告 §C；F2/F3 修订）：
//   - 单写者：Begin 独占事务槽（channel 容量 1），并发事务串行化，杜绝静默覆盖；
//   - 工作副本：Begin 时深拷贝 committed 数据袋，事务内 read-your-writes；
//   - Commit 指针交换提交，全有或全无；Rollback 丢弃副本；
//   - 仓储操作与 Commit/Rollback 互斥（beginOp 全程持锁），同 UnitOfWork 并发安全；
//   - task rm（deleteTask）语句级原子：整袋副本上完成后换入，失败零残留；
//   - 实体经 Record()/FromRecord() 往返克隆，查询结果与内部状态隔离。
//   - 错误契约：任何仓储操作失败后调用方必须 Rollback，不得 Commit。
//
// 依赖仅 domain（不泄漏 SQL/存储细节）。
package memory

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"cormorant/internal/domain"
)

// 本包事务错误（不修改 domain 哨兵）。
var (
	// ErrTxnClosed 事务结束后继续使用 UnitOfWork。
	ErrTxnClosed = errors.New("memory: 事务已结束")
	// ErrTooManyRows 列表查询超过硬上限（与 sqlite 一致）。
	ErrTooManyRows = errors.New("memory: 查询结果超过上限，请缩小过滤条件或分页")
	// ErrKeyMismatch fingerprint key_id 绑定不一致（与 sqlite 一致）。
	ErrKeyMismatch = errors.New("memory: fingerprint key_id 与数据库绑定不一致")
	// ErrFingerprintCollision 指纹碰撞 rule_id 不一致（与 sqlite 一致）。
	ErrFingerprintCollision = errors.New("memory: 指纹碰撞（rule_id 不一致），拒绝覆盖")
)

// maxListRows/maxFilterItems 与 sqlite 后端一致的列表上限（C-19）。
const (
	maxListRows    = 1_000_000
	maxFilterItems = 1000
)

func checkCapped(limit, n int) error {
	if (limit <= 0 || limit > maxListRows) && n > maxListRows {
		return fmt.Errorf("%w（上限 %d 行）", ErrTooManyRows, maxListRows)
	}
	return nil
}

func checkFilterLen(name string, n int) error {
	if n > maxFilterItems {
		return fmt.Errorf("%w: %s 过滤项 %d 超过上限 %d", domain.ErrInvalidArgument, name, n, maxFilterItems)
	}
	return nil
}

// normTime 与 sqlite 落库口径对齐：UTC、去 monotonic（C-12 精度一致）。
func normTime(t time.Time) time.Time {
	if t.IsZero() {
		return t
	}
	return t.UTC().Round(0)
}

func normTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := normTime(*t)
	return &v
}

// Store 是内存仓储入口，实现 domain.Store。
type Store struct {
	mu        sync.RWMutex
	committed bag
	txSem     chan struct{} // 容量 1：写事务互斥
}

// New 创建空内存 Store。
func New() *Store {
	return &Store{
		committed: newBag(),
		txSem:     make(chan struct{}, 1),
	}
}

// Begin 开启事务单元。同一时刻仅一个活跃事务（单写者）；
// 若槽位被占用则阻塞至前一事务结束，ctx 取消则返回 ctx.Err()。
func (s *Store) Begin(ctx context.Context) (domain.UnitOfWork, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case s.txSem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		<-s.txSem
		return nil, err
	}

	s.mu.RLock()
	w, err := s.committed.clone()
	s.mu.RUnlock()
	if err != nil {
		<-s.txSem // 释放槽位
		return nil, fmt.Errorf("memory: 事务工作副本构建失败: %w", err)
	}

	return &unit{store: s, w: w, ctx: ctx}, nil
}

// BeginReadOnly 开启纯读快照单元：深拷贝 committed，不占单写者槽，
// 与活跃写事务并发读旧快照。以 Rollback 结束；Commit 失败关闭。
func (s *Store) BeginReadOnly(ctx context.Context) (domain.UnitOfWork, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	w, err := s.committed.clone()
	s.mu.RUnlock()
	if err != nil {
		return nil, fmt.Errorf("memory: 只读快照构建失败: %w", err)
	}
	return &unit{store: s, w: w, ctx: ctx, readOnly: true}, nil
}

// bag 是一组实体存储（key=实体 ID）。事务工作副本与 committed 同构。
type bag struct {
	tasks         map[domain.TaskID]*domain.ScanTask
	inputs        map[domain.InputID]*domain.ScanInput
	findings      map[domain.FindingID]*domain.Finding
	evidence      map[domain.EvidenceID]*domain.Evidence
	fingerprints  map[domain.FingerprintValue]*domain.Fingerprint
	assets        map[domain.AssetID]*domain.Asset
	relationships map[domain.RelationshipID]*domain.Relationship
	audits        map[domain.AuditEventID]*domain.AuditEvent
	meta          map[string]string
	fpKeyIDs      map[domain.FingerprintValue]string
	registry      map[domain.DedupKey]domain.RegistryRecord
	targets       map[string]domain.TargetRecord
	dedupLinks    map[dedupLink]domain.TaskID
}

// dedupLink finding 与去重键的关联键（值 = 所属任务）。
type dedupLink struct {
	findingID domain.FindingID
	key       domain.DedupKey
}

func newBag() bag {
	return bag{
		tasks:         make(map[domain.TaskID]*domain.ScanTask),
		inputs:        make(map[domain.InputID]*domain.ScanInput),
		findings:      make(map[domain.FindingID]*domain.Finding),
		evidence:      make(map[domain.EvidenceID]*domain.Evidence),
		fingerprints:  make(map[domain.FingerprintValue]*domain.Fingerprint),
		assets:        make(map[domain.AssetID]*domain.Asset),
		relationships: make(map[domain.RelationshipID]*domain.Relationship),
		audits:        make(map[domain.AuditEventID]*domain.AuditEvent),
		meta:          make(map[string]string),
		fpKeyIDs:      make(map[domain.FingerprintValue]string),
		registry:      make(map[domain.DedupKey]domain.RegistryRecord),
		targets:       make(map[string]domain.TargetRecord),
		dedupLinks:    make(map[dedupLink]domain.TaskID),
	}
}

// clone 深拷贝数据袋（实体经 Record/FromRecord 往返，B1 深拷贝语义）。
func (b bag) clone() (bag, error) {
	nb := newBag()
	for k, v := range b.tasks {
		c, err := cloneTask(v)
		if err != nil {
			return nb, fmt.Errorf("clone task %s: %w", k, err)
		}
		nb.tasks[k] = c
	}
	for k, v := range b.inputs {
		c, err := domain.ScanInputFromRecord(v.Record())
		if err != nil {
			return nb, fmt.Errorf("clone input %s: %w", k, err)
		}
		nb.inputs[k] = c
	}
	for k, v := range b.findings {
		c, err := cloneFinding(v)
		if err != nil {
			return nb, fmt.Errorf("clone finding %s: %w", k, err)
		}
		nb.findings[k] = c
	}
	for k, v := range b.evidence {
		c, err := cloneEvidence(v)
		if err != nil {
			return nb, fmt.Errorf("clone evidence %s: %w", k, err)
		}
		nb.evidence[k] = c
	}
	for k, v := range b.fingerprints {
		c, err := cloneFingerprint(v)
		if err != nil {
			return nb, fmt.Errorf("clone fingerprint %s: %w", k, err)
		}
		nb.fingerprints[k] = c
	}
	for k, v := range b.assets {
		c, err := cloneAsset(v)
		if err != nil {
			return nb, fmt.Errorf("clone asset %s: %w", k, err)
		}
		nb.assets[k] = c
	}
	for k, v := range b.relationships {
		c, err := domain.RelationshipFromRecord(v.Record())
		if err != nil {
			return nb, fmt.Errorf("clone relationship %s: %w", k, err)
		}
		nb.relationships[k] = c
	}
	for k, v := range b.audits {
		c, err := cloneAudit(v)
		if err != nil {
			return nb, fmt.Errorf("clone audit %s: %w", k, err)
		}
		nb.audits[k] = c
	}
	for k, v := range b.meta {
		nb.meta[k] = v
	}
	for k, v := range b.fpKeyIDs {
		nb.fpKeyIDs[k] = v
	}
	for k, v := range b.registry {
		nb.registry[k] = cloneRegistryRecord(v)
	}
	for k, v := range b.dedupLinks {
		nb.dedupLinks[k] = v
	}
	for k, v := range b.targets {
		nb.targets[k] = v
	}
	return nb, nil
}

// cloneRegistryRecord 深拷贝注册表记录（指针字段隔离，时间与 sqlite 口径对齐）。
func cloneRegistryRecord(r domain.RegistryRecord) domain.RegistryRecord {
	r.FirstSeen = normTime(r.FirstSeen)
	r.LastSeen = normTime(r.LastSeen)
	r.AIVerdictAt = normTimePtr(r.AIVerdictAt)
	r.HumanVerdictAt = normTimePtr(r.HumanVerdictAt)
	r.ReportStatusAt = normTimePtr(r.ReportStatusAt)
	if r.LastEntryIndex != nil {
		v := *r.LastEntryIndex
		r.LastEntryIndex = &v
	}
	if r.LastByteOffset != nil {
		v := *r.LastByteOffset
		r.LastByteOffset = &v
	}
	return r
}

// cloneEntity 单实体克隆（经 Record/FromRecord 隔离引用）。
func cloneTask(t *domain.ScanTask) (*domain.ScanTask, error) {
	rec := t.Record()
	rec.CreatedAt = normTime(rec.CreatedAt)
	rec.StartedAt = normTimePtr(rec.StartedAt)
	rec.FinishedAt = normTimePtr(rec.FinishedAt)
	return domain.ScanTaskFromRecord(rec)
}

func cloneFinding(f *domain.Finding) (*domain.Finding, error) {
	rec := f.Record()
	rec.FoundAt = normTime(rec.FoundAt)
	rec.CreatedAt = normTime(rec.CreatedAt)
	return domain.FindingFromRecord(rec)
}

func cloneInput(in *domain.ScanInput) (*domain.ScanInput, error) {
	return domain.ScanInputFromRecord(in.Record())
}

func cloneEvidence(e *domain.Evidence) (*domain.Evidence, error) {
	rec := e.Record()
	rec.FoundAt = normTime(rec.FoundAt)
	return domain.EvidenceFromRecord(rec)
}

func cloneFingerprint(f *domain.Fingerprint) (*domain.Fingerprint, error) {
	rec := f.Record()
	rec.FirstSeen = normTime(rec.FirstSeen)
	rec.LastSeen = normTime(rec.LastSeen)
	return domain.FingerprintFromRecord(rec)
}

func cloneAsset(a *domain.Asset) (*domain.Asset, error) {
	rec := a.Record()
	rec.FirstSeen = normTime(rec.FirstSeen)
	rec.LastSeen = normTime(rec.LastSeen)
	return domain.AssetFromRecord(rec)
}

func cloneRelationship(r *domain.Relationship) (*domain.Relationship, error) {
	return domain.RelationshipFromRecord(r.Record())
}

func cloneAudit(a *domain.AuditEvent) (*domain.AuditEvent, error) {
	rec := a.Record()
	rec.At = normTime(rec.At)
	return domain.AuditEventFromRecord(rec)
}
