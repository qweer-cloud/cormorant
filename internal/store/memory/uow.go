package memory

import (
	"context"
	"sync"

	"cormorant/internal/domain"
)

// unit 是一个事务单元，实现 domain.UnitOfWork。
// 全部读写落在工作副本 w 上；Commit 交换到 committed，Rollback 丢弃。
// 并发契约（F2）：同一 UnitOfWork 的仓储操作、Commit、Rollback 互斥串行
// （mu 全程持有），并发调用安全；任何仓储操作返回错误后调用方必须
// Rollback，不得 Commit（fail-stop 约定，见 domain.UnitOfWork）。
type unit struct {
	store    *Store
	w        bag
	ctx      context.Context
	mu       sync.Mutex
	done     bool
	readOnly bool // BeginReadOnly 快照：不占 txSem，Commit 失败关闭
}

var (
	_ domain.Store         = (*Store)(nil)
	_ domain.ReadOnlyStore = (*Store)(nil)
	_ domain.UnitOfWork    = (*unit)(nil)
)

// beginOp 检查事务活跃性并锁定本次仓储操作，返回解锁函数（调用方 defer）。
// 同步边界（F2 修订）：全部仓储操作与 Commit/Rollback 在 u.mu 上互斥——
//   - 事务结束后一切操作返回 ErrTxnClosed，不可能再触碰工作副本或 committed；
//   - 操作持锁期间 Commit/Rollback 阻塞等待，关闭"检查后、写入前"的 TOCTOU
//     窗口（旧 guard 检查即放锁，存在提交后继续写入已提交数据的竞态）；
//   - 同一 UnitOfWork 上的并发调用安全（内部串行化）。
func (u *unit) beginOp(ctx context.Context) (func(), error) {
	u.mu.Lock()
	if u.done {
		u.mu.Unlock()
		return nil, ErrTxnClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		u.mu.Unlock()
		return nil, err
	}
	if u.ctx != nil {
		if err := u.ctx.Err(); err != nil {
			u.mu.Unlock()
			return nil, err
		}
	}
	return u.mu.Unlock, nil
}

// Tasks 返回任务仓储。
func (u *unit) Tasks() domain.TaskRepository { return taskRepo{u} }

// Inputs 返回输入清单仓储。
func (u *unit) Inputs() domain.ScanInputRepository { return inputRepo{u} }

// Findings 返回发现仓储。
func (u *unit) Findings() domain.FindingRepository { return findingRepo{u} }

// Evidence 返回证据仓储。
func (u *unit) Evidence() domain.EvidenceRepository { return evidenceRepo{u} }

// Fingerprints 返回指纹仓储。
func (u *unit) Fingerprints() domain.FingerprintRepository { return fingerprintRepo{u} }

// Assets 返回资产仓储。
func (u *unit) Assets() domain.AssetRepository { return assetRepo{u} }

// Relationships 返回关系仓储。
func (u *unit) Relationships() domain.RelationshipRepository { return relRepo{u} }

// Audit 返回审计仓储。
func (u *unit) Audit() domain.AuditEventRepository { return auditRepo{u} }

// Registry 返回跨任务注册表仓储。
func (u *unit) Registry() domain.RegistryRepository { return registryRepo{u} }

// Targets 返回目标登记仓储。
func (u *unit) Targets() domain.TargetRepository { return targetRepo{u} }

// Commit 提交事务：工作副本成为 committed（单指针交换，全有或全无）。
// 与仓储操作互斥（同持 u.mu）：进行中的操作先完成并纳入提交，之后的操作被拒。
func (u *unit) Commit() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.done {
		return ErrTxnClosed
	}
	u.done = true
	if u.readOnly {
		return ErrTxnClosed
	}
	if u.ctx != nil {
		if err := u.ctx.Err(); err != nil {
			// 与 sqlite 一致：事务 ctx 已取消则不提交（C-11）。
			<-u.store.txSem
			return err
		}
	}

	u.store.mu.Lock()
	u.store.committed = u.w
	u.store.mu.Unlock()

	<-u.store.txSem // 释放事务槽
	return nil
}

// Rollback 丢弃工作副本，committed 不变。
func (u *unit) Rollback() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.done {
		return ErrTxnClosed
	}
	u.done = true
	if !u.readOnly {
		<-u.store.txSem
	}
	return nil
}
