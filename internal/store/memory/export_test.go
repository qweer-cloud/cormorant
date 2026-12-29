package memory

import "cormorant/internal/domain"

// 本文件仅测试可见（_test.go 后缀），暴露故障注入与锁边界测试控制。
// 生产代码不引用本文件的任何导出名。

// DeleteFail* 故障注入阶段常量（对应 delete.go 内部阶段）。
const (
	DeleteFailAfterCascade     = failAfterCascade
	DeleteFailAfterPurge       = failAfterPurge
	DeleteFailAfterFingerprint = failAfterFingerprint
	DeleteFailAfterAuditPurged = failAfterAuditPurged
)

// SetDeleteFailPoint 注入 deleteTask 阶段故障，返回还原函数。
// 仅供测试使用；生产路径 deleteFailPoint 恒为 nil。
func SetDeleteFailPoint(f func(stage string) error) (restore func()) {
	old := deleteFailPoint
	deleteFailPoint = f
	return func() { deleteFailPoint = old }
}

// LockUnitOfWork 持有该 UnitOfWork 的操作锁，模拟"仓储操作已获准、尚未完成"，
// 返回解锁函数。仅供测试验证 Commit/Rollback 与仓储操作的互斥边界（F2）。
func LockUnitOfWork(u domain.UnitOfWork) (release func()) {
	un := u.(*unit)
	un.mu.Lock()
	return un.mu.Unlock
}
