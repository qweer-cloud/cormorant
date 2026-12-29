package sqlite

import (
	"context"
	"database/sql"

	"cormorant/internal/domain"
)

// 本文件仅测试可见（_test.go）。生产构建不含 SetDeleteFailPoint / LockUnitOfWork。

// DeleteFail* 故障注入阶段常量。
const (
	DeleteFailAfterCascade     = failAfterCascade
	DeleteFailAfterPurge       = failAfterPurge
	DeleteFailAfterFingerprint = failAfterFingerprint
	DeleteFailAfterAuditPurged = failAfterAuditPurged
	DeleteFailSavepointCleanup = failSavepointCleanup
)

// SetDeleteFailPoint 注入 deleteTask 阶段故障，返回还原函数。
func SetDeleteFailPoint(f func(stage string) error) (restore func()) {
	old := deleteFailPoint
	deleteFailPoint = f
	return func() { deleteFailPoint = old }
}

// LockUnitOfWork 持有该 UnitOfWork 的操作锁，模拟"操作已获准、尚未完成"。
func LockUnitOfWork(u domain.UnitOfWork) (release func()) {
	un := u.(*unit)
	un.mu.Lock()
	return un.mu.Unlock
}

// ExecRaw 在事务连接上执行任意 SQL（测试触发器/底层约束用）。
func ExecRaw(u domain.UnitOfWork, query string, args ...any) error {
	un := u.(*unit)
	unlock, err := un.beginOp(context.Background())
	if err != nil {
		return err
	}
	defer unlock()
	return un.exec(query, args...)
}

// DBStats 暴露连接池统计（仅测试用：验证坏连接被丢弃而非回池）。
func (s *Store) DBStats() sql.DBStats { return s.db.Stats() }
