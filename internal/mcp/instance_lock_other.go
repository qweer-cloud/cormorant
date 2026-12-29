//go:build !windows

package mcp

import (
	"errors"
	"os"
	"time"
)

func acquireInstanceLock(lockPath string) (*os.File, error) {
	return nil, errors.New("不支持的平台安全能力：单实例文件锁")
}

func lockAuditHandle(f *os.File) error {
	return errors.New("不支持的平台安全能力：文件句柄加锁")
}

func unlockAuditHandle(f *os.File) error {
	return errors.New("不支持的平台安全能力：文件句柄解锁")
}

func lockAuditStartupHandle(f *os.File, timeout time.Duration) error {
	return errors.New("不支持的平台安全能力：启动文件加锁")
}

func isLockConflictErr(err error) bool {
	return false
}

func isSharingViolationErr(err error) bool {
	return false
}
