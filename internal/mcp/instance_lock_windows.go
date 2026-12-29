//go:build windows

package mcp

import (
	"errors"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// acquireInstanceLock 打开并加固实例锁文件后，单次非阻塞获取 LockFileEx 排他锁。
// 锁文件永久保留不删除；加锁失败立即关闭句柄返回错误。
func acquireInstanceLock(lockPath string) (*os.File, error) {
	f, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	st, err := os.Lstat(lockPath)
	if err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("实例锁路径不是普通文件")
	}
	attrs, err := platformFileAttrs(lockPath)
	if err != nil || attrs&fileAttributeReparsePoint != 0 {
		_ = f.Close()
		return nil, errors.New("实例锁路径包含 reparse point 或属性不可读")
	}
	// D-18：打开后复核句柄最终路径与锁路径一致（防换名重定向）。
	if final, ferr := platformFinalPath(lockPath); ferr == nil && final != "" {
		if lp, lerr := platformLongPath(lockPath); lerr == nil && !equalFoldPath(final, lp) {
			_ = f.Close()
			return nil, errors.New("实例锁最终路径与目标不一致")
		}
	}
	if _, nlink, ierr := platformFileIdentity(lockPath); ierr == nil && nlink > 1 {
		_ = f.Close()
		return nil, errors.New("实例锁文件为硬链接，拒绝")
	}
	if err := applyProtectedFileDACL(lockPath); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := lockAuditHandle(f); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// lockAuditHandle 对句柄前 1 字节做单次排他立即返回锁（不重试）。
func lockAuditHandle(f *os.File) error {
	if f == nil {
		return errors.New("文件句柄为空")
	}
	ol := new(windows.Overlapped)
	return windows.LockFileEx(
		windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, ol,
	)
}

// unlockAuditHandle 释放句柄前 1 字节的排他锁。
func unlockAuditHandle(f *os.File) error {
	if f == nil {
		return errors.New("文件句柄为空")
	}
	ol := new(windows.Overlapped)
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, ol)
}

// lockAuditStartupHandle 在启动阶段的有界时间窗口内按 25ms 间隔重试获取排他锁。
func lockAuditStartupHandle(f *os.File, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		err := lockAuditHandle(f)
		if err == nil {
			return nil
		}
		lastErr = err
		now := time.Now()
		if now.After(deadline) || now.Equal(deadline) {
			return lastErr
		}
		sleepFor := 25 * time.Millisecond
		if rem := deadline.Sub(now); rem < sleepFor {
			sleepFor = rem
		}
		if sleepFor > 0 {
			time.Sleep(sleepFor)
		}
	}
}

func isLockConflictErr(err error) bool {
	return errors.Is(err, windows.ERROR_LOCK_VIOLATION) || errors.Is(err, windows.ERROR_SHARING_VIOLATION)
}

func isSharingViolationErr(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION)
}

func equalFoldPath(a, b string) bool {
	return len(a) == len(b) && (a == b || strings.EqualFold(a, b))
}
