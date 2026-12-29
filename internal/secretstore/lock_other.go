//go:build !windows

package secretstore

import (
	"errors"
	"os"
	"syscall"
	"time"
)

// acquireDirLock 使用 flock(2) 取得跨进程排他锁；锁文件永久保留。
// 进程退出后内核自动释放 flock，不会留下永久锁。
func acquireDirLock(lockPath string) (*os.File, func(), error) {
	if fi, err := os.Lstat(lockPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return nil, nil, errLockNotRegular
		}
	} else if !os.IsNotExist(err) {
		return nil, nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, nil, err
	}
	// 句柄式修复宽权限（不跟随路径，C-10/C-17）。
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, errLockNotRegular
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	deadline := time.Now().Add(lockWaitTimeout)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			unlock := func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
			}
			return f, unlock, nil
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, nil, errLockTimeout
		}
		time.Sleep(lockPollInterval)
	}
}

var errLockNotRegular = errors.New("secretstore: 锁路径不是普通文件")
