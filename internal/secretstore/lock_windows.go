//go:build windows

package secretstore

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// acquireDirLock 在目录内取得跨进程排他文件锁（LockFileEx）。
// 锁文件本身永久保留（不通过删除解决竞争）；进程崩溃后由操作系统释放句柄锁。
// 打开/加锁对瞬时共享冲突（并发首建、ACL 写入）重试直到超时。
func acquireDirLock(lockPath string) (*os.File, func(), error) {
	deadline := time.Now().Add(lockWaitTimeout)
	var lastErr error
	for {
		if fi, err := os.Lstat(lockPath); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				return nil, nil, errLockNotRegular
			}
		}
		f, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			lastErr = err
			if time.Now().After(deadline) {
				return nil, nil, lastErr
			}
			time.Sleep(lockPollInterval)
			continue
		}
		// 拒绝符号链接/非普通文件（防锁文件路径替换）；ACL 收紧失败视为瞬时错误重试。
		if err := hardenExistingFile(lockPath); err != nil {
			_ = f.Close()
			lastErr = err
			if time.Now().After(deadline) {
				return nil, nil, lastErr
			}
			time.Sleep(lockPollInterval)
			continue
		}
		ol := new(windows.Overlapped)
		err = windows.LockFileEx(
			windows.Handle(f.Fd()),
			windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
			0, 1, 0, ol,
		)
		if err == nil {
			unlock := func() {
				_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, new(windows.Overlapped))
				_ = f.Close()
			}
			return f, unlock, nil
		}
		_ = f.Close()
		lastErr = err
		if time.Now().After(deadline) {
			return nil, nil, lastErr
		}
		time.Sleep(lockPollInterval)
	}
}

var errLockNotRegular = errors.New("secretstore: 锁路径不是普通文件")
