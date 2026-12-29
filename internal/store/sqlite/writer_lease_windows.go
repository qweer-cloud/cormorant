//go:build windows

package sqlite

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// lockByteRange 非阻塞获取文件字节区间 [0,1) 的排他锁（LockFileEx）。
// 返回 acquired=false 表示锁正被其他句柄/进程持有（非错误）；锁绑定具体句柄，
// 关闭其他句柄不会误解锁，进程退出或崩溃时由内核自动释放。
func lockByteRange(f *os.File) (bool, error) {
	err := windows.LockFileEx(
		windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, new(windows.Overlapped),
	)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return false, nil
	}
	return false, err
}

func unlockByteRange(f *os.File) {
	_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, new(windows.Overlapped))
}

// isTransientLeaseLockErr 判断 Windows 并发首建锁文件时的瞬时竞争错误
// （CreateFile 安全描述符/共享模式尚未就绪或外部防护软件瞬时占用）。
func isTransientLeaseLockErr(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
		errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
		errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}
