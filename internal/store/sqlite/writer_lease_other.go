//go:build !windows

package sqlite

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// lockByteRange 非阻塞获取排他 flock（LOCK_EX|LOCK_NB）。锁关联打开文件描述，
// 关闭其他独立 open 句柄不会释放本句柄的锁；进程退出或崩溃由内核自动释放。
func lockByteRange(f *os.File) (bool, error) {
	err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
		return false, nil
	}
	return false, err
}

func unlockByteRange(f *os.File) {
	_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
}

// isTransientLeaseLockErr POSIX 的 flock/open 对同一 inode 无 Windows CreateFile 首建竞争，
// 权限错误应立即失败，不做重试。
func isTransientLeaseLockErr(err error) bool {
	return false
}
