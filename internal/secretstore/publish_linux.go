//go:build linux

package secretstore

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// publishNoReplace 把 tmp 发布为 dst（dst 必须不存在，绝不覆盖）：
// 优先硬链接；文件系统不支持硬链接（FAT/网络盘等）时回退
// renameat2(RENAME_NOREPLACE)（C-16）。
func publishNoReplace(tmpPath, dst string) error {
	err := os.Link(tmpPath, dst)
	if err == nil {
		return nil
	}
	if errors.Is(err, os.ErrExist) {
		return err
	}
	// 回退：原子不覆盖重命名。
	rerr := unix.Renameat2(unix.AT_FDCWD, tmpPath, unix.AT_FDCWD, dst, unix.RENAME_NOREPLACE)
	if rerr == nil {
		// rename 已消费 tmp；重建一个空 tmp 供调用方 secureRemove 幂等处理
		// 会引入竞态，改为让调用方容忍 tmp 不存在（secureRemove 已容忍）。
		return nil
	}
	if errors.Is(rerr, unix.EEXIST) {
		return os.ErrExist
	}
	return err
}
