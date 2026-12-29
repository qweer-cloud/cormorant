//go:build !windows

package atomicfile

import (
	"fmt"
	"golang.org/x/sys/unix"
	"os"
)

// replaceFile 在 POSIX 上用同目录 rename 原子替换既有目标文件。
func replaceFile(target, replacement string) error {
	return os.Rename(replacement, target)
}

// moveNewFile 新建分支移动（目标不存在时）；耐久性由 syncParentDir 保证。
func moveNewFile(oldpath, newpath string) error {
	return os.Rename(oldpath, newpath)
}

// syncParentDir fsync 父目录，使 rename 的目录项落盘（C-05）。
func syncParentDir(dir string) error {
	if dir == "" {
		dir = "."
	}
	f, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("打开父目录失败: %w", err)
	}
	defer f.Close()
	if err := f.Sync(); err != nil {
		return fmt.Errorf("同步父目录失败: %w", err)
	}
	return nil
}

// preserveTargetSecurity POSIX 恒 0600（SEC-10），不保留原模式，no-op。
func preserveTargetSecurity(target, tmp string) error { return nil }

// checkReplaceable 拒绝硬链接目标（替换会使其他链接名仍指向旧明文，
// 且 inode 更换语义易误解）与只读目标（静默替换绕过只读意图）（C-06）。
func checkReplaceable(path string, fi os.FileInfo) error {
	if fi.Mode().Perm()&0o200 == 0 {
		return fmt.Errorf("%w: 目标为只读文件，拒绝静默替换", ErrUnsafeTarget)
	}
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err == nil && st.Nlink > 1 {
		return fmt.Errorf("%w: 目标有 %d 个硬链接，拒绝替换（其他链接名会保留旧内容）", ErrUnsafeTarget, st.Nlink)
	}
	return nil
}
