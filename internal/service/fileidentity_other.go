//go:build !windows

package service

import (
	"fmt"
	"os"
	"syscall"
)

// fileLinkCount 返回文件硬链接数（POSIX st_nlink）。
func fileLinkCount(path string) (uint32, error) {
	st, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		return uint32(sys.Nlink), nil
	}
	return 1, nil
}

// fileIdentityKey 返回卷+文件身份键（dev+inode），用于重叠输入去重。
func fileIdentityKey(path string) (string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%d:%d", sys.Dev, sys.Ino), nil
	}
	return "", nil
}
