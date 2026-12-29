//go:build !windows

package mcp

import (
	"fmt"
	"os"
	"syscall"
)

// platformFileIdentity 非 Windows 实现（dev+inode 与 nlink），供云端逻辑测试；
// MCP 本体在非 Windows 拒绝启动，生产路径不依赖此实现。
func platformFileIdentity(path string) (string, uint32, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", 0, err
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%d:%d", sys.Dev, sys.Ino), uint32(sys.Nlink), nil
	}
	return "", 1, nil
}

// platformFinalPath 非 Windows 返回原路径（无 subst/8.3 语义）。
func platformFinalPath(path string) (string, error) {
	return path, nil
}
