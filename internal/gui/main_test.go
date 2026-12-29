//go:build windows

package gui_test

import (
	"os"
	"testing"
)

// TestMain 为 GUI 端到端测试隔离密钥目录：不触碰真实用户配置目录。
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "cormorant-gui-secret-")
	if err != nil {
		panic(err)
	}
	if err := os.Setenv("CORMORANT_SECRET_DIR", dir); err != nil {
		panic(err)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
