package cli_test

import (
	"os"
	"testing"
)

// TestMain 为 CLI 端到端测试隔离密钥目录：密钥存储只落在临时目录，
// 不触碰真实用户配置目录，也不在仓库内留下状态。
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "cormorant-cli-secret-")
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
