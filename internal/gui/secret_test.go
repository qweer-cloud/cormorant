//go:build windows

package gui_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cormorant/internal/gui"
)

// TestScanUsesSecretProviderAndFailsClosed GUI 生产扫描必须经 SecretProvider 建立 HMAC
// 指纹服务；密钥损坏时 fail closed，不产生报告。
func TestScanUsesSecretProviderAndFailsClosed(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", dir)
	har := requireSample(t, filepath.Join("..", "..", "testdata", "sample.har"))
	if _, err := gui.Scan([]string{har}, gui.ScanOptions{}); err != nil {
		t.Fatalf("首次扫描应创建密钥并成功: %v", err)
	}
	secretPath := filepath.Join(dir, "secret.bin")
	if st, err := os.Stat(secretPath); err != nil || st.Size() == 0 {
		t.Fatalf("应已创建密钥文件: stat=%v err=%v", st, err)
	}
	if err := os.WriteFile(secretPath, []byte("corrupted"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := gui.Scan([]string{har}, gui.ScanOptions{})
	if err == nil {
		t.Fatal("密钥损坏时 GUI 扫描必须失败关闭")
	}
	if !strings.Contains(err.Error(), "密钥不可用") {
		t.Fatalf("错误应说明密钥不可用: %v", err)
	}
	if rep != nil {
		t.Fatalf("失败关闭不得返回报告: %+v", rep)
	}
}
