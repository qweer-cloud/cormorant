package cli_test

import (
	"bytes"
	"cormorant/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIUsesSecretProviderAndFailsClosed(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", dir)
	t.Setenv("CORMORANT_DB", filepath.Join(dir, "sec-test.db"))
	var out, errBuf bytes.Buffer
	code := cli.Run([]string{"scan", "--show-full-values", "--text", "联系 13912345678", "--json"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("首次扫描应成功: code=%d stderr=%s", code, errBuf.String())
	}
	secretPath := filepath.Join(dir, "secret.bin")
	raw, err := os.ReadFile(secretPath)
	if err != nil || len(raw) == 0 {
		t.Fatalf("应已创建密钥文件: len=%d err=%v", len(raw), err)
	}
	if _, err := os.Stat(filepath.Join(dir, "secret.initialized")); err != nil {
		t.Fatalf("应已写入初始化标记: %v", err)
	}
	if !strings.Contains(out.String(), "13912345678") {
		t.Fatalf("Raw-First 默认 JSON 报告应包含完整原始值: %s", out.String())
	}
	// 篡改密文：下一次运行必须 fail closed，不产生报告，错误不含密钥。
	raw[len(raw)-1] ^= 0xff
	if err := os.WriteFile(secretPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = cli.Run([]string{"scan", "--show-full-values", "--text", "联系 13912345678", "--json"}, strings.NewReader(""), &out, &errBuf)
	if code == 0 {
		t.Fatalf("密钥损坏应 fail closed（非零退出），stdout=%s", out.String())
	}
	if out.Len() != 0 {
		t.Fatalf("fail closed 不应产生扫描报告: %s", out.String())
	}
	if !strings.Contains(errBuf.String(), "密钥不可用") {
		t.Fatalf("错误应明确说明密钥不可用: %s", errBuf.String())
	}
	// 删除密钥文件但保留标记：拒绝自动生成新密钥（历史指纹不能静默失效）。
	if err := os.Remove(secretPath); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = cli.Run([]string{"scan", "--show-full-values", "--text", "联系 13912345678"}, strings.NewReader(""), &out, &errBuf)
	if code == 0 {
		t.Fatal("密钥丢失且已初始化时不得自动生成新密钥")
	}
	if _, err := os.Stat(secretPath); !os.IsNotExist(err) {
		t.Fatalf("不得自动重建密钥文件: %v", err)
	}
	if !strings.Contains(errBuf.String(), "密钥不可用") {
		t.Fatalf("错误应说明密钥不可用: %s", errBuf.String())
	}
}
