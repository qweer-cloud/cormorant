package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCoreH4CLISkipWarningsAndSkipOnlyStderr 覆盖 CORE-H4 CLI stderr：
// 正常目录扫描 stderr 输出跳过明细/统计 Warning；仅含被跳过内容的目录 stderr 包含
// 有意义的跳过说明而非只有“没有可扫描的输入”；.env/嵌套 .env 正常纳入扫描。
func TestCoreH4CLISkipWarningsAndSkipOnlyStderr(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	t.Setenv("CORMORANT_DB", filepath.Join(dir, "h4-cli.db"))
	mk := func(root, rel, content string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 正常目录：.env 与嵌套 .env 命中；.git/.secret 跳过；stderr 有跳过说明。
	root := filepath.Join(dir, "normal")
	mk(root, ".env", `DB_PASSWORD="CliEnvPass7788"`)
	mk(root, "sub/.env", `API_KEY="CliNestedKey9988xyz"`)
	mk(root, ".git/config", `password="GitSkipCli99"`)
	mk(root, ".secret", `password="HidSkipCli99"`)
	code, out, errOut := runCLI("scan", "--show-full-values", root, "--rule", "hardcoded_cred", "--format", "json")
	if code != 0 {
		t.Fatalf("normal dir scan 失败: code=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{"CliEnvPass7788", "CliNestedKey9988xyz"} {
		if !strings.Contains(out, want) {
			t.Errorf(".env/嵌套 .env 未纳入扫描命中 %q", want)
		}
	}
	for _, bad := range []string{"GitSkipCli99", "HidSkipCli99"} {
		if strings.Contains(out, bad) {
			t.Errorf("被跳过内容泄露进入扫描结果 %q", bad)
		}
	}
	for _, want := range []string{"跳过", "目录扫描跳过统计", ".git", ".secret"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("CLI stderr 缺少跳过说明 %q: %q", want, errOut)
		}
	}

	// 仅含被跳过内容的目录：stderr 必须有跳过原因与统计，而不是只报没有可扫描输入。
	skipOnly := filepath.Join(dir, "onlyskip")
	mk(skipOnly, ".git/config", "password=OnlyGitSkip123")
	mk(skipOnly, ".hidden", "password=OnlyHiddenSkip123")
	code, out, errOut = runCLI("scan", "--show-full-values", skipOnly, "--format", "json")
	if code == 0 {
		t.Fatalf("仅跳过目录不应作为成功扫描返回 0: out=%s", out)
	}
	for _, want := range []string{"跳过", ".git", ".hidden", "目录扫描跳过统计", "实际扫描文件 0 个"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("CLI skip-only stderr 缺少跳过说明 %q: %q", want, errOut)
		}
	}
	if strings.Contains(errOut, "OnlyGitSkip123") || strings.Contains(errOut, "OnlyHiddenSkip123") {
		t.Errorf("跳过说明不应泄露被跳过内容: %q", errOut)
	}
}
