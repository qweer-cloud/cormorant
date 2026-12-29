package input

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCoreH4DirectoryScanIncludesEnvAndReportsSkips 覆盖 CORE-H4：
// .env/.env.local/.env.production 纳入目录扫描；.git/vendor/node_modules 保持跳过
// 且有明确跳过明细与统计 Warning；.git/config 永不递归扫描。
func TestCoreH4DirectoryScanIncludesEnvAndReportsSkips(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("visible.txt", "visible ordinary text")
	write(".env", "DB_PASSWORD=DotEnvSecret111")
	write(".env.local", "API_TOKEN=EnvLocalSecret222")
	write(".env.production", "SECRET_KEY=EnvProdSecret333")
	write(".git/config", `password=GitConfigSecretShouldNeverLoad`)
	write("vendor/example.txt", "password=VendorSecretShouldNeverLoad")
	write("node_modules/example.js", `const password="NodeModulesSecretShouldNeverLoad"`)
	write(".hidden-secret.txt", "password=HiddenFileSecretShouldNotLoad")

	srcs, err := LoadPathSources(root)
	if err != nil {
		t.Fatalf("LoadPathSources: %v", err)
	}
	loaded := map[string]bool{}
	var allText, allWarns strings.Builder
	for _, s := range srcs {
		rel, _ := filepath.Rel(root, s.Path)
		loaded[filepath.ToSlash(rel)] = true
		for _, c := range s.Chunks {
			allText.WriteString(c.Text)
		}
		for _, w := range s.Warnings {
			allWarns.WriteString(w)
			allWarns.WriteString("\n")
		}
	}
	for _, want := range []string{"visible.txt", ".env", ".env.local", ".env.production"} {
		if !loaded[want] {
			t.Errorf("应扫描 %s，实际 loaded=%v", want, loaded)
		}
	}
	for _, skip := range []string{".git/config", "vendor/example.txt", "node_modules/example.js", ".hidden-secret.txt"} {
		if loaded[skip] {
			t.Errorf("不应扫描 %s", skip)
		}
	}
	text := allText.String()
	for _, secret := range []string{"DotEnvSecret111", "EnvLocalSecret222", "EnvProdSecret333"} {
		if !strings.Contains(text, secret) {
			t.Errorf(".env 系列文件内容未被实际扫描: 缺少 %q", secret)
		}
	}
	for _, never := range []string{"GitConfigSecretShouldNeverLoad", "VendorSecretShouldNeverLoad", "NodeModulesSecretShouldNeverLoad", "HiddenFileSecretShouldNotLoad"} {
		if strings.Contains(text, never) {
			t.Errorf("被跳过目录/文件内容不应进入扫描: %q", never)
		}
	}
	warns := allWarns.String()
	for _, must := range []string{".git", "vendor", "node_modules", ".hidden-secret.txt", "目录扫描跳过统计"} {
		if !strings.Contains(warns, must) {
			t.Errorf("跳过项缺少可见 Warning/统计 %q，实际 warnings=%q", must, warns)
		}
	}
}
