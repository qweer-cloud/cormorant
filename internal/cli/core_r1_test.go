package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func coreCLIEnv(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "secret"))
	t.Setenv("CORMORANT_DB", filepath.Join(dir, "cli.db"))
	return dir
}

func TestCoreCLIRawFirstAllFormatsMatrix(t *testing.T) {
	h3xEnv := coreCLIEnv(t)
	_ = h3xEnv
	input := `{"password":"CoreMatrixPass99","mobile":"13800138000","token":"MatrixTokPlain99"}`
	for _, format := range []string{"json", "text", "csv", "md", "html", "table"} {
		code, out, errOut := runCLI("scan", "--show-full-values", "--text", input, "--format", format)
		if code != 0 {
			t.Fatalf("format=%s 失败: %s", format, errOut)
		}
		for _, w := range []string{"CoreMatrixPass99", "13800138000"} {
			if !strings.Contains(strings.ReplaceAll(out, "\\", ""), w) {
				t.Errorf("format=%s 缺少原始值 %q", format, w)
			}
		}
	}
}

func TestCoreCLIRawFirstNewCredentialRulesView(t *testing.T) {
	coreCLIEnv(t)
	code, out, errOut := runCLI("rules")
	if code != 0 || !strings.Contains(out, "authorization") {
		t.Errorf("rules 列表应包含 authorization 规则: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, _ = runCLI("rules", "--json")
	if code != 0 || !strings.Contains(out, `"sensitive"`) {
		t.Errorf("rules --json 应保留规则敏感分类元数据: %s", out)
	}
	input := "Authorization: Bearer ZQ9RAWBEARER998877\n" + "sessionid=CliSessToken998877\n"
	code, out, errOut = runCLI("scan", "--show-full-values", "--text", input, "--format", "json")
	if code != 0 {
		t.Fatalf("scan 失败: %s", errOut)
	}
	if !strings.Contains(out, "ZQ9RAWBEARER998877") || !strings.Contains(out, "CliSessToken998877") {
		t.Errorf("Authorization/Cookie 原始值应在 JSON 中原样输出:\n%s", out)
	}
}

// TestCoreCLIH4EnvDirectoryScanAndSkipWarnings 覆盖 CORE-H4 生产 CLI 链路：
// .env/.env.local 实际进入扫描与报告；.git/vendor/node_modules 跳过且有可见 Warning/统计；
// .git/config 内秘密永不出现在输出/数据库。
func TestCoreCLIH4EnvDirectoryScanAndSkipWarnings(t *testing.T) {
	dir := coreCLIEnv(t)
	root := filepath.Join(dir, "project")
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
	write("visible.txt", "ordinary visible text")
	write(".env", "DB_PASSWORD=DotEnvCliSecret111")
	write(".env.local", "API_TOKEN=EnvLocalCliSecret222")
	write(".env.production", "SECRET_KEY=EnvProdCliSecret333")
	write(".git/config", "password=GitConfigCliNeverLoad")
	write("vendor/example.txt", "password=VendorCliNeverLoad")
	write("node_modules/example.js", `const password="NodeModulesCliNeverLoad"`)

	code, out, errOut := runCLI("scan", "--show-full-values", root, "--format", "json")
	if code != 0 {
		t.Fatalf("目录扫描失败: code=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{"DotEnvCliSecret111", "EnvLocalCliSecret222", "EnvProdCliSecret333"} {
		if !strings.Contains(out, want) {
			t.Errorf(".env 系列文件未被实际扫描，缺少 %q", want)
		}
	}
	for _, never := range []string{"GitConfigCliNeverLoad", "VendorCliNeverLoad", "NodeModulesCliNeverLoad"} {
		if strings.Contains(out, never) || strings.Contains(errOut, never) {
			t.Errorf("被跳过目录内容不应进入扫描输出: %q", never)
		}
	}
	for _, must := range []string{".git", "vendor", "node_modules", "目录扫描跳过统计"} {
		if !strings.Contains(out, must) && !strings.Contains(errOut, must) {
			t.Errorf("跳过项缺少可见 Warning/统计 %q: stderr=%q out=%.500s", must, errOut, out)
		}
	}
	// 历史/数据库同样不含被跳过路径的秘密。
	if dbDir, derr := os.ReadDir(filepath.Join(dir, "secret")); derr == nil {
		for _, ent := range dbDir {
			if ent.IsDir() || ent.Name() == "secret.bin" {
				continue
			}
			if b, rerr := os.ReadFile(filepath.Join(filepath.Join(dir, "secret"), ent.Name())); rerr == nil {
				for _, never := range []string{"GitConfigCliNeverLoad", "VendorCliNeverLoad", "NodeModulesCliNeverLoad"} {
					if strings.Contains(string(b), never) {
						t.Errorf("数据库目录 %s 出现被跳过内容 %q", ent.Name(), never)
					}
				}
			}
		}
	}
}
