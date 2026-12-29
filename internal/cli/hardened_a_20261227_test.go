package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func hardenedEnv(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	t.Setenv("CORMORANT_DB", filepath.Join(dir, "c.db"))
	return dir
}

// B17: 布尔 =false 不得置 true；空值报错；version/help 多余参数报错；history -n=5。
func TestHardenedCLIArgSemantics(t *testing.T) {
	hardenedEnv(t)
	// --json=false 应输出文本而非 JSON。
	code, out, errOut := runCLI("scan", "--show-full-values", "--text", "mobile 13800138000", "--json=false")
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errOut)
	}
	if strings.HasPrefix(strings.TrimSpace(out), "{") {
		t.Fatalf("--json=false 仍输出 JSON:\n%s", out)
	}
	// --fail-on-finding=false 不得退出 3。
	code, _, errOut = runCLI("scan", "--show-full-values", "--text", "mobile 13800138000", "--fail-on-finding=false")
	if code != 0 {
		t.Fatalf("--fail-on-finding=false code=%d stderr=%s", code, errOut)
	}
	// 布尔非法值报错。
	if code, _, _ := runCLI("scan", "--show-full-values", "--text", "x", "--json=maybe"); code != 2 {
		t.Fatalf("--json=maybe 应 exit 2，实际 %d", code)
	}
	// 空值报错。
	for _, args := range [][]string{
		{"scan", "--show-full-values", "--text", "x", "--output="},
		{"scan", "--show-full-values", "--text="},
		{"scan", "--show-full-values", "--text", ""},
		{"version", "extra"},
		{"help", "extra"},
	} {
		if code, _, _ := runCLI(args...); code != 2 {
			t.Errorf("%v 应 exit 2，实际 %d", args, code)
		}
	}
	// history -n=5 / --limit=5 可用。
	for _, args := range [][]string{{"history", "-n=5"}, {"history", "--limit=5"}, {"history", "--json=false"}} {
		if code, _, errOut := runCLI(args...); code != 0 {
			t.Errorf("%v 应 exit 0，实际 %d stderr=%s", args, code, errOut)
		}
	}
	// 旧脱敏参数仍被明确拒绝（Raw-First 已定决策）。
	for _, args := range [][]string{
		{"scan", "--show-full-values", "--text", "x", "--report-redaction"},
		{"scan", "--show-full-values", "--text", "x", "--redact"},
	} {
		if code, _, _ := runCLI(args...); code != 2 {
			t.Errorf("%v 应 exit 2（拒绝脱敏参数），实际 %d", args, code)
		}
	}
}

// 明文报告可见警告（不改变输出内容）。
func TestHardenedPlaintextWarning(t *testing.T) {
	hardenedEnv(t)
	code, out, errOut := runCLI("scan", "--show-full-values", "--text", "mobile 13800138000")
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "13800138000") {
		t.Fatalf("Raw-First 明文输出被改变:\n%s", out)
	}
	if !strings.Contains(errOut, "明文") {
		t.Fatalf("明文报告应有可见警告，stderr=%q", errOut)
	}
}

// .env 排除 / 隐藏包含 CLI 开关端到端。
func TestHardenedCLIEnvHiddenSwitches(t *testing.T) {
	dir := hardenedEnv(t)
	scan := filepath.Join(dir, "proj")
	write := func(rel, content string) {
		p := filepath.Join(scan, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("a.txt", "password=VisibleSecret99\n")
	write(".env", "DB_PASSWORD=EnvSecret99x\n")
	write(".git/config", "password=GitSecret99x\n")

	code, out, errOut := runCLI("scan", "--show-full-values", scan)
	if code != 0 || !strings.Contains(out, "EnvSecret99x") || strings.Contains(out, "GitSecret99x") {
		t.Fatalf("默认行为异常 code=%d out=%s err=%s", code, out, errOut)
	}
	if !strings.Contains(errOut+out, "明文") {
		t.Fatalf("默认纳入 .env 应提示明文落库 err=%s", errOut)
	}
	code, out, errOut = runCLI("scan", "--show-full-values", scan, "--exclude-env")
	if code != 0 || strings.Contains(out, "EnvSecret99x") || !strings.Contains(out, "VisibleSecret99") {
		t.Fatalf("--exclude-env 未生效 code=%d out=%s err=%s", code, out, errOut)
	}
	if !strings.Contains(errOut+out, ".env") {
		t.Fatalf("排除 .env 跳过统计不可见 err=%s out=%s", errOut, out)
	}
	code, out, errOut = runCLI("scan", "--show-full-values", scan, "--include-hidden")
	if code != 0 || !strings.Contains(out, "GitSecret99x") {
		t.Fatalf("--include-hidden 未生效 code=%d out=%s err=%s", code, out, errOut)
	}
	// 仅 .env 目录 + 排除：空结果成功而非扫描失败。
	only := filepath.Join(dir, "onlyenv")
	if err := os.MkdirAll(only, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(only, ".env"), []byte("DB_PASSWORD=OnlyEnvSecret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runCLI("scan", "--show-full-values", only, "--exclude-env")
	if code != 0 || strings.Contains(out, "OnlyEnvSecret") {
		t.Fatalf("全排除应空结果成功 code=%d out=%s err=%s", code, out, errOut)
	}
}
