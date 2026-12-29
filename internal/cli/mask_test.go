package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

// 显示打码：scan 默认打码、--show-full-values 明文、
// 旧参数继续拒绝、数据库仍明文（findings list --show-full-values 可见原值）。
func TestCLIMaskedByDefault(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "secret"))
	t.Setenv("CORMORANT_DB", filepath.Join(dir, "cli.db"))
	text := "password = \"RiverStone2026!\" mobile 13800138000 mail demo.user@example.com"

	var out, errb bytes.Buffer
	code := Run([]string{"scan", "--text", text}, strings.NewReader(""), &out, &errb)
	if code != 0 {
		t.Fatalf("scan 失败 code=%d err=%s", code, errb.String())
	}
	for _, raw := range []string{"RiverStone2026!", "13800138000", "demo.user@example.com"} {
		if strings.Contains(out.String(), raw) {
			t.Errorf("默认输出不应含明文 %q:\n%s", raw, out.String())
		}
	}
	for _, masked := range []string{"Ri****6!", "138****8000", "d****@example.com"} {
		if !strings.Contains(out.String(), masked) {
			t.Errorf("默认输出应含打码形态 %q:\n%s", masked, out.String())
		}
	}
	if strings.Contains(errb.String(), "完整明文秘密") {
		t.Errorf("打码输出不应有明文警告: %s", errb.String())
	}

	out.Reset()
	errb.Reset()
	code = Run([]string{"scan", "--show-full-values", "--text", text}, strings.NewReader(""), &out, &errb)
	if code != 0 || !strings.Contains(out.String(), "RiverStone2026!") {
		t.Errorf("--show-full-values 应明文: code=%d out=%s", code, out.String())
	}
	if !strings.Contains(errb.String(), "完整明文秘密") {
		t.Errorf("明文输出应有保管警告: %s", errb.String())
	}

	// findings list 默认打码、开关明文（证明数据库仍明文存储）。
	out.Reset()
	code = Run([]string{"findings", "list"}, strings.NewReader(""), &out, &errb)
	if code != 0 || strings.Contains(out.String(), "RiverStone2026!") {
		t.Errorf("findings list 默认应打码: code=%d out=%s", code, out.String())
	}
	out.Reset()
	code = Run([]string{"findings", "list", "--show-full-values"}, strings.NewReader(""), &out, &errb)
	if code != 0 || !strings.Contains(out.String(), "RiverStone2026!") {
		t.Errorf("findings list --show-full-values 应明文（库内明文）: code=%d out=%s", code, out.String())
	}

	// 旧参数继续明确拒绝。
	for _, old := range []string{"--show-secret", "--report-redaction", "--no-report-redaction"} {
		out.Reset()
		errb.Reset()
		if code := Run([]string{"scan", old, "--text", text}, strings.NewReader(""), &out, &errb); code != 2 {
			t.Errorf("旧参数 %s 应退出 2，实际 %d", old, code)
		}
	}
}
