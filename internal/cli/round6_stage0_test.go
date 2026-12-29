package cli_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setupRound6Env(t *testing.T) (dir string, dbPath string) {
	t.Helper()
	dir = t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "secret"))
	t.Setenv("CORMORANT_DB", filepath.Join(dir, "cormorant.db"))
	return dir, filepath.Join(dir, "cormorant.db")
}

func writeRound6WarningHAR(t *testing.T, dir string) string {
	t.Helper()
	har := `{"log":{"version":"1.2","entries":[{"startedDateTime":"2026-12-24T00:00:00Z","time":1,` +
		`"request":{"method":"GET","url":"https://example.com/api/config","headers":[],"queryString":[],"cookies":[],"headersSize":-1,"bodySize":0},` +
		`"response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[{"name":"Content-Encoding","value":"gzip+13800138000"}],` +
		`"cookies":[],"content":{"size":11,"text":"notgzipdata"},"redirectURL":"","headersSize":-1,"bodySize":11},` +
		`"cache":{},"timings":{"send":0,"wait":1,"receive":0}}]}}`
	p := filepath.Join(dir, "warn-sample.har")
	if err := os.WriteFile(p, []byte(har), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCLIRound6HistoryAndScanFailureRawErrors(t *testing.T) {
	_, dbPath := setupRound6Env(t)
	_ = dbPath
	missing := filepath.Join(t.TempDir(), "missing-input-13912345678.txt")
	code, out, errOut := runCLI("scan", "--show-full-values", missing, "--format", "json")
	if code == 0 || out != "" {
		t.Errorf("不存在输入扫描应失败且无报告: code=%d out=%s", code, out)
	}
	if !strings.Contains(errOut, "扫描失败") {
		t.Errorf("失败 stderr 应说明扫描失败: %s", errOut)
	}
	code, hOut, hErr := runCLI("history", "--json")
	if code != 0 {
		t.Fatalf("history --json 失败: %s", hErr)
	}
	if !strings.Contains(hOut, `"input_path"`) {
		t.Errorf("history --json 应含 input_path 字段: %s", hOut)
	}
	_ = writeRound6WarningHAR
}

func TestCLIRound6RemovedFlagBoundary(t *testing.T) {
	setupRound6Env(t)
	for _, args := range [][]string{
		{"scan", "--show-full-values", "--show-secret", "--text", "13912345678"},
		{"scan", "--show-full-values", "--report-redaction", "--text", "13912345678"},
		{"history", "--show-secret"},
	} {
		code, _, errOut := runCLI(args...)
		if code != 2 || errOut == "" {
			t.Errorf("旧开关应明确拒绝: args=%v code=%d", args, code)
		}
	}
	code, out, errOut := runCLI("scan", "--show-full-values", "--text", "13912345678", "--format", "json")
	if code != 0 || !strings.Contains(out, "13912345678") || strings.Contains(out, "139****5678") {
		t.Errorf("无开关默认输出原始手机号: code=%d out=%s err=%s", code, out, errOut)
	}
}

func TestCLIRound6RealFilenameAllFormatsRaw(t *testing.T) {
	dir, _ := setupRound6Env(t)
	sub := filepath.Join(dir, "dir-13912345678")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(sub, "acct-13912345678.log")
	if err := os.WriteFile(p, []byte(`password="FileNameRawPass99"`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"json", "text", "md", "html", "csv"} {
		code, out, errOut := runCLI("scan", "--show-full-values", p, "--format", format)
		if code != 0 || !strings.Contains(out, "FileNameRawPass99") || !strings.Contains(out, "13912345678") {
			t.Errorf("format=%s 应包含原始密码与原始路径手机号: code=%d err=%s", format, code, errOut)
		}
	}
}

func TestCLIRound6DBSanitizeRemovedExplicitError(t *testing.T) {
	_, dbPath := setupRound6Env(t)
	code, _, _ := runCLI("scan", "--show-full-values", "--text", "phone=13912345678")
	if code != 0 {
		t.Fatal("前置扫描失败")
	}
	before, _ := os.ReadFile(dbPath)
	for _, args := range [][]string{{"db", "sanitize", "--db", dbPath, "--json"}, {"sanitize", "--db", dbPath}} {
		code, out, errOut := runCLI(args...)
		if code != 2 || out != "" || errOut == "" {
			t.Errorf("旧 db sanitize 应明确报错拒绝: args=%v code=%d", args, code)
		}
	}
	after, _ := os.ReadFile(dbPath)
	if !bytes.Equal(before, after) {
		t.Error("被拒绝的 db sanitize 不得改动数据库")
	}
}
