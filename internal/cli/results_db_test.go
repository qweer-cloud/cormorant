package cli_test

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestScanReportsResultsDB(t *testing.T) {
	dir := coreCLIEnv(t)
	db := filepath.Join(dir, "cli.db")
	code, out, errOut := runCLI("scan", "--text", `{"password":"ResultsDbPass99"}`, "--format", "json")
	if code != 0 {
		t.Fatalf("scan json 失败: %s", errOut)
	}
	if !strings.Contains(out, `"results_db"`) || !strings.Contains(strings.ReplaceAll(out, `\\`, `\`), db) {
		t.Errorf("JSON 应含 results_db=%s:\n%s", db, out)
	}
	code, out, errOut = runCLI("scan", "--text", `{"password":"ResultsDbPass99"}`, "--format", "text")
	if code != 0 {
		t.Fatalf("scan text 失败: %s", errOut)
	}
	if !strings.Contains(out, "results_db: "+db) {
		t.Errorf("文本末尾应打印 results_db:\n%s", out)
	}
}
