package app_test

import (
	"context"
	"cormorant/internal/app"
	"cormorant/internal/service"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCoreH4AppStatsNestedEnvAndSkipOnlyReason 覆盖 CORE-H4 任务/统计层：
// 二进制文件不计入 TotalFiles/Sources 与统计行；嵌套 .env 正常扫描命中；
// 仅含被跳过内容的目录返回 ErrNoInputs 时仍携带完整跳过原因（非仅“没有可扫描的输入”）。
func TestCoreH4AppStatsNestedEnvAndSkipOnlyReason(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	dbPath := filepath.Join(dir, "h4-app.db")
	rt, err := app.Open(app.Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	ctx := context.Background()

	mk := func(rel string, content []byte) string {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// 1) 2 有效文本 + 1 二进制 + 1 隐藏文件：TotalFiles/Sources=2，统计行口径准确。
	_tree := filepath.Join(dir, "tree-bin")
	if err := os.MkdirAll(_tree, 0o700); err != nil {
		t.Fatal(err)
	}
	mk("tree-bin/a.txt", []byte(`password="PlainAFilePass1"`))
	mk("tree-bin/b.txt", []byte(`password="PlainBFilePass2"`))
	mk("tree-bin/.hidden_skip", []byte("password=HiddenSkip999"))
	bin := make([]byte, 512)
	for i := range bin {
		bin[i] = byte(i*37 + 128)
	}
	bin[0] = 0
	mk("tree-bin/image.bin", bin)
	res, err := rt.RunScan(ctx, app.ScanRequest{Name: "h4-bin", InputPaths: []string{_tree}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Detail.TotalFiles != 2 || res.Report.Stats.Sources != 2 {
		t.Errorf("二进制/隐藏文件不应计入成功扫描: detailTotalFiles=%d sources=%d", res.Detail.TotalFiles, res.Report.Stats.Sources)
	}
	allWarn := strings.Join(res.Detail.Warnings, "\n")
	if !strings.Contains(allWarn, "目录扫描跳过统计") || !strings.Contains(allWarn, "无可分析内容文件 1 个") || !strings.Contains(allWarn, "实际扫描文件 2 个") {
		t.Errorf("统计 Warning 口径不准确: %s", allWarn)
	}
	for _, f := range res.Report.Findings {
		if strings.Contains(f.Value, "HiddenSkip999") {
			t.Errorf("被跳过隐藏文件内容不应被扫描: %+v", f)
		}
	}

	// 2) 嵌套 .env 正常扫描并产生命中。
	nestedRoot := filepath.Join(dir, "tree-nested")
	if err := os.MkdirAll(filepath.Join(nestedRoot, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	mk("tree-nested/sub/.env", []byte(`DB_PASSWORD="SubEnvPass987"`))
	resEnv, err := rt.RunScan(ctx, app.ScanRequest{Name: "h4-nested-env", InputPaths: []string{nestedRoot}})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range resEnv.Report.Findings {
		if strings.Contains(f.Value, "SubEnvPass987") {
			found = true
		}
	}
	if !found {
		t.Errorf("嵌套 sub/.env 未被扫描命中: findings=%+v", resEnv.Report.Findings)
	}

	// 3) 仅含 .git 与隐藏文件的目录：错误必须保留跳过原因与统计。
	skipOnly := filepath.Join(dir, "tree-skiponly")
	mk("tree-skiponly/.git/config", []byte(`password="OnlyGitSkip123"`))
	mk("tree-skiponly/.secret", []byte(`password="OnlyHiddenSkip123"`))
	_, err = rt.RunScan(ctx, app.ScanRequest{Name: "h4-skiponly", InputPaths: []string{skipOnly}})
	if err == nil {
		t.Fatal("仅含被跳过内容的目录应返回 ErrNoInputs")
	}
	if !errors.Is(err, service.ErrNoInputs) {
		t.Errorf("应保持 errors.Is(err, ErrNoInputs): %v", err)
	}
	msg := err.Error()
	for _, want := range []string{"跳过", ".git", ".secret", "目录扫描跳过统计", "实际扫描文件 0 个"} {
		if !strings.Contains(msg, want) {
			t.Errorf("ErrNoInputs 丢弃跳过原因/统计 %q: %s", want, msg)
		}
	}
	if strings.TrimSpace(msg) == service.ErrNoInputs.Error() {
		t.Errorf("仅返回“没有可扫描的输入”而丢弃跳过原因: %s", msg)
	}
}
