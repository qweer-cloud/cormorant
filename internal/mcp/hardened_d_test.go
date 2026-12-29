package mcp

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// D-02 ADS / 保留名变体在词法阶段拒绝。
func TestHardenedADSAndReservedNames(t *testing.T) {
	for _, p := range []string{`C:\data\file.txt:stream`, `C:\data\CON.txt`, `C:\data\COM0`,
		`C:\data\CONIN$`, `C:\data\aux.log`, `C:\data\file<.txt`} {
		if _, reason := lexicalNormalize(p, `C:\data`); reason == "" {
			t.Errorf("应拒绝 %q", p)
		}
	}
	if _, reason := lexicalNormalize(`C:\data\normal.txt`, `C:\data`); reason != "" {
		t.Errorf("正常路径不应拒绝: %s", reason)
	}
}

// D-05 自身路径显式排除（词法 + 目录祖先）。
func TestHardenedSelfPathExclusion(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "mcp.db")
	if err := os.WriteFile(db, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	pc, err := newPathChecker([]string{dir}, dir)
	if err != nil {
		t.Fatal(err)
	}
	pc.SetExcludedPaths([]string{db, db + "-wal"})
	if _, te := pc.CheckPaths([]string{db}); te == nil {
		t.Fatal("自身 DB 应被拒绝")
	}
	if _, te := pc.CheckPaths([]string{db + "-wal"}); te == nil {
		t.Fatal("自身 WAL 应被拒绝")
	}
	other := filepath.Join(dir, "ok.txt")
	if err := os.WriteFile(other, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, te := pc.CheckPaths([]string{other}); te != nil {
		t.Fatalf("普通文件不应拒绝: %+v", te)
	}
	// 硬链接到自身文件同样拒绝（身份比对）。
	link := filepath.Join(dir, "alias.txt")
	if err := os.Link(db, link); err == nil {
		if _, te := pc.CheckPaths([]string{link}); te == nil {
			t.Fatal("硬链接别名应被拒绝")
		}
	}
}

// D-11 游标伪造拒绝。
func TestHardenedCursorForgery(t *testing.T) {
	c := encodeCursor("list_tasks", strings.Repeat("a", 64), time.Now(), "T-1")
	if _, _, te := decodeCursor(c, "list_tasks", strings.Repeat("a", 64)); te != nil {
		t.Fatalf("合法游标应通过: %+v", te)
	}
	forged := c[:len(c)-2] + "AA"
	if _, _, te := decodeCursor(forged, "list_tasks", strings.Repeat("a", 64)); te == nil {
		t.Fatal("伪造游标应拒绝")
	}
	if _, _, te := decodeCursor(c, "list_tasks", strings.Repeat("b", 64)); te == nil {
		t.Fatal("过滤哈希不符应拒绝")
	}
}

// D-07 默认投影 basename / config_snapshot 白名单。
func TestHardenedProjection(t *testing.T) {
	if got := projectInputPath(`C:\Users\mei\secret\a.har`, false); got != "a.har" {
		t.Fatalf("basename 投影失败: %q", got)
	}
	if got := projectInputPath(`C:\Users\mei\a.har`, true); !strings.Contains(got, "mei") {
		t.Fatal("raw 时应保留全路径")
	}
	snap := sanitizeConfigSnapshot(`{"engine_version":"1","db_path":"C:\\x","secret":"y"}`, false)
	if strings.Contains(snap, "db_path") || strings.Contains(snap, "secret") {
		t.Fatalf("snapshot 未过滤: %s", snap)
	}
}

// D-08 deny 审计 + D-15 acquire 门禁存在。
func TestHardenedDenyAuditAndAcquire(t *testing.T) {
	e := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: ScopeConfig{}})
	before := len(e.audit.Lines())
	_, te := e.be.ListFindings(context.Background(), ListFindingsInput{IncludeValues: boolPtr(true)})
	if te == nil || te.Code != "PERMISSION_DENIED" {
		t.Fatalf("应 PERMISSION_DENIED: %+v", te)
	}
	if len(e.audit.Lines()) <= before {
		t.Fatal("deny 应写审计")
	}
	release, ate := e.be.acquire(context.Background())
	if ate != nil {
		t.Fatal(ate)
	}
	release()
}

// A 跨界：.env 纳入/排除告警分类码。
func TestHardenedEnvWarningCodes(t *testing.T) {
	out := summarizeWarnings([]string{
		"目录扫描已纳入 3 个 .env 环境配置文件",
		"目录扫描跳过统计：.env 环境配置文件 5 个（排除 5 个）",
	})
	joined := strings.Join(out, "\n")
	if !strings.Contains(joined, "DIR_ENV_INCLUDED") || !strings.Contains(joined, "DIR_ENV_EXCLUDED") {
		t.Fatalf("env 告警分类缺失: %v", out)
	}
}
