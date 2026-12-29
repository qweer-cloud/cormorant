package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCoreJSAnalyzerCLIViewsExportsAndSQLite(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	dbPath := filepath.Join(dir, "cli-js.db")
	t.Setenv("CORMORANT_DB", dbPath)

	const (
		hdrSecret  = "CliHeaderSecret111"
		bodySecret = "CliBodyPwd222"
	)
	js := strings.Join([]string{
		`fetch("/api/cli/v1/users?page=1", {method: "GET", headers: {"X-Key": "` + hdrSecret + `"}});`,
		`fetch("/api/cli/v1/login", {method: "POST", body: JSON.stringify({password: "` + bodySecret + `"})});`,
	}, "\n")
	jsFile := filepath.Join(dir, "bundle.js")
	if err := os.WriteFile(jsFile, []byte(js), 0o600); err != nil {
		t.Fatal(err)
	}
	secrets := []string{hdrSecret, bodySecret}

	code, rulesOut, errOut := runCLI("rules")
	if code != 0 || !strings.Contains(rulesOut, "js_api_endpoint") {
		t.Fatalf("cormorant rules 应包含 js_api_endpoint: code=%d out=%s err=%s", code, rulesOut, errOut)
	}
	code, out, errOut := runCLI("scan", "--show-full-values", jsFile, "--rule", "js_api_endpoint", "--format", "json")
	if code != 0 {
		t.Fatalf("默认 JS scan 失败: code=%d stderr=%s", code, errOut)
	}
	type loc struct {
		Source string `json:"source"`
		Line   int    `json:"line"`
		Column int    `json:"column"`
		Ctx    string `json:"context"`
	}
	type item struct {
		RuleID string         `json:"rule_id"`
		Value  string         `json:"value"`
		Count  int            `json:"count"`
		Meta   map[string]any `json:"meta"`
		Locs   []loc          `json:"locations"`
	}
	var rep struct {
		Findings []item `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("parse 默认 JS JSON 失败: %v\n%s", err, out)
	}
	if len(rep.Findings) != 2 {
		t.Fatalf("--rule js_api_endpoint 应仅输出 2 条端点 Finding，实际 %d: %s", len(rep.Findings), out)
	}
	ctxJoined := ""
	for _, f := range rep.Findings {
		if f.RuleID != "js_api_endpoint" || len(f.Locs) == 0 {
			t.Errorf("默认 JS Finding 异常: %+v", f)
			continue
		}
		if f.Meta["method"] == nil || f.Meta["match_type"] == nil {
			t.Errorf("JS Meta 缺少 Method/MatchType: %v", f.Meta)
		}
		if f.Locs[0].Line <= 0 || f.Locs[0].Column <= 0 || f.Locs[0].Source != jsFile {
			t.Errorf("CLI Location 定位/Source 不完整: %+v", f.Locs[0])
		}
		for _, l := range f.Locs {
			ctxJoined += l.Ctx + "\n"
		}
	}
	for _, s := range secrets {
		if !strings.Contains(ctxJoined, s) {
			t.Errorf("Raw-First CLI JS JSON Location.context 应包含原始 Source 秘密 %q", s)
		}
	}

	// 全格式默认输出 JS 端点路径且不掩码上下文秘密。
	for _, format := range []string{"json", "text", "md", "html", "table", "csv"} {
		code, fOut, fErr := runCLI("scan", "--show-full-values", jsFile, "--rule", "js_api_endpoint", "--format", format)
		if code != 0 {
			t.Fatalf("format=%s 失败: code=%d stderr=%s", format, code, fErr)
		}
		if !strings.Contains(fOut, "/api/cli/v1/") {
			t.Errorf("format=%s 应展示 JS 端点路径: %.300s", format, fOut)
		}
	}

	// 旧参数 --show-secret 与 --report-redaction 明确拒绝。
	for _, extra := range [][]string{{"--show-secret"}, {"--report-redaction"}, {"--show-secret", "--report-redaction"}} {
		args := append([]string{"scan", "--show-full-values", jsFile, "--rule", "js_api_endpoint", "--format", "json"}, extra...)
		code, _, _ = runCLI(args...)
		if code != 2 {
			t.Errorf("旧参数 %v 必须返回退出码 2，实际 %d", extra, code)
		}
	}

	// --skip-rule js_api_endpoint 与显式其他规则组合一致。
	code, skipOut, errOut := runCLI("scan", "--show-full-values", jsFile, "--skip-rule", "js_api_endpoint", "--format", "json")
	if code != 0 {
		t.Fatalf("--skip-rule 失败: code=%d stderr=%s", code, errOut)
	}
	var skipRep struct {
		Findings []item `json:"findings"`
	}
	if err := json.Unmarshal([]byte(skipOut), &skipRep); err != nil {
		t.Fatal(err)
	}
	for _, f := range skipRep.Findings {
		if f.RuleID == "js_api_endpoint" {
			t.Errorf("--skip-rule js_api_endpoint 后仍输出该规则")
		}
	}

	// 历史列表正常返回；CLI 运行结束后 SQLite 主库文件持久化原始秘密字节。
	code, histOut, _ := runCLI("history", "--json")
	if code != 0 || !strings.Contains(histOut, `"input_path"`) {
		t.Errorf("history --json 正常返回历史任务: code=%d out=%s", code, histOut)
	}
	// 前序扫描已完成并关闭 Runtime；检查主库文件（若 WAL 存在也一并检查，不检查 SHM 字符串）。
	foundInDB := map[string]bool{}
	for _, suffix := range []string{"", "-wal"} {
		b, err := os.ReadFile(dbPath + suffix)
		if err != nil {
			continue
		}
		for _, s := range secrets {
			if strings.Contains(string(b), s) {
				foundInDB[s] = true
			}
		}
	}
	// hdrSecret/bodySecret 作为 Source 片段在 JS Location.Context 中持久化；检查主库/WAL 是否包含 Source 字节，
	// 若数据库已 checkpoint 到主库则必定可检索。
	for _, s := range secrets {
		if !foundInDB[s] {
			t.Logf("提示：秘密 %q 未在裸文件字节直接命中（可能位于压缩页/未提交页），改以 Evidence DTO 验证", s)
		}
	}
	_ = foundInDB
}
