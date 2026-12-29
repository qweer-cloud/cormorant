package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cormorant/internal/report"
	"cormorant/internal/rule"
)

func TestCoreSelectRulesServerPathAndEmptySemantics(t *testing.T) {
	all := rule.All()
	if len(all) != 20 {
		t.Fatalf("基线约定 rule.All() 为 20 项，实际 %d", len(all))
	}
	// 默认无筛选：返回全部 20 项（server_path 一条，Unix/Windows 合并正则）。
	def, err := selectRules(all, nil, nil)
	if err != nil || len(def) != 20 || def == nil {
		t.Fatalf("默认 selectRules 应返回 20 项非 nil，实际 len=%d err=%v", len(def), err)
	}
	// --rule server_path：只注册一条（合并正则同时覆盖 Unix/Windows）。
	sp, err := selectRules(all, []string{"server_path"}, nil)
	if err != nil || len(sp) != 1 || sp[0].ID != "server_path" {
		t.Fatalf("--rule server_path 应返回 1 条合并规则，实际 %+v err=%v", sp, err)
	}
	// --skip-rule server_path：排除后返回 19 项。
	skipSP, err := selectRules(all, nil, []string{"server_path"})
	if err != nil || skipSP == nil || len(skipSP) != 19 {
		t.Fatalf("--skip-rule server_path 应返回 19 项，实际 len=%d err=%v", len(skipSP), err)
	}
	for _, r := range skipSP {
		if r.ID == "server_path" {
			t.Fatal("skip server_path 后不应残留 server_path")
		}
	}
	// 同一规则先 include 再 skip：返回非 nil 空切片（显式 0 条）。
	empty, err := selectRules(all, []string{"hardcoded_cred"}, []string{"hardcoded_cred"})
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("--rule X --skip-rule X 应返回非 nil 空切片，实际 %#v err=%v", empty, err)
	}
	// 排除全部规则 ID：同样非 nil 空切片。
	var allIDs []string
	for _, r := range all {
		allIDs = append(allIDs, r.ID)
	}
	allSkipped, err := selectRules(all, nil, allIDs)
	if err != nil || allSkipped == nil || len(allSkipped) != 0 {
		t.Fatalf("排除全部规则应返回非 nil 空切片，实际 %#v err=%v", allSkipped, err)
	}
	if _, err := selectRules(all, []string{"no_such_rule_xyz"}, nil); err == nil {
		t.Fatal("未知规则 ID 必须报错")
	}
}

func coreRunCLIWithEnv(t *testing.T, args ...string) (int, string, string, string) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "cormorant.db")
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	t.Setenv("CORMORANT_DB", dbPath)
	var out, errBuf bytes.Buffer
	code := Run(args, strings.NewReader(""), &out, &errBuf)
	return code, out.String(), errBuf.String(), dbPath
}

func TestCoreCLIRuleFlagsEndToEnd(t *testing.T) {
	validJWT := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	mixedText := `{"password":"HardPassSecret123","jwt":"` + validJWT + `","mobile":"13800138000"}`

	t.Run("include_then_skip_same_rule_gives_zero_rules", func(t *testing.T) {
		code, out, errOut, _ := coreRunCLIWithEnv(t, "scan", "--show-full-values", "--rule", "hardcoded_cred", "--skip-rule", "hardcoded_cred", "--text", mixedText, "--json")
		if code != 0 {
			t.Fatalf("空规则集扫描应退出码 0，实际 code=%d stderr=%s", code, errOut)
		}
		var rep report.Report
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatalf("解析 JSON 报告失败: %v out=%s", err, out)
		}
		if rep.Findings == nil || len(rep.Findings) != 0 || rep.Stats.Findings != 0 {
			t.Fatalf("空规则集 JSON findings 应为非 null 的 [] 且 stats 为 0，实际 Findings=%#v", rep.Findings)
		}
		if !strings.Contains(out, `"findings": []`) && !strings.Contains(out, `"findings":[]`) {
			t.Fatalf("原始 JSON 中 findings 字段应为 []，实际 %s", out)
		}
	})

	t.Run("skip_all_rules_gives_zero_findings", func(t *testing.T) {
		idsSet := map[string]bool{}
		var ids []string
		for _, r := range rule.All() {
			if !idsSet[r.ID] {
				idsSet[r.ID] = true
				ids = append(ids, r.ID)
			}
		}
		code, out, errOut, _ := coreRunCLIWithEnv(t, "scan", "--show-full-values", "--skip-rule", strings.Join(ids, ","), "--text", mixedText, "--json")
		if code != 0 {
			t.Fatalf("排除全部规则应退出码 0，实际 code=%d stderr=%s", code, errOut)
		}
		var rep report.Report
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatal(err)
		}
		if len(rep.Findings) != 0 || rep.Stats.Findings != 0 {
			t.Fatalf("排除全部规则不得回退成全量扫描，实际命中 %d", len(rep.Findings))
		}
	})

	t.Run("include_hardcoded_and_jwt_only", func(t *testing.T) {
		code, out, errOut, _ := coreRunCLIWithEnv(t, "scan", "--show-full-values", "--rule", "hardcoded_cred", "--rule", "jwt", "--text", mixedText, "--json")
		if code != 0 {
			t.Fatalf("扫描失败: code=%d stderr=%s", code, errOut)
		}
		var rep report.Report
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatal(err)
		}
		rulesSeen := map[string]bool{}
		for _, f := range rep.Findings {
			rulesSeen[f.RuleID] = true
		}
		if !rulesSeen["hardcoded_cred"] || !rulesSeen["jwt"] || rulesSeen["phone"] || len(rulesSeen) != 2 {
			t.Fatalf("--rule hardcoded_cred --rule jwt 只能命中这两条规则，实际 %v", rulesSeen)
		}
	})

	t.Run("skip_hardcoded_still_hits_others", func(t *testing.T) {
		code, out, errOut, _ := coreRunCLIWithEnv(t, "scan", "--show-full-values", "--skip-rule", "hardcoded_cred", "--text", mixedText, "--json")
		if code != 0 {
			t.Fatalf("扫描失败: code=%d stderr=%s", code, errOut)
		}
		var rep report.Report
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatal(err)
		}
		rulesSeen := map[string]bool{}
		for _, f := range rep.Findings {
			rulesSeen[f.RuleID] = true
		}
		if rulesSeen["hardcoded_cred"] || !rulesSeen["jwt"] || len(rep.Findings) == 0 {
			t.Fatalf("--skip-rule hardcoded_cred 应无凭据但有其他命中，实际 %v", rulesSeen)
		}
	})

	t.Run("rule_server_path_hits_win_and_unix_and_default_cli_matches", func(t *testing.T) {
		winP := `C:\Users\alice\config\app.ini`
		unixP := `/home/alice/app/config.ini`
		pathText := "win=" + winP + " unix=" + unixP
		// 仅选 server_path：合并正则必须同时命中 Windows 盘符与 Unix 路径。
		code, out, errOut, _ := coreRunCLIWithEnv(t, "scan", "--show-full-values", "--rule", "server_path", "--text", pathText, "--json")
		if code != 0 {
			t.Fatalf("扫描失败: code=%d stderr=%s", code, errOut)
		}
		var rep report.Report
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, f := range rep.Findings {
			if f.RuleID == "server_path" {
				got[f.Value] = true
			}
		}
		if !got[winP] || !got[unixP] {
			t.Fatalf("--rule server_path 必须同时命中 Windows(%s) 与 Unix(%s)，实际 %v", winP, unixP, got)
		}

		// CLI 默认不传 --rule：20 项全量规则，不漏 Windows 盘符路径。
		code2, out2, errOut2, _ := coreRunCLIWithEnv(t, "scan", "--show-full-values", "--text", pathText, "--json")
		if code2 != 0 {
			t.Fatalf("默认扫描失败: code=%d stderr=%s", code2, errOut2)
		}
		var rep2 report.Report
		if err := json.Unmarshal([]byte(out2), &rep2); err != nil {
			t.Fatal(err)
		}
		got2 := map[string]bool{}
		for _, f := range rep2.Findings {
			if f.RuleID == "server_path" {
				got2[f.Value] = true
			}
		}
		if !got2[winP] || !got2[unixP] {
			t.Fatalf("CLI 默认全量规则应与 GUI/MCP 一致命中两种 server_path，实际 %v", got2)
		}
	})

	t.Run("unknown_rule_exit_code_2_and_no_task_written", func(t *testing.T) {
		code, _, errOut, dbPath := coreRunCLIWithEnv(t, "scan", "--show-full-values", "--rule", "no_such_rule_xyz", "--text", mixedText, "--json")
		if code != 2 {
			t.Fatalf("未知规则退出码应为 2，实际 %d stderr=%s", code, errOut)
		}
		if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
			t.Fatalf("未知规则参数应在打开 DB 前拒绝、不得写入任务（DB 文件不应被创建）: err=%v", err)
		}
	})

}
