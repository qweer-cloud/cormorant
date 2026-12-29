package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"cormorant/internal/service"
)

// 验收：report check JSON 输出、退出码区分通过（0）/打回（3），
// 全过写 ready，--dry-run 不写，--items 多条各自标题摘要。
func TestCLIReportCheck(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	t.Setenv("CORMORANT_DB", filepath.Join(dir, "c.db"))
	target := filepath.Join(dir, "creds.txt")
	if err := os.WriteFile(target, []byte("aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI("scan", "--show-full-values", target); code != 0 {
		t.Fatalf("scan 失败: code=%d stderr=%s", code, errOut)
	}
	code, out, errOut := runCLI("findings", "list", "--show-full-values", "--json")
	if code != 0 {
		t.Fatalf("findings list 失败: code=%d stderr=%s", code, errOut)
	}
	var list []service.RegistryDTO
	if err := json.Unmarshal([]byte(out), &list); err != nil || len(list) == 0 {
		t.Fatalf("解析注册表失败: %v %s", err, out)
	}
	key := string(list[0].Key)
	if code, _, errOut := runCLI("findings", "mark", "--verdict", "confirmed", key); code != 0 {
		t.Fatalf("mark confirmed 失败: code=%d stderr=%s", code, errOut)
	}

	parseGate := func(out string) service.GateResult {
		t.Helper()
		var res service.GateResult
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatalf("解析门禁 JSON 失败: %v\n%s", err, out)
		}
		return res
	}
	goodTitle := "生产环境云访问密钥泄露在配置文件中"
	goodSummary := "配置文件中明文保存云访问密钥，拿到文件的人可直接调用云 API 访问生产资源。"

	// 裸标题打回：退出码 3，JSON 带归属与轮次字段。
	code, out, _ = runCLI("report", "check", "--title", "cloud_ak", "--summary", goodSummary, key)
	res := parseGate(out)
	if code != 3 || res.Pass || res.Applied || res.Failed == 0 || res.Round != 1 {
		t.Fatalf("裸标题应打回退出码 3: code=%d res=%+v", code, res)
	}
	foundText := false
	for _, c := range res.Checks {
		if c.Check == "title" && !c.Pass && c.Owner == "text" {
			foundText = true
		}
	}
	if !foundText {
		t.Errorf("title 失败归属应为 text: %+v", res.Checks)
	}

	// --dry-run 通过但不写 ready。
	code, out, _ = runCLI("report", "check", "--dry-run", "--title", goodTitle, "--summary", goodSummary, key)
	res = parseGate(out)
	if code != 0 || !res.Pass || res.Applied {
		t.Fatalf("dry-run 应通过且不写入: code=%d res=%+v", code, res)
	}

	// --items 经 stdin 提交，默认全过写 ready。
	items := `[{"dedup_key":"` + key + `","title":"` + goodTitle + `","summary":"` + goodSummary + `"}]`
	code, out, errOut = runCLIWithStdin(items, "report", "check", "--items", "-")
	res = parseGate(out)
	if code != 0 || !res.Pass || !res.Applied {
		t.Fatalf("items 门禁应通过并写入: code=%d res=%+v stderr=%s", code, res, errOut)
	}
	code, out, _ = runCLI("findings", "list", "--show-full-values", "--json", "--report", "ready")
	var ready []service.RegistryDTO
	if code != 0 || json.Unmarshal([]byte(out), &ready) != nil || len(ready) != 1 {
		t.Fatalf("ready 筛选应命中一条: code=%d out=%s", code, out)
	}

	// 参数错误退出码 2。
	if code, _, _ := runCLI("report", "check"); code != 2 {
		t.Errorf("无去重键应参数错误 2，got %d", code)
	}
	if code, _, _ := runCLI("report", "bogus"); code != 2 {
		t.Errorf("未知 report 子命令应参数错误 2，got %d", code)
	}
}
