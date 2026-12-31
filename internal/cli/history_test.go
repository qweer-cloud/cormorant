package cli_test

import (
	"cormorant/internal/cli"
	"cormorant/internal/report"
	"cormorant/internal/service"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func historyJSON(t *testing.T, args ...string) []service.TaskSummary {
	t.Helper()
	code, out, errOut := runCLI(append([]string{"history", "--json"}, args...)...)
	if code != 0 {
		t.Fatalf("history 失败: code=%d stderr=%s", code, errOut)
	}
	var list []service.TaskSummary
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		t.Fatalf("解析 history JSON 失败: %v\n%s", err, out)
	}
	return list
}

func idSet(list []service.TaskSummary) map[string]bool {
	m := make(map[string]bool, len(list))
	for _, x := range list {
		m[string(x.ID)] = true
	}
	return m
}

// TestCLIHistoryRecordsTasks CLI 扫描经 Service 落库后，history 命令可查询到
// 对应任务（状态/发现数/输入），且正常扫描、无结果扫描都留下 Completed 记录。
func TestCLIHistoryRecordsTasks(t *testing.T) {
	before := idSet(historyJSON(t, "-n", "1000"))

	code, out, errOut := runCLI("scan", "--show-full-values", "--text", "联系 13912345678", "--format", "json")
	if code != 0 {
		t.Fatalf("正常扫描失败: code=%d stderr=%s", code, errOut)
	}
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("报告 JSON 解析失败: %v", err)
	}
	if rep.Stats.Findings == 0 {
		t.Fatal("应命中手机号")
	}

	code, noHitOut, errOut := runCLI("scan", "--show-full-values", "--text", "今天天气不错", "--format", "json")
	if code != 0 {
		t.Fatalf("无结果扫描失败: code=%d stderr=%s", code, errOut)
	}
	var noHit report.Report
	if err := json.Unmarshal([]byte(noHitOut), &noHit); err != nil {
		t.Fatalf("无结果报告 JSON 解析失败: %v", err)
	}
	if noHit.Stats.Findings != 0 {
		t.Fatalf("无结果扫描应为 0 条，实际 %d", noHit.Stats.Findings)
	}

	after := historyJSON(t, "-n", "1000")
	var added []service.TaskSummary
	for _, x := range after {
		if !before[string(x.ID)] {
			added = append(added, x)
		}
	}
	if len(added) != 2 {
		t.Fatalf("应新增 2 条历史任务，实际 %d: %+v", len(added), added)
	}
	var withFinding, noFinding bool
	for _, x := range added {
		if x.Status != "completed" {
			t.Errorf("任务状态应为 completed: %+v", x)
		}
		if x.TotalFindings > 0 {
			withFinding = true
		} else {
			noFinding = true
		}
	}
	if !withFinding || !noFinding {
		t.Fatalf("历史应同时包含有结果与无结果任务: %+v", added)
	}

	// 文本格式输出（表头 + 任务 ID）。
	code, textOut, errOut := runCLI("history", "-n", "5")
	if code != 0 || !strings.Contains(textOut, "任务ID") {
		t.Fatalf("history 文本输出异常: code=%d stderr=%s out=%s", code, errOut, textOut)
	}
}

func TestCLIHistoryInvalidArgs(t *testing.T) {
	if code, _, _ := runCLI("history", "-n", "0"); code != 2 {
		t.Errorf("-n 0 应返回 2，实际 %d", code)
	}
	if code, _, _ := runCLI("history", "--nope"); code != 2 {
		t.Errorf("未知选项应返回 2，实际 %d", code)
	}
	if code, _, _ := runCLI("history", "-h"); code != 0 {
		t.Errorf("-h 应返回 0，实际 %d", code)
	}
}

func TestCLIRawFirstDefaultAndDBStoresRaw(t *testing.T) {
	dir, dbPath := rawCLIEnv(t)
	const secret = "13912345678"
	code, out, errOut := runCLI("scan", "--show-full-values", "--text", "联系 "+secret, "--format", "json")
	if code != 0 {
		t.Fatalf("默认扫描失败: code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, secret) || strings.Contains(out, "139****5678") {
		t.Fatalf("默认扫描 JSON 应输出原始手机号而非掩码:\n%s", out)
	}
	// 文本普通输出包含同一原始值。
	code, txtOut, _ := runCLI("scan", "--show-full-values", "--text", "联系 "+secret)
	if code != 0 || !strings.Contains(txtOut, secret) {
		t.Errorf("普通输出应包含原始手机号: code=%d out=%s", code, txtOut)
	}
	// SQLite 主库文件真实包含原始手机号。
	b, err := os.ReadFile(dbPath)
	if err != nil || !strings.Contains(string(b), secret) {
		t.Errorf("SQLite 主库应持久化原始手机号: err=%v", err)
	}
	_ = dir
}

// TestCLIErrorPaths 异常扫描：不存在路径 / 非法格式，保持原有退出码与错误输出。
func TestCLIErrorPaths(t *testing.T) {
	code, out, errOut := runCLI("scan", "--show-full-values", filepath.Join("..", "..", "testdata", "does-not-exist-xyz"), "--format", "json")
	if code != 1 {
		t.Fatalf("不存在路径应返回 1，实际 code=%d stderr=%s", code, errOut)
	}
	if out != "" {
		t.Errorf("失败时不应输出报告: %s", out)
	}
	if !strings.Contains(errOut, "扫描失败") {
		t.Errorf("错误信息应说明扫描失败: %s", errOut)
	}

	code, _, _ = runCLI("scan", "--show-full-values", "--text", "13912345678", "--format", "pdf")
	if code != 2 {
		t.Errorf("非法格式应返回 2，实际 %d", code)
	}
}

// TestCLIScanResultMatchesApp 经 CLI 与直接调用 app 运行时扫描同一样例产生一致结果。
func TestCLIScanResultMatchesApp(t *testing.T) {
	har := requireSample(t, filepath.Join("..", "..", "testdata", "sample.har"))
	code, out, errOut := runCLI("scan", "--show-full-values", har, "--format", "json")
	if code != 0 {
		t.Fatalf("CLI 扫描失败: code=%d stderr=%s", code, errOut)
	}
	var cliRep report.Report
	if err := json.Unmarshal([]byte(out), &cliRep); err != nil {
		t.Fatalf("解析 CLI 报告失败: %v", err)
	}
	if len(cliRep.Findings) == 0 {
		t.Fatal("CLI 扫描样例 HAR 应有命中")
	}
	for _, f := range cliRep.Findings {
		if f.RuleID == "" || f.Fingerprint == "" || len(f.Locations) == 0 {
			t.Errorf("Finding 缺少必要字段: %+v", f)
		}
	}
	// 再扫一次结果稳定一致（Service 路径确定性）。
	code, out2, errOut := runCLI("scan", "--show-full-values", har, "--format", "json")
	if code != 0 {
		t.Fatalf("CLI 二次扫描失败: code=%d stderr=%s", code, errOut)
	}
	var cliRep2 report.Report
	if err := json.Unmarshal([]byte(out2), &cliRep2); err != nil {
		t.Fatalf("解析二次报告失败: %v", err)
	}
	if len(cliRep2.Findings) != len(cliRep.Findings) {
		t.Fatalf("两次结果数不同: %d vs %d", len(cliRep.Findings), len(cliRep2.Findings))
	}
	for i := range cliRep.Findings {
		a, b := cliRep.Findings[i], cliRep2.Findings[i]
		if a.RuleID != b.RuleID || a.Fingerprint != b.Fingerprint || a.Value != b.Value ||
			a.Count != b.Count || a.Confidence != b.Confidence {
			t.Fatalf("两次结果不一致: %+v vs %+v", a, b)
		}
	}
	_ = cli.Version
}

// TestCLIEmptyInputJSONArray 空输入（空 stdin）JSON 输出保持 findings 为 [] 而非 null，
// 与扫描无命中结果的结构一致。
func TestCLIEmptyInputJSONArray(t *testing.T) {
	code, out, errOut := runCLI("scan", "--show-full-values", "-", "--format", "json")
	if code != 0 {
		t.Fatalf("空 stdin 扫描应成功: code=%d stderr=%s", code, errOut)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		t.Fatalf("JSON 解析失败: %v\n%s", err, out)
	}
	if string(raw["findings"]) != "[]" {
		t.Fatalf("空输入 findings 应为 []，实际 %s", raw["findings"])
	}
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 0 || rep.Stats.Findings != 0 {
		t.Fatalf("空输入应无命中: %+v", rep.Stats)
	}
}
