//go:build windows

package gui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/present"
	"cormorant/internal/report"
	"cormorant/internal/service"
)

// TestRawFirstGUIRound6AuxiliaryOutlets 验证 GUI 进度终态、MsgBox 辅助文本、历史列表、
// 表格列、详情与导出统一保留原始文本，不做二次脱敏。
func TestRawFirstGUIRound6AuxiliaryOutlets(t *testing.T) {
	const phone = "13800138000"
	const pwd = "GuiFailPwd7788"
	rawFail := "service: 读取 " + phone + "-accounts.txt 失败 password=" + pwd

	ev := service.Event{Type: service.EventStatus, Status: domain.TaskStatusFailed, FailReason: rawFail}
	prog := progressStatusText(ev, "TASK_FALLBACK")
	if !strings.Contains(prog, phone) || !strings.Contains(prog, pwd) || !strings.Contains(prog, string(domain.TaskStatusFailed)) {
		t.Errorf("默认进度状态栏应保留原始 FailReason 与状态值: %s", prog)
	}
	if msg := safeAuxDisplay(rawFail); msg != rawFail {
		t.Errorf("safeAuxDisplay 应原样保留普通错误文本: %q", msg)
	}

	rawSummary := service.TaskSummary{
		ID: domain.TaskID("TASKGUI1"), Status: domain.TaskStatusFailed,
		FailReason: rawFail, InputPath: "C:/data/" + phone + ".har",
		Warnings: []string{"Content-Encoding=" + phone},
	}
	items := historyListItems(present.TaskSummaries([]service.TaskSummary{rawSummary}))
	joinedItems := strings.Join(items, "\n")
	if !strings.Contains(joinedItems, phone) || !strings.Contains(joinedItems, "C:/data/") {
		t.Errorf("默认历史列表项应保留原始路径与手机号: %s", joinedItems)
	}

	f := &engine.Finding{
		Fingerprint: "fp-r6-gui", RuleID: "cn_mobile", Type: "手机号", Tier: "B",
		Value: phone, Description: "手机号 " + phone, Count: 1, Confidence: 90,
		Locations: []engine.Location{{
			Source: "D:/cap/" + phone + "-accounts.txt", Path: "items." + phone,
			JSONPath: "$." + phone + ".v", Context: "联系 " + phone, Line: 1, Column: 1,
			ReqURL: "https://example.com/?token=" + pwd,
		}},
	}
	m := &resultModel{items: []*engine.Finding{f}}
	if v5, _ := m.Value(0, 5).(string); v5 != phone {
		t.Errorf("表格值列应直接为原始手机号: %v", m.Value(0, 5))
	}
	if s6, _ := m.Value(0, 6).(string); !strings.Contains(s6, phone) {
		t.Errorf("表格出处列应保留原始 Source 手机号: %s", s6)
	}
	if txt := detailTextFor(f); !strings.Contains(txt, phone) || !strings.Contains(txt, pwd) {
		t.Errorf("默认详情应保留原始手机号与 URL token:\n%s", txt)
	}
	if locLine := locationText(f.Locations[0]); !strings.Contains(locLine, phone) || !strings.Contains(locLine, pwd) {
		t.Errorf("locationText 不应脱敏: %s", locLine)
	}

	dir := t.TempDir()
	rawRep := &report.Report{Findings: []*engine.Finding{f}, Stats: report.Stats{Findings: 1}}
	for format := 0; format < 4; format++ {
		out := filepath.Join(dir, []string{"r.csv", "r.json", "r.md", "r.html"}[format])
		if err := writeReportFile(out, format, rawRep); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		chk := string(b)
		if format == 2 {
			chk = strings.ReplaceAll(chk, "\\", "")
		}
		if !strings.Contains(chk, phone) {
			t.Errorf("GUI 默认导出格式 %d 应保留手机号原文", format)
		}
	}
	csvOut := filepath.Join(dir, "direct.csv")
	if err := ExportCSV([]*engine.Finding{f}, csvOut); err != nil {
		t.Fatal(err)
	}
	bOff, _ := os.ReadFile(csvOut)
	if !strings.Contains(string(bOff), phone) {
		t.Error("GUI ExportCSV 默认应保留 Source 与值手机号原文")
	}
}

// TestRawFirstGUIScanErrorRawPath 验证 gui.Scan 的错误文本保留原始失败原因/路径信息（不掩码）。
func TestRawFirstGUIScanErrorRawPath(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	t.Setenv("CORMORANT_DB", filepath.Join(dir, "err.db"))
	badPath := filepath.Join(dir, "nonexistent-13800138000.har")
	_, err := Scan([]string{badPath}, ScanOptions{})
	if err == nil {
		t.Fatal("不存在路径 gui.Scan 应返回错误")
	}
	if strings.Contains(err.Error(), "***") {
		t.Errorf("错误文本不应被自动掩码: %v", err)
	}
}
