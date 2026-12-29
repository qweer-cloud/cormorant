//go:build windows

package gui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/present"
	"cormorant/internal/report"
	"cormorant/internal/service"
)

// TestRound7GUIRawFirstProbePoints 验证 GUI 各展示探针点默认展示原始内容且不二次掩码。
func TestRound7GUIRawFirstProbePoints(t *testing.T) {
	const phone = "13800138000"
	const tok = "TokSecret999"
	newFinding := func() *engine.Finding {
		return &engine.Finding{
			Type: "cn_mobile", RuleID: "cn_mobile", Value: phone,
			Description: "说明 " + phone, Meta: map[string]string{"k": phone},
			Fingerprint: "fp1", Confidence: 95, Count: 1, Tier: "A",
			Locations: []engine.Location{{
				Source: `C:\data\13800138000-a.txt`, Path: "dir/13800138000", JSONPath: "$.13800138000",
				Context: "context " + phone, Line: 2, Column: 3,
				ReqURL: "https://example.com/api/13800138000?token=" + tok, RespStatus: 200,
			}},
		}
	}
	pf := newFinding()
	if pf.Value != phone || pf.Locations[0].Source != `C:\data\13800138000-a.txt` ||
		!strings.Contains(pf.Locations[0].ReqURL, tok) || pf.Description != "说明 "+phone || pf.Meta["k"] != phone {
		t.Fatalf("原始 Finding 字段异常: %+v", pf)
	}
	d := detailTextFor(pf)
	if !strings.Contains(d, phone) || !strings.Contains(d, tok) {
		t.Errorf("默认详情应包含原始手机号与 token: %q", d)
	}
	if locTxt := locationText(pf.Locations[0]); !strings.Contains(locTxt, phone) || !strings.Contains(locTxt, tok) {
		t.Errorf("locationText 应保留原始手机号与 token: %s", locTxt)
	}
	m := &resultModel{}
	m.SetFindings([]*engine.Finding{pf})
	if m.Value(0, 5) != phone || !strings.Contains(m.Value(0, 6).(string), phone) {
		t.Errorf("resultModel col5/col6 应保留原文: %v / %v", m.Value(0, 5), m.Value(0, 6))
	}
	// 排序按原始 Value。
	f2 := newFinding()
	f2.Value = "13900000000"
	m.SetFindings([]*engine.Finding{f2, pf})
	_ = m.Sort(5, 0)
	if m.items[0].Value != "13800138000" {
		t.Errorf("按原始值排序异常: %v", m.items[0].Value)
	}

	s := "读取 " + phone + "-file.txt 失败 token X7kP2mQ9vR4tN8wL"
	if out := safeAuxDisplay(s); !strings.Contains(out, phone) {
		t.Errorf("辅助文本入口应保留原始手机号: %q", out)
	}
	ev := service.Event{Type: service.EventStatus, TaskID: domain.TaskID("t1"), Status: domain.TaskStatusFailed, FailReason: s}
	if p := progressStatusText(ev, "t1"); !strings.Contains(p, phone) {
		t.Errorf("进度状态栏应保留原文: %s", p)
	}

	rawSum := service.TaskSummary{
		ID: domain.TaskID("t2"), Status: domain.TaskStatusCompleted, InputPath: "input-13800138000.txt",
		FailReason: "read 13800138000 failed", Warnings: []string{"Content-Encoding=gzip+" + phone},
		CreatedAt: time.Now(),
	}
	dto := present.TaskSummary(rawSum)
	if !strings.Contains(dto.InputPath, phone) || !strings.Contains(dto.FailReason, phone) || !strings.Contains(dto.Warnings[0], phone) {
		t.Errorf("TaskSummary DTO 应保留原始字段: %+v", dto)
	}
	items := historyListItems([]present.SafeTaskSummaryDTO{dto})
	if !strings.Contains(items[0], phone) {
		t.Errorf("historyListItems 不应掩码: %s", items[0])
	}
}

// TestRound7GUIPreviewExportConsistentRaw 验证 GUI 过滤（级别/置信度等非脱敏过滤）后
// 预览与导出 Value 一致且源报告不变。
func TestRound7GUIPreviewExportConsistentRaw(t *testing.T) {
	raw := &report.Report{
		Version:  "v-test",
		Warnings: []string{"Content-Encoding=gzip+13800138000"},
		Stats:    report.Stats{Findings: 2},
		Findings: []*engine.Finding{
			{Type: "cn_mobile", RuleID: "cn_mobile", Value: "13800138000", Count: 1, Confidence: 95, Tier: "A",
				Locations: []engine.Location{{Source: "13800138000.log", Context: "call 13800138000", Line: 1}}},
			{Type: "hardcoded_cred", RuleID: "hardcoded_cred", Value: "Adm1nPass2026", Count: 1, Confidence: 60, Tier: "B",
				Locations: []engine.Location{{Source: "cfg.ini", Context: "password=Adm1nPass2026", Line: 2}}},
		},
	}
	s := &appState{rep: raw, model: &resultModel{}}
	s.applyFilter()
	p := filepath.Join(t.TempDir(), "export.json")
	if err := writeReportFile(p, 1, raw); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var exported report.Report
	if err := json.Unmarshal(b, &exported); err != nil {
		t.Fatal(err)
	}
	if len(s.current) != 2 || len(exported.Findings) != 2 {
		t.Fatalf("预览/导出条数异常: %d vs %d", len(s.current), len(exported.Findings))
	}
	for i := range s.current {
		if s.current[i].Value != exported.Findings[i].Value {
			t.Errorf("预览与导出 Value[%d] 不一致: preview=%q export=%q", i, s.current[i].Value, exported.Findings[i].Value)
		}
	}
	if raw.Findings[0].Value != "13800138000" || raw.Warnings[0] != "Content-Encoding=gzip+13800138000" {
		t.Fatal("预览/导出修改了原始报告源")
	}
}
