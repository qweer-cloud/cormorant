//go:build windows

package gui

import (
	"strings"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/report"
	"cormorant/internal/service"
)

// WebView2 界面状态：统计卡为真实计数，值默认打码进 DTO，开关打开才明文。
func TestSnapshotStatsAndPlaintext(t *testing.T) {
	s := &appState{model: &resultModel{}, selected: 0,
		rep: &report.Report{Findings: []*engine.Finding{
			{Tier: "A", Type: "硬编码凭据", RuleID: "hardcoded", Value: "RiverStone2026!", Confidence: 92, Count: 1,
				Locations: []engine.Location{{Source: "try-me.txt", Line: 4}}},
			{Tier: "C", Type: "内网地址", RuleID: "private_ip", Value: "192.168.10.24", Confidence: 59, Count: 1, Tentative: true, Loose: true},
		}},
		registry: []service.RegistryDTO{
			{RuleID: "hardcoded", Value: "RiverStone2026!", Verdict: domain.VerdictConfirmed, ReportStatus: domain.ReportReady},
		},
		allRegistry: []service.RegistryDTO{
			{Verdict: domain.VerdictConfirmed, ReportStatus: domain.ReportReady, Severity: domain.SeverityHigh},
			{Verdict: domain.VerdictPending, ReportStatus: domain.ReportNone},
		},
	}
	s.applyFilter()
	dto := s.snapshot()
	if dto.Stats.Total != 2 || dto.Stats.ALevel != 1 || dto.Stats.Confirmed != 1 || dto.Stats.Ready != 1 {
		t.Fatalf("统计卡计数异常: %+v", dto.Stats)
	}
	if len(dto.Findings) != 2 || dto.Findings[0].Value != "Ri****6!" {
		t.Fatalf("发现 DTO 默认应打码: %+v", dto.Findings)
	}
	if dto.Findings[0].Verdict != "confirmed" || dto.Findings[0].Report != "ready" {
		t.Fatalf("双状态未进 DTO: %+v", dto.Findings[0])
	}
	if strings.Contains(dto.Detail, "RiverStone2026!") || !strings.Contains(dto.Detail, "Ri****6!") {
		t.Fatalf("详情默认应打码: %q", dto.Detail)
	}
	s.showFull = true
	dto = s.snapshot()
	if dto.Findings[0].Value != "RiverStone2026!" || !strings.Contains(dto.Detail, "RiverStone2026!") {
		t.Fatalf("显示完整值开启后应明文: %+v / %q", dto.Findings[0], dto.Detail)
	}
}

// 搜索筛选与路径并入（界面新增搜索框不改变既有筛选语义）。
func TestSearchFilterAndAppendPath(t *testing.T) {
	s := &appState{model: &resultModel{}, filter: filterState{search: "riverstone"},
		rep: &report.Report{Findings: []*engine.Finding{
			{Type: "硬编码凭据", Value: "RiverStone2026!"},
			{Type: "邮箱", Value: "demo@example.com"},
		}}}
	s.applyFilter()
	if len(s.current) != 1 || s.current[0].Value != "RiverStone2026!" {
		t.Fatalf("搜索筛选异常: %v", s.current)
	}
	if got := appendPath(`C:\a`, `C:\abc`); got != `C:\a; C:\abc` {
		t.Fatalf("appendPath 子串判重回归: %q", got)
	}
	if got := appendPath(`C:\a; C:\b`, `C:\a`); got != `C:\a; C:\b` {
		t.Fatalf("appendPath 精确判重异常: %q", got)
	}
}

// 内嵌界面不得联网加载资源、不得含脱敏打星号逻辑。
func TestUIEmbeddedOffline(t *testing.T) {
	for _, bad := range []string{"http://", "https://", "cdn."} {
		if strings.Contains(uiHTML, bad) {
			t.Errorf("ui.html 不应包含 %q", bad)
		}
	}
	if len(bannerJPG) == 0 || len(sidefootJPG) == 0 {
		t.Error("横幅图或侧边栏鸬鹚图未内嵌")
	}
	for _, slogan := range []string{"从海量数据中", "确定性检测"} {
		if strings.Contains(uiHTML, slogan) {
			t.Errorf("ui.html 横幅不应含广告文案 %q", slogan)
		}
	}
	for _, page := range []string{"概览", "扫描任务", "发现结果", "报告导出", "历史记录", "MCP", "设置"} {
		if !strings.Contains(uiHTML, page) {
			t.Errorf("ui.html 缺导航页 %q", page)
		}
	}
}
