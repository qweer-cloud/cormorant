//go:build windows

package gui

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cormorant/internal/app"
	"cormorant/internal/engine"
	"cormorant/internal/report"
)

func joinedGUIValues(fs []*engine.Finding) string {
	var b strings.Builder
	for _, f := range fs {
		b.WriteString(f.Value)
		b.WriteString(" ")
		for _, l := range f.Locations {
			b.WriteString(l.Context)
			b.WriteString(" ")
		}
	}
	return b.String()
}

// TestRawFirstGUIPreviewAndExportConsistent 验证 GUI 默认预览与导出消费同一原始报告源，
// Value 完全一致且不修改源报告。
func TestRawFirstGUIPreviewAndExportConsistent(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	t.Setenv("CORMORANT_DB", filepath.Join(dir, "gui-prev.db"))
	rt, err := app.Open(app.Options{DBPath: filepath.Join(dir, "cormorant.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	ctx := context.Background()
	res, err := rt.RunScan(ctx, app.ScanRequest{
		Name:  "gui-raw-prev",
		Texts: []app.TextInput{{Path: "<text>", Text: "联系 13800138000 邮箱 zhangsan@demo-bank.cn 身份证 11010519491231002X password=RawPrevPass99"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := &appState{rep: res.Report, model: &resultModel{}}
	origVals := joinedGUIValues(res.Report.Findings)
	s.applyFilter()
	if len(s.current) != len(res.Report.Findings) {
		t.Fatalf("默认预览条数应与源一致: %d vs %d", len(s.current), len(res.Report.Findings))
	}
	joinedPreview := joinedGUIValues(s.current)
	for _, raw := range []string{"13800138000", "zhangsan@demo-bank.cn", "11010519491231002X"} {
		if !strings.Contains(joinedPreview, raw) {
			t.Errorf("默认预览应包含原始值 %q: %s", raw, joinedPreview)
		}
	}
	// 详情预览不做二次报告脱敏。
	for _, f := range s.current {
		d := detailTextFor(f)
		if strings.Contains(d, "138****") {
			t.Errorf("详情预览出现掩码手机号: %q", d)
		}
	}

	// 四种导出格式 Value 与预览一致，且不修改原始报告。
	rawSrc := &report.Report{Findings: res.Report.Findings, Warnings: res.Report.Warnings, Stats: res.Report.Stats}
	for format, name := range map[int]string{0: "out.csv", 1: "out.json", 2: "out.md", 3: "out.html"} {
		p := filepath.Join(t.TempDir(), name)
		if err := writeReportFile(p, format, rawSrc); err != nil {
			t.Fatalf("writeReportFile(%s): %v", name, err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if format == 1 {
			var exported report.Report
			if err := json.Unmarshal(b, &exported); err != nil {
				t.Fatal(err)
			}
			if len(exported.Findings) != len(s.current) {
				t.Fatalf("导出条数与预览不一致: %d vs %d", len(exported.Findings), len(s.current))
			}
			for i := range s.current {
				if exported.Findings[i].Value != s.current[i].Value {
					t.Errorf("预览与导出 Value[%d] 不一致: preview=%q export=%q", i, s.current[i].Value, exported.Findings[i].Value)
				}
			}
		} else {
			chk := strings.ReplaceAll(string(b), "\\", "")
			if !strings.Contains(chk, "13800138000") {
				t.Errorf("GUI 导出 %s 应包含原始手机号", name)
			}
		}
	}
	if joinedGUIValues(res.Report.Findings) != origVals {
		t.Fatal("预览/导出不得修改原始报告 Finding 值")
	}
}

// TestRawFirstGUIStatusWarningsAndUnknownSamples 验证状态栏告警摘要与详情保留原始告警/样本。
func TestRawFirstGUIStatusWarningsAndUnknownSamples(t *testing.T) {
	const raw = "13800138000"
	har := `{"log":{"version":"1.2","entries":[{"startedDateTime":"2026-01-01T00:00:00Z","time":1,` +
		`"request":{"method":"GET","url":"https://example.com/api/config","headers":[],"queryString":[],"cookies":[],"headersSize":-1,"bodySize":0},` +
		`"response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[{"name":"Content-Encoding","value":"gzip+` + raw + `"}],` +
		`"cookies":[],"content":{"size":11,"text":"notgzipdata"},"redirectURL":"","headersSize":-1,"bodySize":11},` +
		`"cache":{},"timings":{"send":0,"wait":1,"receive":0}}]}}`
	path := filepath.Join(t.TempDir(), "warn-raw.har")
	if err := os.WriteFile(path, []byte(har), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Setenv("CORMORANT_SECRET_DIR", filepath.Join(dir, "sec"))
	t.Setenv("CORMORANT_DB", filepath.Join(dir, "warn.db"))
	rep, err := Scan([]string{path}, ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(rep.Warnings, "\n"), raw) {
		t.Errorf("GUI Scan Warnings 应保留原始告警手机号: %v", rep.Warnings)
	}
	status := appendWarningsSummary("扫描完成", rep.Warnings)
	if !strings.Contains(status, "gzip+"+raw) || strings.Contains(status, "gzip+***") {
		t.Errorf("GUI 默认状态栏告警应保留原始告警且不做掩码: %s", status)
	}

	samples := []string{"qz-hyphen-warn-9912-xaq", "qz_lower_warn_7741", "sk-live-9f8a3b2c1d4e5f6a"}
	syn := &engine.Finding{
		Value:       "非敏感占位值",
		Description: "描述含 " + samples[0],
		Meta:        map[string]string{"note": samples[1], "nested": `{"k":"` + samples[2] + `"}`},
		Locations:   []engine.Location{{Source: "a.txt", Context: "上下文 " + samples[0], ReqURL: "https://example.com/api/" + samples[2]}},
	}
	// UnknownSecret 自动识别已移除：详情中原样显示样本，不被 *** 替换。
	d := detailTextFor(syn)
	if !strings.Contains(d, samples[0]) {
		t.Errorf("GUI 详情不应自动掩码未知秘密样本: %q", d)
	}
}
