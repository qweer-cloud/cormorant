//go:build windows

package gui_test

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"cormorant/internal/app"
	"cormorant/internal/cli"
	"cormorant/internal/domain"
	"cormorant/internal/gui"
	"cormorant/internal/report"
)

// TestGUIScanThroughServiceConsistentWithCLI GUI 扫描经 Service 执行，
// 与 CLI 对相同输入产生一致的 Finding（规则/指纹/掩码值/次数/出处/统计），
// 且任务/发现/证据已持久化到 SQLite 历史。
func TestGUIScanThroughServiceConsistentWithCLI(t *testing.T) {
	har := requireSample(t, filepath.Join("..", "..", "testdata", "sample.har"))
	guiRep, err := gui.Scan([]string{har}, gui.ScanOptions{})
	if err != nil {
		t.Fatalf("gui.Scan: %v", err)
	}

	var out, errBuf bytes.Buffer
	code := cli.Run([]string{"scan", har, "--format", "json"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("CLI 扫描失败: code=%d stderr=%s", code, errBuf.String())
	}
	var cliRep report.Report
	if err := json.Unmarshal(out.Bytes(), &cliRep); err != nil {
		t.Fatalf("解析 CLI 报告失败: %v", err)
	}

	if len(guiRep.Findings) != len(cliRep.Findings) || len(guiRep.Findings) == 0 {
		t.Fatalf("GUI/CLI 结果数不一致: gui=%d cli=%d", len(guiRep.Findings), len(cliRep.Findings))
	}
	if guiRep.Stats.Sources != cliRep.Stats.Sources ||
		guiRep.Stats.Chunks != cliRep.Stats.Chunks ||
		guiRep.Stats.RawHits != cliRep.Stats.RawHits ||
		guiRep.Stats.EffectiveHits != cliRep.Stats.EffectiveHits ||
		guiRep.Stats.Findings != cliRep.Stats.Findings {
		t.Fatalf("GUI/CLI 统计不一致: gui=%+v cli=%+v", guiRep.Stats, cliRep.Stats)
	}
	for i := range guiRep.Findings {
		g, c := guiRep.Findings[i], cliRep.Findings[i]
		if g.RuleID != c.RuleID || g.Fingerprint != c.Fingerprint || g.Value != c.Value ||
			g.Count != c.Count || g.Confidence != c.Confidence || g.Type != c.Type || g.Tier != c.Tier ||
			g.LocationsTruncated != c.LocationsTruncated {
			t.Fatalf("GUI/CLI Finding[%d] 不一致:\ngui=%+v\ncli=%+v", i, g, c)
		}
		if len(g.Locations) != len(c.Locations) {
			t.Fatalf("GUI/CLI 出处数不一致: gui=%d cli=%d", len(g.Locations), len(c.Locations))
		}
		for j, loc := range g.Locations {
			if loc.Source == "" {
				t.Errorf("GUI Finding 出处缺少来源: %+v", g)
			}
			cl := c.Locations[j]
			if loc.Part != cl.Part || loc.ReqMethod != cl.ReqMethod || loc.ReqURL != cl.ReqURL ||
				loc.RespStatus != cl.RespStatus || loc.MimeType != cl.MimeType ||
				(loc.EntryIndex == nil) != (cl.EntryIndex == nil) ||
				(loc.ByteOffset == nil) != (cl.ByteOffset == nil) {
				t.Errorf("GUI/CLI 出处语义不一致: gui=%+v cli=%+v", loc, cl)
			}
			if loc.EntryIndex != nil && *loc.EntryIndex < 0 {
				t.Errorf("GUI 出处 entry_index 非法: %+v", loc)
			}
		}
	}

	// 持久化：GUI 扫描留下的任务可通过 Runtime 历史与 Finding 查询到。
	rt, err := app.Open(app.Options{})
	if err != nil {
		t.Fatalf("app.Open: %v", err)
	}
	defer rt.Close()
	hist, err := rt.History(context.Background(), 50)
	if err != nil {
		t.Fatalf("History: %v", err)
	}
	found := false
	for _, h := range hist {
		if h.Name == "gui-scan" && h.Status == "completed" && h.TotalFindings == len(guiRep.Findings) {
			findings, ferr := rt.Service().ListFindings(context.Background(), domain.FindingFilter{TaskID: h.ID})
			if ferr != nil {
				t.Fatalf("ListFindings: %v", ferr)
			}
			evs, eerr := rt.Service().ListEvidence(context.Background(), h.ID)
			if eerr != nil {
				t.Fatalf("ListEvidence: %v", eerr)
			}
			if len(findings) == len(guiRep.Findings) && len(evs) > 0 {
				for _, d := range findings {
					if d.HitCount <= 0 {
						t.Errorf("落库 Finding hit_count 应记录有效命中总数: %+v", d)
					}
				}
				for _, e := range evs {
					if e.ReqMethod == "" || e.ReqURL == "" || e.RespStatus == 0 ||
						e.MimeType == "" || e.Part == "" || e.EntryIndex == nil {
						t.Errorf("落库 Evidence 缺少 HTTP 语义: %+v", e)
					}
					if e.ByteOffset != nil {
						t.Errorf("落库 HAR Evidence 不应伪造 byte_offset: %+v", e)
					}
				}
				found = true
				break
			}
		}
	}
	if !found {
		t.Fatal("未找到 GUI 扫描持久化的任务/Finding/Evidence 记录")
	}
}
