package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cormorant/internal/app"
	"cormorant/internal/cli"
	"cormorant/internal/domain"
	"cormorant/internal/report"
)

func runCLIWithStdin(stdin string, args ...string) (int, string, string) {
	var out, errBuf bytes.Buffer
	code := cli.Run(args, strings.NewReader(stdin), &out, &errBuf)
	return code, out.String(), errBuf.String()
}

// TestCLIStatsFlagsSemantics CLI JSON 统计契约：--hide-tentative / --min-confidence
// 只影响有效命中与结果集，raw_hits 保持校验后的原始命中总数。
func TestCLIStatsFlagsSemantics(t *testing.T) {
	const text = "访问 oa.corp 联系 13912345678"
	cases := []struct {
		name      string
		args      []string
		wantRaw   int
		wantEff   int
		wantCount int
		wantRule  string
	}{
		{"default", nil, 2, 2, 2, ""},
		{"hide-tentative", []string{"--hide-tentative"}, 2, 1, 1, "cn_mobile"},
		{"min-confidence-60", []string{"--min-confidence", "60"}, 2, 1, 1, "cn_mobile"},
		{"min-confidence-100", []string{"--min-confidence", "100"}, 2, 0, 0, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"scan", "--show-full-values", "--text", text, "--format", "json"}, tc.args...)
			code, out, errOut := runCLI(args...)
			if code != 0 {
				t.Fatalf("扫描失败: code=%d stderr=%s", code, errOut)
			}
			var rep report.Report
			if err := json.Unmarshal([]byte(out), &rep); err != nil {
				t.Fatalf("解析报告失败: %v\n%s", err, out)
			}
			if rep.Stats.RawHits != tc.wantRaw || rep.Stats.EffectiveHits != tc.wantEff ||
				rep.Stats.Findings != tc.wantCount || len(rep.Findings) != tc.wantCount {
				t.Fatalf("统计不符: stats=%+v findings=%d，期望 raw=%d eff=%d count=%d",
					rep.Stats, len(rep.Findings), tc.wantRaw, tc.wantEff, tc.wantCount)
			}
			sum := 0
			for _, f := range rep.Findings {
				sum += f.Count
				if tc.wantRule != "" && f.RuleID != tc.wantRule {
					t.Errorf("应只保留规则 %s，实际 %s", tc.wantRule, f.RuleID)
				}
			}
			if sum != rep.Stats.EffectiveHits {
				t.Errorf("ΣFinding.Count=%d != stats.effective_hits=%d", sum, rep.Stats.EffectiveHits)
			}
		})
	}
}

// TestCLITextByteOffsetAndNoHTTP --text 输入：byte_offset 精确等于原文中的字节偏移，
// 普通文本不产生 HTTP 字段（JSON 中 omitempty 不出现）。
func TestCLITextByteOffsetAndNoHTTP(t *testing.T) {
	const text = "联系 13912345678 结束"
	code, out, errOut := runCLI("scan", "--show-full-values", "--text", text, "--format", "json")
	if code != 0 {
		t.Fatalf("扫描失败: code=%d stderr=%s", code, errOut)
	}
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("解析报告失败: %v", err)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("应命中 1 条，实际 %d", len(rep.Findings))
	}
	f := rep.Findings[0]
	if f.RuleID != "cn_mobile" || f.Count != 1 || len(f.Locations) != 1 {
		t.Fatalf("手机号结果异常: %+v", f)
	}
	loc := f.Locations[0]
	wantOff := int64(strings.Index(text, "13912345678"))
	if loc.ByteOffset == nil || *loc.ByteOffset != wantOff {
		t.Fatalf("byte_offset=%v 期望 %d", loc.ByteOffset, wantOff)
	}
	if loc.Part != string(domain.PartText) {
		t.Errorf("--text Part 应为 text，实际 %q", loc.Part)
	}
	if loc.ReqMethod != "" || loc.ReqURL != "" || loc.RespStatus != 0 || loc.MimeType != "" || loc.EntryIndex != nil {
		t.Errorf("--text 不应出现 HTTP 语义: %+v", loc)
	}
	for _, key := range []string{`"req_method"`, `"req_url"`, `"resp_status"`, `"mime_type"`, `"entry_index"`} {
		if strings.Contains(out, key) {
			t.Errorf("普通文本 JSON 不应包含 %s:\n%s", key, out)
		}
	}
	if rep.Stats.RawHits != 1 || rep.Stats.EffectiveHits != 1 {
		t.Errorf("文本统计异常: %+v", rep.Stats)
	}
}

// TestCLIStdinHARPreservesHTTP stdin 解析 HAR：片段来源语义经 app.TextInput →
// Service → 引擎 → 报告完整保留（HTTP 字段齐全，不伪造 byte_offset）。
func TestCLIStdinHARPreservesHTTP(t *testing.T) {
	data, err := os.ReadFile(requireSample(t, filepath.Join("..", "..", "testdata", "sample.har")))
	if err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLIWithStdin(string(data), "scan", "--show-full-values", "-", "--format", "json")
	if code != 0 {
		t.Fatalf("stdin HAR 扫描失败: code=%d stderr=%s", code, errOut)
	}
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("解析报告失败: %v", err)
	}
	if len(rep.Findings) == 0 {
		t.Fatal("stdin HAR 应有命中")
	}
	for _, f := range rep.Findings {
		for _, loc := range f.Locations {
			if loc.Part == "" || loc.EntryIndex == nil || loc.ReqMethod == "" ||
				loc.ReqURL == "" || loc.RespStatus == 0 || loc.MimeType == "" {
				t.Errorf("stdin HAR Location 缺少 HTTP 语义: rule=%s loc=%+v", f.RuleID, loc)
			}
			if loc.ByteOffset != nil {
				t.Errorf("stdin HAR 不得伪造 byte_offset: rule=%s loc=%+v", f.RuleID, loc)
			}
		}
	}
	if rep.Stats.EffectiveHits == 0 {
		t.Fatalf("有效命中应为正数: %+v", rep.Stats)
	}
	sum := 0
	for _, f := range rep.Findings {
		sum += f.Count
	}
	if sum != rep.Stats.EffectiveHits {
		t.Errorf("ΣCount=%d != effective_hits=%d", sum, rep.Stats.EffectiveHits)
	}
}

// TestCLIJSONSQLiteHistoryConsistency 同一 HAR 扫描：CLI JSON 报告、SQLite FindingDTO/
// Evidence、Runtime 历史重建视图三者统计与 HTTP 语义一致。
func TestCLIJSONSQLiteHistoryConsistency(t *testing.T) {
	har := requireSample(t, filepath.Join("..", "..", "testdata", "sample.har"))
	code, out, errOut := runCLI("scan", "--show-full-values", har, "--format", "json")
	if code != 0 {
		t.Fatalf("CLI 扫描失败: code=%d stderr=%s", code, errOut)
	}
	var cliRep report.Report
	if err := json.Unmarshal([]byte(out), &cliRep); err != nil {
		t.Fatalf("解析 CLI 报告失败: %v", err)
	}
	if len(cliRep.Findings) == 0 || cliRep.Stats.EffectiveHits == 0 {
		t.Fatalf("样例 HAR 应有结果: stats=%+v", cliRep.Stats)
	}

	rt, err := app.Open(app.Options{})
	if err != nil {
		t.Fatalf("app.Open: %v", err)
	}
	defer rt.Close()
	ctx := context.Background()
	hist, err := rt.History(ctx, 10)
	if err != nil || len(hist) == 0 {
		t.Fatalf("History: n=%d err=%v", len(hist), err)
	}
	taskID := hist[0].ID
	histRep, err := rt.TaskReport(ctx, taskID)
	if err != nil {
		t.Fatalf("TaskReport: %v", err)
	}
	if histRep.Stats.RawHits != cliRep.Stats.RawHits ||
		histRep.Stats.EffectiveHits != cliRep.Stats.EffectiveHits ||
		histRep.Stats.Findings != cliRep.Stats.Findings {
		t.Fatalf("历史重建统计与 CLI JSON 不一致: hist=%+v cli=%+v", histRep.Stats, cliRep.Stats)
	}

	dtos, err := rt.Service().ListFindings(ctx, domain.FindingFilter{TaskID: taskID})
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	evs, err := rt.Service().ListEvidence(ctx, taskID)
	if err != nil {
		t.Fatalf("ListEvidence: %v", err)
	}
	evByFinding := map[domain.FindingID]int{}
	evHTTPFilled := map[domain.FindingID]bool{}
	evByteNil := map[domain.FindingID]bool{}
	for _, e := range evs {
		evByFinding[e.FindingID]++
		if e.EntryIndex != nil && e.Part != "" && e.ReqMethod != "" && e.ReqURL != "" &&
			e.RespStatus != 0 && e.MimeType != "" {
			evHTTPFilled[e.FindingID] = true
		}
		if e.ByteOffset == nil {
			evByteNil[e.FindingID] = true
		}
	}
	dtoByFP := map[string]domain.FindingID{}
	for _, d := range dtos {
		dtoByFP[string(d.FingerprintID)] = d.ID
	}
	histByFP := map[string]int{}
	for i, hf := range histRep.Findings {
		histByFP[hf.Fingerprint] = i
	}
	for _, cf := range cliRep.Findings {
		hi, ok := histByFP[cf.Fingerprint]
		if !ok {
			t.Fatalf("历史视图缺少 fingerprint %s", cf.Fingerprint)
		}
		hf := histRep.Findings[hi]
		if hf.RuleID != cf.RuleID || hf.Count != cf.Count || hf.Confidence != cf.Confidence ||
			hf.LocationsTruncated != cf.LocationsTruncated || len(hf.Locations) != len(cf.Locations) {
			t.Fatalf("历史视图与 CLI JSON 不一致:\nhist=%+v\ncli=%+v", hf, cf)
		}
		for i := range cf.Locations {
			a, b := cf.Locations[i], hf.Locations[i]
			if a.Part != b.Part || a.ReqMethod != b.ReqMethod || a.ReqURL != b.ReqURL ||
				a.RespStatus != b.RespStatus || a.MimeType != b.MimeType ||
				(a.EntryIndex == nil) != (b.EntryIndex == nil) ||
				(a.EntryIndex != nil && *a.EntryIndex != *b.EntryIndex) ||
				(a.ByteOffset == nil) != (b.ByteOffset == nil) {
				t.Fatalf("Location 语义在历史视图丢失: cli=%+v hist=%+v", a, b)
			}
		}
		fid, ok := dtoByFP[cf.Fingerprint]
		if !ok {
			t.Fatalf("SQLite 缺少 fingerprint %s", cf.Fingerprint)
		}
		var dtoHit int
		var dtoTrunc bool
		for _, d := range dtos {
			if d.ID == fid {
				dtoHit, dtoTrunc = d.HitCount, d.LocationsTruncated
			}
		}
		if dtoHit != cf.Count || dtoTrunc != cf.LocationsTruncated {
			t.Fatalf("SQLite DTO 统计不一致: hit_count=%d truncated=%v cli count=%d truncated=%v",
				dtoHit, dtoTrunc, cf.Count, cf.LocationsTruncated)
		}
		if evByFinding[fid] != len(cf.Locations) {
			t.Fatalf("SQLite Evidence 数 %d != CLI Location 数 %d (rule=%s)",
				evByFinding[fid], len(cf.Locations), cf.RuleID)
		}
		if len(cf.Locations) > 0 && (!evHTTPFilled[fid] || !evByteNil[fid]) {
			t.Fatalf("SQLite Evidence 缺少 HTTP 语义或伪造 byte_offset (rule=%s)", cf.RuleID)
		}
	}
}
