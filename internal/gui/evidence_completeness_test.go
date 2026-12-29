//go:build windows

package gui

import (
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cormorant/internal/engine"
)

func multiLocationFinding() *engine.Finding {
	locs := make([]engine.Location, 0, 20)
	for i := 0; i < 20; i++ {
		idx := i
		status := 200 + i
		locs = append(locs, engine.Location{
			Source:     fmt.Sprintf("traffic-%d.har", i),
			Path:       fmt.Sprintf("entries[%d].response.body", i),
			Part:       "resp.body",
			EntryIndex: &idx,
			ReqMethod:  "POST",
			ReqURL:     fmt.Sprintf("https://h%d.example.com/path?token=LOCATIONSECRET%d", i, i),
			RespStatus: status,
			MimeType:   "application/json",
			Line:       i + 1,
			Column:     3,
			Context:    fmt.Sprintf("ctx-loc-%d", i),
		})
	}
	return &engine.Finding{
		Fingerprint: "fpmulti0123456789", RuleID: "cn_mobile", Type: "手机号", Tier: "A",
		Value: "13912345678", Confidence: 90, Count: 25, Locations: locs, LocationsTruncated: true,
	}
}

// TestCSVExportsAllLocationsWithHTTPAndTruncation 验证 CSV 逐 Location 导出 20 行，
// HTTP 元数据独立完整、截断状态准确，且请求 URL 原样保留 token 值（Raw-First）。
func TestCSVExportsAllLocationsWithHTTPAndTruncation(t *testing.T) {
	f := multiLocationFinding()
	out := filepath.Join(t.TempDir(), "multi.csv")
	if err := ExportCSV([]*engine.Finding{f}, out); err != nil {
		t.Fatalf("ExportCSV: %v", err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.TrimPrefix(string(b), "\xef\xbb\xbf")
	if !strings.HasPrefix(s, "级别,类型,规则ID") {
		t.Fatalf("CSV 表头兼容前缀被破坏: %q", s[:min(len(s), 60)])
	}
	recs, err := csv.NewReader(strings.NewReader(s)).ReadAll()
	if err != nil {
		t.Fatalf("解析 CSV 失败: %v", err)
	}
	if len(recs) != 1+20 {
		t.Fatalf("应输出表头 + 20 行 Location，实际 %d 行", len(recs))
	}
	header := recs[0]
	col := func(name string) int {
		for i, h := range header {
			if h == name {
				return i
			}
		}
		t.Fatalf("缺少列 %q", name)
		return -1
	}
	cFP := col("Finding指纹")
	cSeq := col("位置序号")
	cTotal := col("位置总数")
	cTrunc := col("位置截断状态")
	cCount := col("出现次数")
	cPart := col("部位")
	cEntry := col("条目索引")
	cMethod := col("请求方法")
	cURL := col("请求URL")
	cStatus := col("响应状态")
	cMime := col("MIME类型")
	for i, row := range recs[1:] {
		if row[cFP] != "fpmulti0123456789" {
			t.Errorf("第 %d 行 Finding 指纹不可关联: %q", i+1, row[cFP])
		}
		if row[cCount] != "25" || row[cTotal] != "20" || row[cTrunc] != "已截断" {
			t.Errorf("第 %d 行统计/截断错误: count=%q total=%q trunc=%q", i+1, row[cCount], row[cTotal], row[cTrunc])
		}
		if row[cSeq] != fmt.Sprintf("%d", i+1) {
			t.Errorf("第 %d 行位置序号=%q", i+1, row[cSeq])
		}
		wantURL := fmt.Sprintf("https://h%d.example.com/path?token=LOCATIONSECRET%d", i, i)
		if row[cURL] != wantURL {
			t.Errorf("第 %d 行请求 URL 未保留原始参数值: got %q want %q", i+1, row[cURL], wantURL)
		}
		if row[cPart] != "resp.body" || row[cEntry] != fmt.Sprintf("%d", i) ||
			row[cMethod] != "POST" || row[cStatus] != fmt.Sprintf("%d", 200+i) ||
			row[cMime] != "application/json" {
			t.Errorf("第 %d 行 HTTP 元数据错误: part=%q entry=%q method=%q status=%q mime=%q",
				i+1, row[cPart], row[cEntry], row[cMethod], row[cStatus], row[cMime])
		}
		if !strings.Contains(row[col("出处")], fmt.Sprintf("h%d.example.com", i)) {
			t.Errorf("第 %d 行出处未对应自身 Location: %q", i+1, row[col("出处")])
		}
	}
	// 未知历史统计行（旧库兼容字段保留）。
	unk := &engine.Finding{
		Fingerprint: "fpunknown", RuleID: "cn_mobile", Type: "手机号", Tier: "A",
		Value: "139****5678", Confidence: 90, CountUnknown: true, LocationsTruncatedUnknown: true,
		Locations: []engine.Location{{Source: "old.har", Part: "text", Context: "x"}},
	}
	out2 := filepath.Join(t.TempDir(), "unknown.csv")
	if err := ExportCSV([]*engine.Finding{unk}, out2); err != nil {
		t.Fatal(err)
	}
	b2, _ := os.ReadFile(out2)
	recs2, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(b2), "\xef\xbb\xbf"))).ReadAll()
	if err != nil || len(recs2) != 2 {
		t.Fatalf("未知历史 CSV 解析失败: %v %d", err, len(recs2))
	}
	h2 := recs2[0]
	get := func(name string) string {
		for i, h := range h2 {
			if h == name {
				return recs2[1][i]
			}
		}
		t.Fatalf("缺少列 %q", name)
		return ""
	}
	if get("出现次数") != "未知" || get("位置截断状态") != "未知" || get("计数状态") != "未知" {
		t.Fatalf("旧数据未知状态未在 CSV 表达: count=%q trunc=%q state=%q",
			get("出现次数"), get("位置截断状态"), get("计数状态"))
	}
	if !strings.Contains(get("标记"), "命中次数未知") {
		t.Errorf("CSV 标记缺少未知提示: %q", get("标记"))
	}
}

// TestGUIDetailShowsAllLocationsAndRawURL 验证 GUI 详情展示全部 Location 的 HTTP 信息、
// 原始 URL 与上下文，不做 URL 掩码，同时保留截断提示与旧库未知统计提示。
func TestGUIDetailShowsAllLocationsAndRawURL(t *testing.T) {
	f := multiLocationFinding()
	f.Locations[0].ReqURL = "https://user:SECRETPASS@h0.example.com/path?token=TOPSECRET#FRAGSECRET"
	detail := detailTextFor(f)
	if !strings.Contains(detail, "TOPSECRET") || !strings.Contains(detail, "SECRETPASS") || !strings.Contains(detail, "FRAGSECRET") {
		t.Errorf("GUI 详情应保留完整原始 URL（含 userinfo/token/fragment）:\n%s", detail)
	}
	for i := 0; i < 20; i++ {
		if !strings.Contains(detail, fmt.Sprintf("%d. ", i+1)) {
			t.Errorf("GUI 详情缺少第 %d 个 Location", i+1)
		}
		if !strings.Contains(detail, fmt.Sprintf("h%d.example.com", i)) {
			t.Errorf("GUI 详情缺少第 %d 个 Location 的 HTTP 信息", i+1)
		}
		if !strings.Contains(detail, fmt.Sprintf("ctx-loc-%d", i)) {
			t.Errorf("GUI 详情缺少第 %d 个 Location 的上下文", i+1)
		}
	}
	if !strings.Contains(detail, "另有 5 处相同值已折叠") || !strings.Contains(detail, "Count=25") {
		t.Errorf("GUI 详情缺少截断提示:\n%s", detail)
	}
	unk := &engine.Finding{
		Fingerprint: "fpunknown", RuleID: "cn_mobile", Type: "手机号", Tier: "A",
		Value: "139****5678", Confidence: 90, CountUnknown: true, LocationsTruncatedUnknown: true,
		Locations: []engine.Location{{Source: "old.har", Part: "text", Context: "x"}},
	}
	ud := detailTextFor(unk)
	for _, want := range []string{"未知", "历史数据缺少完整命中统计", "位置截断状态未知"} {
		if !strings.Contains(ud, want) {
			t.Errorf("GUI 旧数据详情缺少 %q:\n%s", want, ud)
		}
	}
	if strings.Contains(ud, "另有") {
		t.Errorf("旧数据详情不应伪造折叠数量:\n%s", ud)
	}
}
