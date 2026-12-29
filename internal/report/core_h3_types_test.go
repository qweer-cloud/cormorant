package report_test

import (
	"encoding/json"
	"strings"
	"testing"

	"cormorant/internal/engine"
	"cormorant/internal/report"
)

func h3xTypeReport() *report.Report {
	mk := func(rule, value string, meta map[string]string) *engine.Finding {
		return &engine.Finding{
			RuleID: rule, Type: rule, Value: value, Count: 1, Confidence: 88,
			Locations: []engine.Location{{Source: "t.txt", Context: value}},
			Meta:      meta,
		}
	}
	return &report.Report{
		Version: "test",
		Stats:   report.Stats{Findings: 5, ByType: map[string]int{}},
		Findings: []*engine.Finding{
			mk("api_token", "ghp_Ab3dEfGh1jKlMn2pQrStUvWxYz456789Abcd", map[string]string{"key": "token", "prefix": "ghp_"}),
			mk("hardcoded_cred_html", "HtokenVal99887766", map[string]string{"key": "api_token", "quoted": "1"}),
			mk("hardcoded_cred_html", "HpassVal77889900", map[string]string{"key": "password", "quoted": "1"}),
			mk("hardcoded_cred", "PlainTokenVal1234567890", map[string]string{"key": "token"}),
			mk("hardcoded_cred", "PlainPassVal1234567890", map[string]string{"key": "password"}),
		},
	}
}

// TestCoreH33RawFirstReportTypesPreserved 验证 CORE-H3-3 的规则与 Meta key 分类保持完整，
// 且 Raw-First 报告输出不再按 Token/Password 类别掩码任何值。
func TestCoreH33RawFirstReportTypesPreserved(t *testing.T) {
	rep := h3xTypeReport()
	wantRules := []string{"api_token", "hardcoded_cred_html", "hardcoded_cred_html", "hardcoded_cred", "hardcoded_cred"}
	wantKeys := []string{"token", "api_token", "password", "token", "password"}

	outs := renderAllRaw(t, rep)
	var js struct {
		Findings []struct {
			RuleID string            `json:"rule_id"`
			Value  string            `json:"value"`
			Meta   map[string]string `json:"meta"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(outs["json"]), &js); err != nil {
		t.Fatal(err)
	}
	if len(js.Findings) != len(rep.Findings) {
		t.Fatalf("Finding 数量变化: %d", len(js.Findings))
	}
	for i, f := range js.Findings {
		if f.Value != rep.Findings[i].Value || f.RuleID != wantRules[i] || f.Meta["key"] != wantKeys[i] {
			t.Errorf("Finding[%d] 字段/分类/Meta 未保留: %+v", i, f)
		}
	}
	for _, f := range rep.Findings {
		pre := f.Value
		if len(pre) > 20 {
			pre = pre[:20]
		}
		if !strings.Contains(strings.ReplaceAll(outs["md"], "\\", ""), f.Value) {
			t.Errorf("Render md 未包含原始值 %q", f.Value)
		}
		if !strings.Contains(outs["table"], pre) {
			t.Errorf("Render table 未包含原始值列前缀 %q", pre)
		}
		for _, format := range []string{"html", "csv", "text"} {
			if !strings.Contains(outs[format], f.Value) {
				t.Errorf("Render %s 未包含原始值 %q", format, f.Value)
			}
		}
	}
}
