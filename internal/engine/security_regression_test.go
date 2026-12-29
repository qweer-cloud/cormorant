package engine_test

import (
	"errors"
	"regexp"
	"strings"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/rule"
)

// TestFingerprintFailClosedDespiteFilters 指纹依赖必须先于过滤校验：
// Fingerprint=nil / 返回错误 / 返回空值时，即使所有命中都会被 MinConfidence 或
// HideTentative 过滤，也必须 fail closed，且 RawHits 不得计数。
func TestFingerprintFailClosedDespiteFilters(t *testing.T) {
	rules := []*rule.Rule{mustRule(t, "cn_mobile"), mustRule(t, "internal_domain")}
	errFP := func(ruleID, norm string) (domain.FingerprintValue, error) {
		return "", errors.New("key unavailable")
	}
	emptyFP := func(ruleID, norm string) (domain.FingerprintValue, error) {
		return "", nil
	}
	cases := []struct {
		name string
		opt  engine.Options
		text string
	}{
		{"nil+min-confidence", engine.Options{MinConfidence: 100}, "联系 13912345678"},
		{"nil+hide-tentative", engine.Options{HideTentative: true}, "访问 oa.corp"},
		{"error+min-confidence", engine.Options{MinConfidence: 100, Fingerprint: errFP}, "联系 13912345678"},
		{"error+hide-tentative", engine.Options{HideTentative: true, Fingerprint: errFP}, "访问 oa.corp"},
		{"empty+min-confidence", engine.Options{MinConfidence: 100, Fingerprint: emptyFP}, "联系 13912345678"},
		{"empty+hide-tentative", engine.Options{HideTentative: true, Fingerprint: emptyFP}, "访问 oa.corp"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// 为了覆盖 nil 指纹器场景，直接使用 engine.New（不注入测试指纹器）。
			eng := engine.New(rules, tc.opt)
			col := engine.NewCollector(tc.opt)
			eng.ScanChunk(col, "src", "", tc.text)
			if col.Err() == nil {
				t.Fatalf("过滤条件下仍必须 fail closed，实际 err=nil raw=%d eff=%d",
					col.RawHits, col.EffectiveHits)
			}
			if col.RawHits != 0 || col.EffectiveHits != 0 || len(col.Findings()) != 0 {
				t.Fatalf("fail closed 后不得产生统计/结果: raw=%d eff=%d findings=%d",
					col.RawHits, col.EffectiveHits, len(col.Findings()))
			}
		})
	}
}

// TestFindingRawCountIncludesFilteredSameFingerprintCandidates 同一指纹存在被过滤
// 与保留候选时：RawHits 计全部原始候选，Count 仅计保留有效命中，RawCount 计全部原始候选。
func TestFindingRawCountIncludesFilteredSameFingerprintCandidates(t *testing.T) {
	r := &rule.Rule{
		ID: "probe_rawcount", Name: "probe", Tier: rule.TierA, Priority: 10,
		Pattern: regexp.MustCompile(`13912345678`),
		Validate: func(text string, idx []int) *rule.Match {
			s, e := idx[0], idx[1]
			conf := 30
			lo := s - 6
			if lo < 0 {
				lo = 0
			}
			if strings.Contains(text[lo:s], "high") {
				conf = 90
			}
			return &rule.Match{Start: s, End: e, Normalized: "13912345678", Confidence: conf}
		},
	}
	opt := engine.Options{MinConfidence: 50}
	eng := newTestEngine([]*rule.Rule{r}, opt)
	col := newTestCollector(opt)
	eng.ScanChunk(col, "src", "", "high 13912345678 low 13912345678")
	if err := col.Err(); err != nil {
		t.Fatalf("Collector.Err: %v", err)
	}
	fs := col.Findings()
	if len(fs) != 1 {
		t.Fatalf("应聚合为 1 条 Finding，实际 %d", len(fs))
	}
	if col.RawHits != 2 || col.EffectiveHits != 1 || fs[0].Count != 1 || fs[0].RawCount != 2 {
		t.Fatalf("RawHits/EffectiveHits/Count/RawCount 契约错误: raw=%d eff=%d count=%d rawCount=%d",
			col.RawHits, col.EffectiveHits, fs[0].Count, fs[0].RawCount)
	}
}
