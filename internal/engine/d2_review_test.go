package engine_test

import (
	"regexp"
	"strings"
	"testing"

	"cormorant/internal/engine"
	"cormorant/internal/rule"
)

func mustCompile(re string) *regexp.Regexp { return regexp.MustCompile(re) }

// scanRules 用自定义规则集扫描（精确构造重叠/过滤场景）。
func scanRules(opt engine.Options, rules []*rule.Rule, text string) []*engine.Finding {
	if opt.ContextWidth == 0 {
		opt.ContextWidth = 110
	}
	eng := newTestEngine(rules, opt)
	col := newTestCollector(opt)
	eng.ScanText(col, "test", text)
	return col.Findings()
}

func findRuleOrDie(t *testing.T, fs []*engine.Finding, id string) *engine.Finding {
	t.Helper()
	f := findRule(fs, id)
	if f == nil {
		t.Fatalf("未检出 %s，findings=%+v", id, fs)
	}
	return f
}

func simpleRule(id string, pri int, sensitive bool, re string, conf int) *rule.Rule {
	return &rule.Rule{
		ID: id, Name: id, Tier: rule.TierA, Priority: pri, Sensitive: sensitive,
		Pattern: mustCompile(re),
		Validate: func(text string, idx []int) *rule.Match {
			return &rule.Match{Start: idx[0], End: idx[1], Confidence: conf, Normalized: text[idx[0]:idx[1]]}
		},
	}
}

// Raw-First：被 MinConfidence 过滤的敏感候选不再产出 Finding，但 kept 原始 Value
// 与原始行上下文都不做挖空或掩码。
func TestD2ReviewFilteredSensitiveInsideKeptRaw(t *testing.T) {
	rKeep := simpleRule("t_keep", 10, false, `HEAD[0-9]{4}TAIL`, 90)
	rDrop := simpleRule("t_drop", 5, true, `1234`, 30)

	fs := scanRules(engine.Options{MinConfidence: 50}, []*rule.Rule{rKeep, rDrop}, "HEAD1234TAIL")
	f := findRuleOrDie(t, fs, "t_keep")
	if findRule(fs, "t_drop") != nil {
		t.Fatal("前置条件失败: t_drop 应被 MinConfidence 过滤出 Finding 列表")
	}
	if f.Value != "HEAD1234TAIL" {
		t.Errorf("kept Value 应为完整原始匹配文本: %q", f.Value)
	}
	for _, l := range f.Locations {
		if !strings.Contains(l.Context, "1234") {
			t.Errorf("Raw-First 上下文应原样保留重叠区间文本: %q", l.Context)
		}
	}
}

// Raw-First：被区间消歧丢弃的敏感候选不再产出 Finding，kept 值与上下文保持原始内容。
func TestD2ReviewDroppedSensitiveInsideKeptRaw(t *testing.T) {
	rKeep := simpleRule("t_keep", 10, false, `HEAD[0-9]{4}TAIL`, 90)
	rDrop := simpleRule("t_drop", 5, true, `1234`, 90)

	fs := scanRules(engine.Options{}, []*rule.Rule{rKeep, rDrop}, "HEAD1234TAIL")
	f := findRuleOrDie(t, fs, "t_keep")
	if findRule(fs, "t_drop") != nil {
		t.Fatal("前置条件失败: t_drop 应被区间消歧丢弃出 Finding 列表")
	}
	if f.Value != "HEAD1234TAIL" {
		t.Errorf("kept Value 应为完整原始匹配文本: %q", f.Value)
	}
	for _, l := range f.Locations {
		if !strings.Contains(l.Context, "1234") {
			t.Errorf("Raw-First 上下文应原样保留重叠区间文本: %q", l.Context)
		}
	}
}

// Raw-First（真实规则）：oss_url 覆盖路径中的 JWT 时 JWT 不再单独产出 Finding（消歧不变），
// 但 oss_url 的 Value 与上下文保留包含完整 JWT 的原始 URL。
func TestD2ReviewDroppedJWTInsideOSSURL(t *testing.T) {
	const tok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	text := "https://mybucket.s3.amazonaws.com/" + tok

	fs := scanRules(engine.Options{}, rule.All(), text)
	oss := findRule(fs, "oss_url")
	if oss == nil {
		t.Fatal("前置条件失败: oss_url 应被检出")
	}
	if findRule(fs, "jwt") != nil {
		t.Fatal("前置条件失败: 路径中的 jwt 仍应被 oss_url 区间消歧丢弃")
	}
	if oss.Value != text {
		t.Errorf("oss_url Value 应包含完整原始 URL（含 JWT 路径）: %q", oss.Value)
	}
	for _, l := range oss.Locations {
		if !strings.Contains(l.Context, "eyJhbGci") {
			t.Errorf("Raw-First 上下文应保留原始 JWT 内容: %q", l.Context)
		}
	}
}

// Raw-First：被消歧丢弃的非敏感候选不再单独产出 Finding，kept 原样展示。
func TestD2ReviewDroppedNonSensitiveSubsumedVisible(t *testing.T) {
	rKeep := simpleRule("t_keep", 10, false, `HEAD[0-9]{4}TAIL`, 90)
	rDrop := simpleRule("t_drop", 5, false, `1234`, 90)

	fs := scanRules(engine.Options{}, []*rule.Rule{rKeep, rDrop}, "HEAD1234TAIL")
	f := findRuleOrDie(t, fs, "t_keep")
	if findRule(fs, "t_drop") != nil {
		t.Fatal("前置条件失败: t_drop 应被区间消歧丢弃")
	}
	if f.Value != "HEAD1234TAIL" {
		t.Errorf("kept Value 应为原始匹配文本，期望 HEAD1234TAIL，实际 %q", f.Value)
	}
}

// Raw-First：不需要任何明文开关，默认即可在原始上下文中看到完整原文。
func TestD2ReviewRawFirstDefaultContextIsComplete(t *testing.T) {
	rKeep := simpleRule("t_keep", 10, false, `HEAD[0-9]{4}TAIL`, 90)
	rDrop := simpleRule("t_drop", 5, true, `1234`, 30)

	fs := scanRules(engine.Options{MinConfidence: 50}, []*rule.Rule{rKeep, rDrop}, "HEAD1234TAIL")
	f := findRuleOrDie(t, fs, "t_keep")
	if f.Value != "HEAD1234TAIL" {
		t.Errorf("默认 Value 应为原始值: %q", f.Value)
	}
	for _, l := range f.Locations {
		if !strings.Contains(l.Context, "1234") {
			t.Errorf("默认原始视图上下文应包含完整原文: %q", l.Context)
		}
	}
}

// Raw-First：Value 直接取原始匹配字节区间（不受 Preview 改写或重叠挖空影响）。
func TestD2ReviewPreviewNotUsedWhenOverlap(t *testing.T) {
	rKeep := &rule.Rule{
		ID: "t_keep", Name: "t_keep", Tier: rule.TierA, Priority: 10,
		Pattern: mustCompile(`HEAD[0-9]{4}TAIL`),
		Validate: func(text string, idx []int) *rule.Match {
			return &rule.Match{
				Start: idx[0], End: idx[1], Confidence: 90,
				Normalized: text[idx[0]:idx[1]],
				Preview:    "SUMMARY_ONLY",
			}
		},
	}
	rDrop := simpleRule("t_drop", 5, true, `1234`, 30)

	fs := scanRules(engine.Options{MinConfidence: 50}, []*rule.Rule{rKeep, rDrop}, "HEAD1234TAIL")
	f := findRuleOrDie(t, fs, "t_keep")
	if f.Value != "HEAD1234TAIL" {
		t.Errorf("Value 应为原始匹配区间文本: %q", f.Value)
	}
	for _, l := range f.Locations {
		if !strings.Contains(l.Context, "1234") {
			t.Errorf("上下文应保留原始文本: %q", l.Context)
		}
	}
}

// Raw-First：被过滤的大区间不再把保留行的上下文切成星号片段；上下文保留完整原始行，
// 同规则多个有效命中按指纹聚合去重（Count=2）不变。
func TestD2ReviewNoFragmentLeakInSplitMasking(t *testing.T) {
	rDrop := simpleRule("t_drop", 5, true, `ZZZZZZ[0-9]{4}YYYYYY[0-9]{4}WWWWWW`, 30)
	rKeep := simpleRule("t_keep", 10, false, `[0-9]{4}`, 90)

	text := "ZZZZZZ1234YYYYYY5678WWWWWW"
	fs := scanRules(engine.Options{MinConfidence: 50}, []*rule.Rule{rKeep, rDrop}, text)
	f := findRuleOrDie(t, fs, "t_keep")
	if findRule(fs, "t_drop") != nil {
		t.Fatal("前置条件失败: t_drop 应被过滤出 Finding 列表")
	}
	ctx := contextOf(f)
	if !strings.Contains(ctx, "ZZZZZZ1234YYYYYY5678WWWWWW") {
		t.Errorf("Raw-First 上下文应为完整未切割的原始行: %q", ctx)
	}
	// 1234 与 5678 规范化值不同，各自聚合为独立 Finding（Count=1）。
	keep2 := findRuleOrDie(t, fs, "t_keep")
	if f.Value != "1234" || f.Count != 1 {
		t.Errorf("kept 原始值与计数应保持不变（首个 Value=1234、Count=1），实际 Value=%q Count=%d", f.Value, f.Count)
	}
	if keep2 == nil || f.RuleID != "t_keep" {
		t.Errorf("kept Finding 关联关系异常: %+v", f)
	}
	seenVals := map[string]bool{}
	for _, item := range fs {
		if item.RuleID == "t_keep" {
			seenVals[item.Value] = true
		}
	}
	if !seenVals["1234"] || !seenVals["5678"] || len(seenVals) != 2 {
		t.Errorf("两个独立规范化值应各自聚合去重（1234 与 5678）: %v", seenVals)
	}
}
