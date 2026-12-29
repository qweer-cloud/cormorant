package engine_test

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"cormorant/internal/engine"
	"cormorant/internal/rule"
)

func subMatchRule(id string, prio int, re *regexp.Regexp, groupIdx int) *rule.Rule {
	return &rule.Rule{
		ID: id, Name: id, Tier: rule.TierB, Priority: prio, Pattern: re,
		Validate: func(text string, idx []int) *rule.Match {
			s, e := idx[groupIdx*2], idx[groupIdx*2+1]
			if s < 0 || e <= s {
				return nil
			}
			return &rule.Match{Start: s, End: e, Confidence: 90}
		},
	}
}

func TestCoreEnginePriorityOverlapAndTouching(t *testing.T) {
	// 1. 重叠时高优先级整段胜出（产品设计契约），且胜者 Value/位置均来自胜者 Match 子区间而非低优先级候选或 idx[0]。
	// 精确子区间控制：low Validate 返回 [0,8)，high Validate 返回 [5,11)。
	r1 := &rule.Rule{
		ID: "r_low", Name: "r_low", Tier: rule.TierB, Priority: 10, Pattern: regexp.MustCompile(`aaaaaa`),
		Validate: func(text string, idx []int) *rule.Match {
			return &rule.Match{Start: idx[0], End: idx[0] + 8, Confidence: 80}
		},
	}
	r2 := &rule.Rule{
		ID: "r_high", Name: "r_high", Tier: rule.TierB, Priority: 99, Pattern: regexp.MustCompile(`bbbbb`),
		Validate: func(text string, idx []int) *rule.Match {
			return &rule.Match{Start: idx[0] - 1, End: idx[1], Confidence: 95}
		},
	}
	text := "aaaaaa" + "bbbbb" // 全串长 11：low Match=[0,8)，high regex [6,11) 但 Validate=[5,11)
	opt := engine.Options{}
	eng := newTestEngine([]*rule.Rule{r1, r2}, opt)
	col := newTestCollector(opt)
	base := int64(1000)
	eng.ScanChunkMeta(col, "mem.txt", "", text, engine.ChunkMeta{ByteBase: &base})
	if col.Err() != nil {
		t.Fatal(col.Err())
	}
	fs := col.Findings()
	if len(fs) != 1 || fs[0].RuleID != "r_high" {
		t.Fatalf("重叠时高优先级未胜出: %+v", fs)
	}
	f := fs[0]
	if f.Value != text[5:11] {
		t.Fatalf("胜者 Value 未取自胜者 Match 区间: got %q want %q", f.Value, text[5:11])
	}
	loc := f.Locations[0]
	if loc.ByteOffset == nil || *loc.ByteOffset != base+5 {
		t.Fatalf("ByteOffset 未按 Match.Start 计算: %+v", loc.ByteOffset)
	}
	if loc.Line != 1 || loc.Column != 6 {
		t.Fatalf("Line/Column 未按 Match.Start 计算: line=%d col=%d", loc.Line, loc.Column)
	}

	// 2. 半开区间相接（a.End == b.Start）不算重叠，双方均保留；同规则不相交命中互不消歧。
	rA := &rule.Rule{
		ID: "touchA", Name: "touchA", Tier: rule.TierB, Priority: 50, Pattern: regexp.MustCompile(`aaaa`),
		Validate: func(text string, idx []int) *rule.Match {
			return &rule.Match{Start: idx[0], End: idx[1], Confidence: 90}
		},
	}
	rB := &rule.Rule{
		ID: "touchB", Name: "touchB", Tier: rule.TierB, Priority: 50, Pattern: regexp.MustCompile(`bbbb`),
		Validate: func(text string, idx []int) *rule.Match {
			return &rule.Match{Start: idx[0], End: idx[1], Confidence: 90}
		},
	}
	eng2 := newTestEngine([]*rule.Rule{rA, rB}, opt)
	col2 := newTestCollector(opt)
	eng2.ScanChunkMeta(col2, "touch.txt", "", "aaaabbbb aaaa", engine.ChunkMeta{ByteBase: &base})
	fa := findRule(col2.Findings(), "touchA")
	fb := findRule(col2.Findings(), "touchB")
	if fa == nil || fb == nil || fa.Count != 2 || fb.Count != 1 {
		t.Fatalf("相接区间或同规则重复命中被误消歧: fa=%+v fb=%+v", fa, fb)
	}
	for _, loc := range fa.Locations {
		if loc.Column != 1 && loc.Column != 10 {
			t.Fatalf("touchA 位置列号错误: %d", loc.Column)
		}
	}
	if fb.Locations[0].Column != 5 {
		t.Fatalf("touchB 列号错误: %d", fb.Locations[0].Column)
	}
}

func TestCoreEnginePositionUTF8CRLFAndByteBase(t *testing.T) {
	r := subMatchRule("val_only", 10, regexp.MustCompile(`key="([^"]+)"`), 1)
	text := "前缀🌟一\r\n第二行中文 prefix: key=\"S3cr3t值\" 结尾\r\n第三行 key=\"Tok2\""
	opt := engine.Options{}
	eng := newTestEngine([]*rule.Rule{r}, opt)
	col := newTestCollector(opt)
	base := int64(4096)
	eng.ScanChunkMeta(col, "u.txt", "", text, engine.ChunkMeta{ByteBase: &base})
	if col.Err() != nil {
		t.Fatal(col.Err())
	}
	fs := col.Findings()
	if len(fs) != 2 {
		t.Fatalf("期望 2 个不同值 Finding，实际 %d", len(fs))
	}
	for _, f := range fs {
		if strings.Contains(f.Value, "key=") {
			t.Fatalf("Value 包含了完整正则匹配而非子组: %q", f.Value)
		}
		loc := f.Locations[0]
		if loc.ByteOffset == nil {
			t.Fatal("ByteOffset 为空")
		}
		rel := int(*loc.ByteOffset - base)
		if rel < 0 || rel+len(f.Value) > len(text) || text[rel:rel+len(f.Value)] != f.Value {
			t.Fatalf("ByteOffset 切片与 Value 不一致: off=%d val=%q", *loc.ByteOffset, f.Value)
		}
		wantLine := strings.Count(text[:rel], "\n") + 1
		if loc.Line != wantLine {
			t.Fatalf("Line=%d want %d", loc.Line, wantLine)
		}
		lastNL := strings.LastIndex(text[:rel], "\n")
		wantCol := utf8.RuneCountInString(text[lastNL+1:rel]) + 1
		if loc.Column != wantCol {
			t.Fatalf("Column=%d want rune列 %d", loc.Column, wantCol)
		}
	}

	// ByteBase 为 nil 时 ByteOffset 不伪造。
	colNil := newTestCollector(opt)
	eng.ScanText(colNil, "plain", "key=\"S3cr3t值\"")
	for _, f := range colNil.Findings() {
		if f.Locations[0].ByteOffset != nil {
			t.Fatal("ByteBase 为 nil 时不应产生 ByteOffset")
		}
	}
}

func TestCoreEngineZeroWidthAndCountLimit(t *testing.T) {
	// 零宽正则匹配：不死循环且不产生空 Value 结果。
	zeroR := &rule.Rule{
		ID: "zero", Name: "zero", Tier: rule.TierC, Priority: 1, Pattern: regexp.MustCompile(`x*`),
		Validate: func(text string, idx []int) *rule.Match {
			return &rule.Match{Start: idx[0], End: idx[1], Confidence: 50}
		},
	}
	opt := engine.Options{}
	colZ := newTestCollector(opt)
	newTestEngine([]*rule.Rule{zeroR}, opt).ScanText(colZ, "zero", "zzzz")
	if colZ.Err() != nil || len(colZ.Findings()) != 0 {
		t.Fatalf("零宽匹配处理异常: err=%v findings=%d", colZ.Err(), len(colZ.Findings()))
	}

	// 25 个同值命中：Count 保持真实总数 25，Locations 截断 20，LocationsTruncated=true。
	r := subMatchRule("cnt", 10, regexp.MustCompile(`secret_[a-z]+`), 0)
	var sb strings.Builder
	for i := 0; i < 25; i++ {
		fmt.Fprintf(&sb, "第 %d 行 secret_same 额外文本填充\n", i)
	}
	col := newTestCollector(opt)
	newTestEngine([]*rule.Rule{r}, opt).ScanText(col, "c.txt", sb.String())
	f := findRule(col.Findings(), "cnt")
	if f == nil || f.Count != 25 || len(f.Locations) != 20 || !f.LocationsTruncated {
		t.Fatalf("Count/Locations 截断契约不符: %+v", f)
	}
	if col.EffectiveHits != 25 {
		t.Fatalf("EffectiveHits=%d want 25", col.EffectiveHits)
	}
	// 位置列表不重复（25 个不同位置不应塌缩成同一个位置）。
	seen := map[int]bool{}
	for _, loc := range f.Locations {
		if seen[loc.Line] {
			t.Fatalf("出现重复行位置: %d", loc.Line)
		}
		seen[loc.Line] = true
	}
}

func TestCoreEngineAdjacentAndNonOverlapContract(t *testing.T) {
	// 相邻普通分隔符凭据不丢第二个；非重叠 FindAll 与 Priority 消歧按契约工作。
	opt := engine.Options{}
	col := newTestCollector(opt)
	text := `{"password":"abcdefgh","token":"12345678"}; api_key="abcdefgh"; password="zzzzyyyy"`
	newTestEngine(rule.All(), opt).ScanText(col, "adj.txt", text)
	credCount := 0
	for _, f := range col.Findings() {
		if f.RuleID == "hardcoded_cred" {
			credCount += f.Count
		}
	}
	if credCount != 4 {
		t.Fatalf("相邻多凭据应命中 4 次，实际 %d: %+v", credCount, col.Findings())
	}
}

func TestCoreEngineCollectsJSWarnings(t *testing.T) {
	var jsRule *rule.Rule
	for _, r := range rule.All() {
		if r.ID == "js_api_endpoint" {
			jsRule = r
			break
		}
	}
	if jsRule == nil {
		t.Fatal("缺少 js_api_endpoint 规则")
	}
	eng := newTestEngine([]*rule.Rule{jsRule}, engine.Options{})
	col := newTestCollector(engine.Options{})
	badJS := `function broken( { fetch("/api/js_warn_ok");`
	meta := engine.ChunkMeta{OriginPath: "app.js", MimeType: "application/javascript"}
	eng.ScanChunkMeta(col, "app.js", "", badJS, meta)
	// 再扫一次相同内容，验证 Warnings 去重。
	eng.ScanChunkMeta(col, "app.js", "", badJS, meta)
	if len(col.Warnings) == 0 {
		t.Fatal("engine 未收集到 jsanalyzer 的解析告警（Warnings 为空）")
	}
	seen := map[string]bool{}
	for _, w := range col.Warnings {
		if seen[w] {
			t.Fatalf("Collector.Warnings 出现重复告警: %q", w)
		}
		seen[w] = true
	}
	if findRule(col.Findings(), "js_api_endpoint") == nil {
		t.Logf("容错恢复端点（可空，取决于语法错误结构）未产出；warnings=%v", col.Warnings)
	}
}
