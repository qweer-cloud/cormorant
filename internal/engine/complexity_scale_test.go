package engine_test

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"cormorant/internal/engine"
	"cormorant/internal/rule"
)

// timeMin 运行 fn 多次取最小耗时，降低调度噪声对规模趋势判断的影响。
func timeMin(runs int, fn func()) time.Duration {
	var best time.Duration
	for i := 0; i < runs; i++ {
		start := time.Now()
		fn()
		if d := time.Since(start); i == 0 || d < best {
			best = d
		}
	}
	return best
}

func ruleByID(id string) *rule.Rule {
	for _, r := range rule.All() {
		if r.ID == id {
			return r
		}
	}
	return nil
}

// linearLimit 8× 输入规模的时间上界：线性算法约 8×，O(n²) 为 64×。
// 阈值取 20× + 固定余量，兼顾计时噪声同时能捕获平方级退化。
func linearLimit(small time.Duration, floor time.Duration) time.Duration {
	return 20*small + floor
}

func scanTextRules(t *testing.T, rules []*rule.Rule, text string) []*engine.Finding {
	t.Helper()
	opt := withFP(engine.Options{})
	eng := engine.New(rules, opt)
	col := engine.NewCollector(opt)
	eng.ScanChunk(col, "<scale>", "", text)
	if err := col.Err(); err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	return col.Findings()
}

// TestScaleLongStackTraceLinear 超长 stack trace（大量连续帧）扫描耗时随规模线性增长，
// 验证 extendStackLines / validateStackAll 不再 O(n²)。
func TestScaleLongStackTraceLinear(t *testing.T) {
	stackRule := ruleByID("stack_trace")
	if stackRule == nil {
		t.Fatal("缺少 stack_trace 规则")
	}
	build := func(frames int) string {
		var b strings.Builder
		b.WriteString("java.lang.RuntimeException: boom\n")
		for i := 0; i < frames; i++ {
			b.WriteString("\tat com.example.service.Handler.handle(Handler.java:123)\n")
		}
		return strings.TrimRight(b.String(), "\n")
	}
	const smallN = 1000
	const largeN = 8000 // 8×
	smallText := build(smallN)
	largeText := build(largeN)

	var smallFS, largeFS []*engine.Finding
	small := timeMin(3, func() { smallFS = scanTextRules(t, []*rule.Rule{stackRule}, smallText) })
	large := timeMin(3, func() { largeFS = scanTextRules(t, []*rule.Rule{stackRule}, largeText) })
	if len(smallFS) != 1 || len(largeFS) != 1 {
		t.Fatalf("findings 数量异常: small=%d large=%d", len(smallFS), len(largeFS))
	}
	// 语义保持：首个异常命中合并整个连续帧块，行数 = 1 + frames。
	if largeFS[0].Meta["lines"] == "" || largeFS[0].Meta["lines"] != itoa(largeN+1) {
		t.Fatalf("堆栈合并行数异常: %+v", largeFS[0].Meta)
	}
	if largeFS[0].Count != 1 || len(largeFS[0].Locations) != 1 {
		t.Fatalf("聚合语义异常: count=%d locs=%d", largeFS[0].Count, len(largeFS[0].Locations))
	}
	if limit := linearLimit(small, 200*time.Millisecond); large > limit {
		t.Fatalf("连续帧扫描非线性退化: 1k=%v 8k=%v 上界=%v", small, large, limit)
	}
	t.Logf("长 stack trace: 1k=%v 8k=%v", small, large)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// TestScaleCrossFullTextCandidatesLinear 跨全文长候选 + 大量短候选（每个短命中都需要
// 查询重叠候选）随规模线性增长，验证 candIndex.overlapping 增广 treap 不再 O(n²)。
func TestScaleCrossFullTextCandidatesLinear(t *testing.T) {
	longRule := &rule.Rule{
		ID: "test_long_span", Name: "跨全文候选", Tier: rule.TierB, Priority: 1,
		Pattern: regexp.MustCompile(`(?s)\A.*\z`),
		Validate: func(text string, idx []int) *rule.Match {
			if len(text) == 0 {
				return nil
			}
			return &rule.Match{Start: 0, End: len(text), Normalized: "whole", Confidence: 70}
		},
	}
	shortRule := &rule.Rule{
		ID: "test_short_span", Name: "短候选", Tier: rule.TierB, Priority: 100,
		Pattern: regexp.MustCompile(`1[3-9][0-9]{9}`),
		Validate: func(text string, idx []int) *rule.Match {
			return &rule.Match{Start: idx[0], End: idx[1], Normalized: text[idx[0]:idx[1]], Confidence: 90}
		},
	}
	rules := []*rule.Rule{longRule, shortRule}
	build := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "%d ", 13800000000+i)
		}
		return b.String()
	}
	const smallN = 500
	const largeN = 4000 // 8×
	smallText := build(smallN)
	largeText := build(largeN)

	var smallFS, largeFS []*engine.Finding
	small := timeMin(3, func() { smallFS = scanTextRules(t, rules, smallText) })
	large := timeMin(3, func() { largeFS = scanTextRules(t, rules, largeText) })
	if len(smallFS) != smallN || len(largeFS) != largeN {
		t.Fatalf("短命中 finding 数量异常: small=%d large=%d", len(smallFS), len(largeFS))
	}
	for _, f := range largeFS {
		if f.RuleID != "test_short_span" {
			t.Fatalf("高优先级短候选应保留，实际 %s", f.RuleID)
		}
	}
	if limit := linearLimit(small, 200*time.Millisecond); large > limit {
		t.Fatalf("跨全文候选查询非线性退化: 500=%v 4k=%v 上界=%v", small, large, limit)
	}
	t.Logf("跨全文候选: 500=%v 4k=%v", small, large)
}

// TestScaleNestedCandidatesLinear 嵌套候选（DSN 包含内网 IP）规模增长线性，
// 并保持优先级/重叠消歧/Finding 数量与顺序语义。
func TestScaleNestedCandidatesLinear(t *testing.T) {
	dsn := ruleByID("db_dsn")
	ip := ruleByID("private_ip")
	if dsn == nil || ip == nil {
		t.Fatal("缺少 db_dsn/private_ip 规则")
	}
	rules := []*rule.Rule{dsn, ip}
	build := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "jdbc:mysql://10.0.%d.%d:3306/app%d ", i/250, i%250+1, i)
		}
		return b.String()
	}
	const smallN = 300
	const largeN = 2400 // 8×
	smallText := build(smallN)
	largeText := build(largeN)

	var smallFS, largeFS []*engine.Finding
	small := timeMin(3, func() { smallFS = scanTextRules(t, rules, smallText) })
	large := timeMin(3, func() { largeFS = scanTextRules(t, rules, largeText) })
	if len(smallFS) != smallN || len(largeFS) != largeN {
		t.Fatalf("DSN 命中数量异常: small=%d large=%d", len(smallFS), len(largeFS))
	}
	for _, f := range largeFS {
		if f.RuleID != "db_dsn" {
			t.Fatalf("嵌套内网 IP 应被高优先级 DSN 消歧，实际 %s", f.RuleID)
		}
	}
	if limit := linearLimit(small, 200*time.Millisecond); large > limit {
		t.Fatalf("嵌套候选扫描非线性退化: 300=%v 2.4k=%v 上界=%v", small, large, limit)
	}
	t.Logf("嵌套候选: 300=%v 2.4k=%v", small, large)
}

// TestScaleManyHitsLinear 大量命中样本随规模线性增长（与已有 10 万命中绝对阈值互补，
// 这里验证 2×/4×/8× 增长趋势）。
func TestScaleManyHitsLinear(t *testing.T) {
	build := func(n int) string { return strings.Repeat("10.0.0.1 ", n) }
	const smallN = 10000
	const largeN = 80000 // 8×
	smallText := build(smallN)
	largeText := build(largeN)

	var smallFS, largeFS []*engine.Finding
	small := timeMin(2, func() { smallFS = scanTextRules(t, rule.All(), smallText) })
	large := timeMin(2, func() { largeFS = scanTextRules(t, rule.All(), largeText) })
	if len(smallFS) == 0 || len(largeFS) == 0 {
		t.Fatal("应命中内网 IP")
	}
	if limit := linearLimit(small, 500*time.Millisecond); large > limit {
		t.Fatalf("大量命中扫描非线性退化: 10k=%v 80k=%v 上界=%v", small, large, limit)
	}
	t.Logf("大量命中: 10k=%v 80k=%v", small, large)
}

// TestScaleLargeJSLinear 大 JS 文件（顶层语句很多）扫描耗时随规模线性增长。
// 回归：namedChildren 曾对每个子节点调用 NamedChild(i)，该 API 每次从头扫描，
// program 子节点多时 O(n²)，1MB 级 bundle 要几十秒。
func TestScaleLargeJSLinear(t *testing.T) {
	build := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "fetch('/api/user/list%d?page=%d',{method:'POST'});var x%d=1;\n", i%50, i, i)
		}
		return b.String()
	}
	scan := func(text string) []*engine.Finding {
		opt := withFP(engine.Options{})
		eng := engine.New(rule.All(), opt)
		col := engine.NewCollector(opt)
		eng.ScanChunk(col, "file", "big.js", text)
		return col.Findings()
	}
	smallText, largeText := build(500), build(4000) // 8×
	var smallFS, largeFS []*engine.Finding
	small := timeMin(2, func() { smallFS = scan(smallText) })
	large := timeMin(2, func() { largeFS = scan(largeText) })
	if len(smallFS) != 500 || len(largeFS) != 4000 {
		t.Fatalf("端点数不对: 500 语句=%d 4000 语句=%d", len(smallFS), len(largeFS))
	}
	if limit := linearLimit(small, 2*time.Second); large > limit {
		t.Fatalf("大 JS 扫描非线性退化: 500 语句=%v 4000 语句=%v 上界=%v", small, large, limit)
	}
	t.Logf("大 JS: 500 语句=%v 4000 语句=%v", small, large)
}
