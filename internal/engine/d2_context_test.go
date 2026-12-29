package engine_test

import (
	"regexp"
	"strings"
	"testing"

	"cormorant/internal/engine"
	"cormorant/internal/rule"
)

// scanWith 用指定选项扫描文本（控制过滤开关，验证 Raw-First 下过滤只影响 Finding 结果集，
// 不再对 Evidence Context 中的原文做掩码或挖空）。
func scanWith(opt engine.Options, text string) []*engine.Finding {
	if opt.ContextWidth == 0 {
		opt.ContextWidth = 110
	}
	eng := newTestEngine(rule.All(), opt)
	col := newTestCollector(opt)
	eng.ScanText(col, "test", text)
	return col.Findings()
}

// contextOf 拼接一个 Finding 全部位置的上下文片段。
func contextOf(f *engine.Finding) string {
	var b strings.Builder
	for _, l := range f.Locations {
		b.WriteString(l.Context)
		b.WriteString("\n")
	}
	return b.String()
}

// Raw-First：被 MinConfidence 过滤掉的堆栈候选不再作为 Finding 产出，
// 但其所在行上下文完整保留原始文本，不做掩码。
func TestD2AuditReproFilteredStackNotInContext(t *testing.T) {
	text := "at com.foo.Bar.main(Bar.java:12) phone 13912345678\n"
	fs := scanWith(engine.Options{MinConfidence: 60}, text)
	f := findRule(fs, "cn_mobile")
	if f == nil {
		t.Fatal("手机号应被检出")
	}
	if findRule(fs, "stack_trace") != nil {
		t.Fatal("低置信堆栈仍应被 MinConfidence 从 Finding 结果集中过滤")
	}
	if f.Value != "13912345678" {
		t.Fatalf("Finding.Value 应为原始手机号: %q", f.Value)
	}
	ctx := contextOf(f)
	if !strings.Contains(ctx, "com.foo.Bar.main") {
		t.Fatalf("Raw-First 上下文应保留完整原始行（含堆栈文本）: %q", ctx)
	}
	if !strings.Contains(ctx, "13912345678") {
		t.Fatalf("Raw-First 上下文应保留原始手机号: %q", ctx)
	}
}

// Raw-First：被 MinConfidence 过滤的敏感候选不作为 Finding 输出，
// 但在保留 Finding 的原始上下文中原样可见（不挖空、不掩码）。
func TestD2FilteredSensitiveNotInContext(t *testing.T) {
	text := `password = "S3cr3t!Passw0rd" contact admin@corp-mail.cn`
	all := scanWith(engine.Options{}, text)
	cred := findRule(all, "hardcoded_cred")
	mail := findRule(all, "email")
	if cred == nil || mail == nil {
		t.Fatalf("前置条件失败: cred=%v mail=%v", cred, mail)
	}
	if mail.Confidence <= cred.Confidence {
		t.Fatalf("前置条件失败: email 置信度 %d 应高于凭据 %d", mail.Confidence, cred.Confidence)
	}

	fs := scanWith(engine.Options{MinConfidence: cred.Confidence + 1}, text)
	if findRule(fs, "hardcoded_cred") != nil {
		t.Fatal("凭据仍应被 MinConfidence 过滤出 Finding 列表")
	}
	f := findRule(fs, "email")
	if f == nil {
		t.Fatal("邮箱应被检出")
	}
	if f.Value != "admin@corp-mail.cn" {
		t.Errorf("邮箱 Finding.Value 应为原始值: %q", f.Value)
	}
	ctx := contextOf(f)
	if !strings.Contains(ctx, "S3cr3t!Passw0rd") {
		t.Fatalf("Raw-First 上下文应保留完整原始凭据文本: %q", ctx)
	}
}

// Raw-First：HideTentative 过滤多行堆栈 Finding，但手机号上下文保留完整原始行。
func TestD2HideTentativeStackNotInContext(t *testing.T) {
	text := "java.lang.NullPointerException: null\n" +
		"\tat com.demo.service.UserService.find(UserService.java:42) phone 13800138000\n" +
		"\tat com.demo.api.UserController.get(UserController.java:18)\n"
	fs := scanWith(engine.Options{HideTentative: true}, text)
	f := findRule(fs, "cn_mobile")
	if f == nil {
		t.Fatal("手机号应被检出")
	}
	if findRule(fs, "stack_trace") != nil {
		t.Fatal("HideTentative 仍应过滤 tentative 堆栈 Finding")
	}
	ctx := contextOf(f)
	if !strings.Contains(ctx, "UserService.find") {
		t.Fatalf("Raw-First 上下文应保留原始行堆栈文本: %q", ctx)
	}
	if !strings.Contains(ctx, "13800138000") {
		t.Fatalf("Raw-First 上下文应保留原始手机号: %q", ctx)
	}
}

// Raw-First：区间消歧仍丢弃低优先级候选（Finding 数量与归属不变），
// 但保留候选的 Value 为自身原始匹配区间、Context 为完整原始行。
func TestD2OverlapDroppedTailMaskedInContext(t *testing.T) {
	rA := &rule.Rule{
		ID: "t_keep", Name: "保留", Tier: rule.TierA, Priority: 10,
		Pattern: regexp.MustCompile(`BEGIN[0-9]+`),
		Validate: func(text string, idx []int) *rule.Match {
			return &rule.Match{Start: idx[0], End: idx[1], Confidence: 90, Normalized: text[idx[0]:idx[1]]}
		},
	}
	rB := &rule.Rule{
		ID: "t_drop", Name: "落选", Tier: rule.TierA, Priority: 5, Sensitive: true,
		Pattern: regexp.MustCompile(`[0-9]+END[A-Z]{4}`),
		Validate: func(text string, idx []int) *rule.Match {
			return &rule.Match{Start: idx[0], End: idx[1], Confidence: 90, Normalized: text[idx[0]:idx[1]]}
		},
	}

	text := "BEGIN123ENDABCD"
	opt := engine.Options{ContextWidth: 110}
	eng := newTestEngine([]*rule.Rule{rA, rB}, opt)
	col := newTestCollector(opt)
	eng.ScanText(col, "test", text)
	fs := col.Findings()

	if findRule(fs, "t_keep") == nil {
		t.Fatal("高优先级候选应保留")
	}
	if findRule(fs, "t_drop") != nil {
		t.Fatal("重叠的低优先级候选仍应被区间消歧丢弃")
	}
	keep := findRule(fs, "t_keep")
	if keep.Value != "BEGIN123" {
		t.Errorf("保留候选 Value 应为其原始匹配区间 BEGIN123: %q", keep.Value)
	}
	ctx := contextOf(keep)
	if !strings.Contains(ctx, "BEGIN123ENDABCD") {
		t.Fatalf("Raw-First 上下文应保留完整原始行: %q", ctx)
	}
}
