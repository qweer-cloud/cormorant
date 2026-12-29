package engine_test

import (
	"regexp"
	"testing"

	"cormorant/internal/engine"
	"cormorant/internal/rule"
)

// 批次 5：loose 命中置信封顶 59、Tentative、Loose 标记与 Meta 通道齐全；
// 原本高于封顶的（Windows 路径+关键词 68、堆栈+关键词 64）被封顶，
// 原本低于封顶的不被抬升。
func TestLooseFindingsCappedAndMarked(t *testing.T) {
	text := "内网主机 db.internal，路径 C:\\Users\\admin\\Desktop\\config.ini，日志目录 /var/log/app/error.log\n" +
		"error stack: java.lang.NullPointerException: null\n\tat com.demo.UserService.find(UserService.java:42)"
	fs := scanText(text)
	for _, id := range []string{"internal_domain", "server_path", "stack_trace"} {
		f := findRule(fs, id)
		if f == nil {
			t.Fatalf("%s 未命中: %+v", id, fs)
		}
		if !f.Loose || !f.Tentative {
			t.Errorf("%s 应 Loose+Tentative，实际 loose=%v tentative=%v", id, f.Loose, f.Tentative)
		}
		if f.Confidence > rule.LooseConfidenceCap {
			t.Errorf("%s 置信 %d 超过 loose 封顶 %d", id, f.Confidence, rule.LooseConfidenceCap)
		}
		if f.Meta["loose"] != "1" {
			t.Errorf("%s Meta[loose]=%q，期望 1（持久化通道）", id, f.Meta["loose"])
		}
	}
	// 非 loose 规则不受影响：手机号仍高置信、无 loose 标记。
	fs = scanText("联系电话 13800138000，内网 db.internal")
	if f := findRule(fs, "cn_mobile"); f == nil || f.Loose || f.Tentative || f.Confidence < 60 {
		t.Errorf("cn_mobile 不应被 loose 处理影响: %+v", f)
	}
	// HideTentative 一并隐藏 loose 线索。
	opt := engine.Options{HideTentative: true}
	eng := newTestEngine(rule.All(), opt)
	col := newTestCollector(opt)
	eng.ScanText(col, "test", text)
	for _, f := range col.Findings() {
		if f.Loose {
			t.Errorf("HideTentative 下不应出现 loose 线索 %s", f.RuleID)
		}
	}
}

// 封顶是取 min：loose 规则内部已降到更低的值保持原值，不叠加扣分、
// 不抬升；非 loose 的表达式 40 / 占位 32 逐条降级保持不变。
func TestLooseCapDoesNotStackWithExistingDowngrades(t *testing.T) {
	looseLow := &rule.Rule{
		ID: "loose_low", Name: "宽松低分", Tier: rule.TierC, Loose: true, Priority: 10,
		Pattern: regexp.MustCompile(`LOOSELOW[0-9]+`),
		Validate: func(text string, idx []int) *rule.Match {
			return &rule.Match{Start: idx[0], End: idx[1], Normalized: text[idx[0]:idx[1]], Confidence: 32,
				Meta: map[string]string{"placeholder": "1"}}
		},
	}
	eng := newTestEngine([]*rule.Rule{looseLow}, engine.Options{})
	col := newTestCollector(engine.Options{})
	eng.ScanText(col, "test", "x LOOSELOW123 y")
	fs := col.Findings()
	if len(fs) != 1 || fs[0].Confidence != 32 || !fs[0].Loose || !fs[0].Placeholder {
		t.Fatalf("loose+占位应保持 32 不叠加: %+v", fs)
	}

	// 表达式降至 40、占位降至 32（既有口径，批次 5 不得改变）。
	if f := findRule(scanText("token: someVariableName"), "hardcoded_cred"); f != nil && f.Confidence != 40 {
		t.Errorf("表达式凭据置信=%d，期望保持 40", f.Confidence)
	}
	if f := findRule(scanText(`password = "changeme123"`), "hardcoded_cred"); f == nil || f.Confidence != 32 || !f.Placeholder {
		t.Errorf("占位凭据应保持 32+placeholder: %+v", f)
	}
}
