package engine_test

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"cormorant/internal/engine"
	"cormorant/internal/rule"
)

// A-H3 样本矩阵：长串内层有效值以低置信（<=60）报出，独立真值保持原置信，
// 纯订单号（Luhn 不过且无内层校验通过段）不报，订单上下文抑制内层挖掘。
func TestHardenedInnerHitMatrix(t *testing.T) {
	cases := []struct {
		name     string
		text     string
		ruleID   string
		wantHit  bool
		maxConf  int // 0 表示不限制上限
		minConf  int
		wantNorm string
	}{
		{"19位串内含16位有效卡号", "记录 9994111111111111111 结束", "bankcard", true, 60, 1, "4111111111111111"},
		{"独立16位卡号保持原置信", "4111111111111111", "bankcard", true, 0, 58, "4111111111111111"},
		{"卡号上下文独立卡号高置信", "我的银行卡号：4111111111111111", "bankcard", true, 0, 90, "4111111111111111"},
		{"纯订单号Luhn不过不报", "2026122737783533740", "bankcard", false, 0, 0, ""},
		{"订单号上下文内层不挖", "订单号：9994111111111111111", "bankcard", false, 0, 0, ""},
		{"Luhn偶然通过的长订单号不高置信", "2026122759714398754", "bankcard", true, 60, 1, ""},
		{"身份证内层(数字前缀)", "99911010519491231002X", "cn_idcard", true, 60, 1, "11010519491231002X"},
		{"身份证独立保持98", "身份证 11010519491231002X", "cn_idcard", true, 0, 98, "11010519491231002X"},
		{"手机号内层(数字后缀)", "13800138000999", "cn_mobile", true, 60, 1, "13800138000"},
		{"手机号内层(86前缀无加号)", "8613800138000", "cn_mobile", true, 60, 1, "13800138000"},
		{"手机号独立保持90", "电话 13800138000", "cn_mobile", true, 0, 90, "13800138000"},
		{"订单号中段手机号不挖", "订单 2026138001380009999 号", "cn_mobile", false, 0, 0, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := scanText(tc.text)
			f := findRule(fs, tc.ruleID)
			if !tc.wantHit {
				if f != nil {
					t.Fatalf("不应命中 %s: value=%q conf=%d", tc.ruleID, f.Value, f.Confidence)
				}
				return
			}
			if f == nil {
				t.Fatalf("应命中 %s: text=%q findings=%+v", tc.ruleID, tc.text, fs)
			}
			if tc.maxConf > 0 && f.Confidence > tc.maxConf {
				t.Errorf("内层命中置信 %d 超过上限 %d", f.Confidence, tc.maxConf)
			}
			if f.Confidence < tc.minConf {
				t.Errorf("置信 %d 低于预期 %d", f.Confidence, tc.minConf)
			}
			if tc.wantNorm != "" && f.Normalized != tc.wantNorm {
				t.Errorf("Normalized=%q want %q (value=%q)", f.Normalized, tc.wantNorm, f.Value)
			}
		})
	}
}

// 相邻凭据赋值不吞（既有 ValidateAll 回溯的回归锚点）。
func TestHardenedAdjacentCredAssignments(t *testing.T) {
	fs := scanText(`password="S3cr3t!Passw0rd"token="xK9mQ2wZ8pL4vN7rT5"`)
	total := 0
	for _, f := range fs {
		if f.RuleID == "hardcoded_cred" {
			total += f.Count
		}
	}
	if total != 2 {
		t.Fatalf("相邻凭据赋值应命中 2 条，实际 %d findings=%+v", total, fs)
	}
}

// 通用路径回溯：被拒候选 span 内继续搜索（非数字规则同样生效），且有界。
func TestHardenedGenericBacktrack(t *testing.T) {
	r := &rule.Rule{
		ID: "synthetic_code", Name: "合成", Tier: rule.TierB, Priority: 10,
		Pattern: regexp.MustCompile(`[0-9]{4,8}`),
		Validate: func(text string, idx []int) *rule.Match {
			v := text[idx[0]:idx[1]]
			if len(v) != 4 || !strings.HasPrefix(v, "42") {
				return nil
			}
			return &rule.Match{Start: idx[0], End: idx[1], Normalized: v, Confidence: 80}
		},
	}
	opt := engine.Options{}
	eng := newTestEngine([]*rule.Rule{r}, opt)
	col := newTestCollector(opt)
	eng.ScanText(col, "t", "code 99994242 end")
	fs := col.Findings()
	if len(fs) != 1 || fs[0].Value != "4242" {
		t.Fatalf("被拒长候选内层 4242 应命中，实际 %+v", fs)
	}
}

// 大输入耗时有界：长数字串与大文本扫描不得 O(n^2) 爆炸。
func TestHardenedLargeInputBounded(t *testing.T) {
	limit := 20 * time.Second
	if raceBuild {
		limit = 180 * time.Second
	}
	text := strings.Repeat("9994111111111111111 ", 20000) // ~420KB 长数字串
	start := time.Now()
	fs := scanText(text)
	el := time.Since(start)
	t.Logf("420KB 长数字串扫描耗时 %v findings=%d", el, len(fs))
	if el > limit {
		t.Fatalf("长数字串扫描耗时过长: %v", el)
	}
	if f := findRule(fs, "bankcard"); f == nil {
		t.Fatal("长数字串中内层卡号应命中")
	}
	big := strings.Repeat("普通日志行 order status ok 1234567890 abcdef\n", 30000) // ~1.4MB
	start = time.Now()
	scanText(big)
	el = time.Since(start)
	t.Logf("1.4MB 大文本扫描耗时 %v", el)
	if el > limit {
		t.Fatalf("大文本扫描耗时过长: %v", el)
	}
	// 单个超长数字串（无分隔）不得二次方。
	huge := strings.Repeat("9", 200000)
	start = time.Now()
	scanText(huge)
	el = time.Since(start)
	t.Logf("20万位连续数字串扫描耗时 %v", el)
	if el > limit {
		t.Fatalf("连续数字串扫描耗时过长: %v", el)
	}
}

// A-M11: Pattern 非 nil 但 Validate/ValidateAll 均 nil 的规则不得 panic。
func TestHardenedNilValidateNoPanic(t *testing.T) {
	r := &rule.Rule{ID: "broken", Name: "坏规则", Tier: rule.TierB, Pattern: regexp.MustCompile(`secret\d+`)}
	opt := engine.Options{}
	eng := newTestEngine([]*rule.Rule{r}, opt)
	col := newTestCollector(opt)
	eng.ScanText(col, "t", "secret123")
	if col.Err() != nil {
		t.Fatalf("坏规则应被跳过而非使扫描失败: %v", col.Err())
	}
	if len(col.Findings()) != 0 {
		t.Fatalf("坏规则不应产生命中: %+v", col.Findings())
	}
	if len(col.Warnings) == 0 {
		t.Error("坏规则被跳过应有可见告警")
	}
}

// A-M11: Options 双通道合并——只给 Engine 或只给 Collector 传都应生效。
func TestHardenedOptionsMerge(t *testing.T) {
	// Fingerprint 只在 Engine、MinConfidence 只在 Collector。
	engOpt := engine.Options{Fingerprint: testFP.Compute}
	colOpt := engine.Options{MinConfidence: 95}
	eng := engine.New(rule.All(), engOpt)
	col := engine.NewCollector(colOpt)
	eng.ScanText(col, "t", "电话 13800138000")
	if col.Err() != nil {
		t.Fatalf("Engine 侧 Fingerprint 应被采用: %v", col.Err())
	}
	if f := findRule(col.Findings(), "cn_mobile"); f != nil {
		t.Errorf("Collector 侧 MinConfidence=95 应过滤 conf=90 手机号，实际 conf=%d", f.Confidence)
	}
	// NoContext 只在 Engine。
	eng2 := newTestEngine(rule.All(), engine.Options{NoContext: true})
	col2 := newTestCollector(engine.Options{})
	eng2.ScanText(col2, "t", "电话 13800138000")
	f2 := findRule(col2.Findings(), "cn_mobile")
	if f2 == nil {
		t.Fatal("手机号应命中")
	}
	if len(f2.Locations) > 0 && f2.Locations[0].Context != "" {
		t.Errorf("Engine 侧 NoContext 应生效，实际 context=%q", f2.Locations[0].Context)
	}
	// HideTentative 只在 Collector。
	eng3 := newTestEngine(rule.All(), engine.Options{})
	col3 := newTestCollector(engine.Options{HideTentative: true})
	eng3.ScanText(col3, "t", "注册中心 nacos.internal")
	if f := findRule(col3.Findings(), "internal_domain"); f != nil {
		t.Errorf("Collector 侧 HideTentative 应生效，实际 %+v", f)
	}
}

// A-H6: 同一 Collector/Engine 并发 ScanChunk 必须竞态安全（-race 验证）。
func TestHardenedCollectorConcurrent(t *testing.T) {
	opt := engine.Options{}
	eng := newTestEngine(rule.All(), opt)
	col := newTestCollector(opt)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				eng.ScanText(col, fmt.Sprintf("src-%d", g),
					fmt.Sprintf("电话 1380013800%d 邮箱 user%d@example.org", g, i))
				_ = col.Findings()
				_ = col.Err()
			}
		}(g)
	}
	wg.Wait()
	if col.Err() != nil {
		t.Fatalf("并发扫描出错: %v", col.Err())
	}
	if col.Chunks != 200 {
		t.Errorf("Chunks=%d want 200", col.Chunks)
	}
	total := 0
	for _, f := range col.Findings() {
		if f.RuleID == "cn_mobile" {
			total += f.Count
		}
	}
	if total != 200 {
		t.Errorf("并发手机号 count 合计应为 200，实际 %d", total)
	}
}

// A-H6: rule.All() 返回拷贝，调用方改动不得污染全局规则。
func TestHardenedRuleAllReturnsCopies(t *testing.T) {
	a := rule.All()
	for _, r := range a {
		if r.ID == "cn_mobile" {
			r.Priority = -999
		}
	}
	for _, r := range rule.All() {
		if r.ID == "cn_mobile" && r.Priority == -999 {
			t.Fatal("All() 返回全局指针，调用方改动污染了全局规则")
		}
	}
}

// A-M13: JSONPath 空键、非标识符键 JSON 转义、深嵌套不栈溢出。
func TestHardenedJSONPath(t *testing.T) {
	fs := scanText(`{"":{"phone":"13800138000"}}`)
	f := findRule(fs, "cn_mobile")
	if f == nil || len(f.Locations) == 0 {
		t.Fatal("空键下手机号应命中")
	}
	if got := f.Locations[0].JSONPath; got != `$[""].phone` {
		t.Errorf("空键 JSONPath=%q want %q", got, `$[""].phone`)
	}
	fs = scanText("{\"a\\u0001b\":{\"phone\":\"13800138000\"}}")
	f = findRule(fs, "cn_mobile")
	if f == nil || len(f.Locations) == 0 {
		t.Fatal("控制字符键下手机号应命中")
	}
	if got := f.Locations[0].JSONPath; got != `$["a\u0001b"].phone` {
		t.Errorf("控制字符键 JSONPath=%q want JSON 转义 %q", got, `$["a\u0001b"].phone`)
	}
	deep := strings.Repeat(`{"a":`, 5000) + `"13800138000"` + strings.Repeat(`}`, 5000)
	fs = scanText(deep)
	if f := findRule(fs, "cn_mobile"); f == nil {
		t.Fatal("深嵌套 JSON 中手机号仍应命中（路径可降级为空）")
	}
}

// A-M12: 纯 \r 分隔文本的行边界与行号。
func TestHardenedCRLineBounds(t *testing.T) {
	fs := scanText("第一行秘密无关内容\r电话 13800138000\r第三行")
	f := findRule(fs, "cn_mobile")
	if f == nil || len(f.Locations) == 0 {
		t.Fatal("手机号应命中")
	}
	loc := f.Locations[0]
	if loc.Line != 2 {
		t.Errorf("纯 CR 分隔行号=%d want 2", loc.Line)
	}
	if strings.Contains(loc.Context, "第一行") || strings.Contains(loc.Context, "第三行") {
		t.Errorf("上下文不应串行: %q", loc.Context)
	}
}

// A-M11 去重分类跟随高置信条目（同指纹跨规则时 RuleID/Type/Tier 更新）。
func TestHardenedDedupClassificationFollowsConfidence(t *testing.T) {
	mk := func(id string, prio, conf int) *rule.Rule {
		return &rule.Rule{
			ID: id, Name: "名称" + id, Tier: rule.TierC, Priority: prio,
			Pattern: regexp.MustCompile(`TOKENXYZ`),
			Validate: func(text string, idx []int) *rule.Match {
				return &rule.Match{Start: idx[0], End: idx[1], Normalized: "same", Confidence: conf}
			},
		}
	}
	// 指纹按 ruleID 计算，不同规则指纹不同；用相同 ID 不同 Tier/Name 模拟同指纹分类更新。
	low := mk("dup_rule", 10, 50)
	high := mk("dup_rule", 10, 90)
	high.Tier = rule.TierA
	high.Name = "高置信名称"
	opt := engine.Options{}
	eng := newTestEngine([]*rule.Rule{low, high}, opt)
	col := newTestCollector(opt)
	// 两条规则同区间消歧只保留一条；改为两个 chunk 分别扫以触发去重合并。
	eng1 := newTestEngine([]*rule.Rule{low}, opt)
	eng1.ScanText(col, "a", "TOKENXYZ")
	eng2 := newTestEngine([]*rule.Rule{high}, opt)
	eng2.ScanText(col, "b", "TOKENXYZ")
	fs := col.Findings()
	if len(fs) != 1 {
		t.Fatalf("同指纹应合并为 1 条，实际 %d", len(fs))
	}
	if fs[0].Confidence != 90 || fs[0].Tier != "A" || fs[0].Type != "高置信名称" {
		t.Errorf("分类应跟随高置信条目: %+v", fs[0])
	}
	_ = eng
}
