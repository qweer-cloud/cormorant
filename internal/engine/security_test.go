package engine_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"cormorant/internal/engine"
	"cormorant/internal/rule"
)

func secScan(text string, opt engine.Options) []*engine.Finding {
	eng := newTestEngine(rule.All(), opt)
	col := newTestCollector(opt)
	eng.ScanChunk(col, "<sec>", "", text)
	return col.Findings()
}

// TestEngineManyHitsBoundedTime 回归 SEC-2：1MB 文本约 10 万个命中级别的输入
// 必须在近线性时间内完成（修复前实测 >60s 超时；修复后约 1.6s）。
func TestEngineManyHitsBoundedTime(t *testing.T) {
	text := strings.Repeat("10.0.0.1 ", 100000) // ≈900KB，10 万个内网 IP
	start := time.Now()
	fs := secScan(text, engine.Options{})
	elapsed := time.Since(start)
	if len(fs) == 0 {
		t.Fatal("应至少命中一条内网 IP")
	}
	// 常规构建 20s 阈值；-race 检测器有约 10–20x 运行开销（实测约 23s），
	// 放宽到 120s 仍能捕获原始 O(n²) 回归（-race 下将 >1000s）。
	limit := 20 * time.Second
	if raceBuild {
		limit = 120 * time.Second
	}
	if elapsed > limit {
		t.Fatalf("多命中扫描退化为非线性：耗时 %v（阈值 %v，SEC-2 回归）", elapsed, limit)
	}
	t.Logf("10 万命中扫描耗时 %v，findings=%d", elapsed, len(fs))
}

// TestDeepJSONNoPanic 深嵌套 JSON 文本扫描正确性：不 panic、扫描正常返回且无内部错误。
// 性能阈值由独立的 TestDeepJSONScanPerformance 验证（正确性与性能基准分离）。
func TestDeepJSONNoPanic(t *testing.T) {
	text := strings.Repeat(`{"a":`, 50000) + "1"
	opt := engine.Options{}
	eng := newTestEngine(rule.All(), opt)
	col := newTestCollector(opt)
	eng.ScanChunk(col, "<deep-json>", "", text)
	if col.Err() != nil {
		t.Fatalf("深嵌套 JSON 扫描返回内部错误: %v", col.Err())
	}
	if col.Chunks != 1 {
		t.Fatalf("应扫描 1 个 chunk，实际 %d", col.Chunks)
	}
	_ = col.Findings()
}

// TestDeepJSONScanPerformance 独立的性能回归基准：深嵌套 JSON 扫描耗时有界。
// 常规构建阈值 10s（原始退化/严重性能回退会被捕获）；-race 构建因检测器有
// 约 10-20x 运行开销，使用经实测标定的独立阈值（仍能捕获数量级退化，不放松正确性测试）。
func TestDeepJSONScanPerformance(t *testing.T) {
	text := strings.Repeat(`{"a":`, 50000) + "1"
	start := time.Now()
	_ = secScan(text, engine.Options{})
	elapsed := time.Since(start)
	limit := 10 * time.Second
	if raceBuild {
		limit = 90 * time.Second
	}
	if elapsed > limit {
		t.Fatalf("深嵌套 JSON 扫描耗时过长: %v（阈值 %v）", elapsed, limit)
	}
	t.Logf("深嵌套 JSON 扫描耗时 %v（race=%v）", elapsed, raceBuild)
}

// TestFindingJSONRawValueAndNormalized 验证 Raw-First：Value（原始提取值）正常进入
// JSON 报告；Normalized（规则规范化中间量）仍仅用于指纹计算，json:"-" 不进入 JSON。
func TestFindingJSONRawValueAndNormalized(t *testing.T) {
	const raw = "RAW_SECRET_CANARY_9f3a2b"
	const norm = "NORM_SECRET_CANARY_77c1"
	f := &engine.Finding{
		Fingerprint: "fp12345678",
		RuleID:      "cn_mobile",
		Type:        "手机号",
		Tier:        "B",
		Value:       raw,
		Normalized:  norm,
		Confidence:  85,
		Count:       1,
	}
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, norm) {
		t.Fatalf("Finding JSON 不应输出内部 Normalized 字段: %s", s)
	}
	if !strings.Contains(s, raw) {
		t.Fatalf("Raw-First Finding JSON 必须包含原始值: %s", s)
	}
}

// TestUntrustedContentOffsetsBounded 不可信内容（含 ANSI/bidi/脚本片段）扫描后
// 位置与上下文有界合法，只作为数据处理。
func TestUntrustedContentOffsetsBounded(t *testing.T) {
	text := "line1 \x1b[31m\u202e<script>window.__x=1</script> 手机 13912345678\n" +
		"line2 $(rm -rf /) `id`; 13912345679\n"
	fs := secScan(text, engine.Options{})
	if len(fs) == 0 {
		t.Fatal("应命中手机号")
	}
	for _, f := range fs {
		if f.Count < 1 || len(f.Locations) == 0 {
			t.Errorf("finding 缺少出处: %+v", f)
		}
		for _, loc := range f.Locations {
			if loc.Line < 1 || loc.Column < 1 {
				t.Errorf("行/列越界: line=%d col=%d", loc.Line, loc.Column)
			}
			if len(loc.Context) > 512 {
				t.Errorf("上下文过长: %d", len(loc.Context))
			}
		}
	}
}

// TestScanChunkInvalidUTF8AndNUL 无效 UTF-8/控制字节不 panic，结果边界合法。
func TestScanChunkInvalidUTF8AndNUL(t *testing.T) {
	text := string([]byte{0xff, '1', '3', '9', '1', '2', '3', '4', '5', '6', '7', '8', 0, 0x1b, 0x07})
	fs := secScan(text, engine.Options{})
	for _, f := range fs {
		for _, loc := range f.Locations {
			if loc.Line < 1 || loc.Column < 1 {
				t.Errorf("位置非法: %+v", loc)
			}
		}
	}
}

// TestDuplicateJSONKeysScanDeterministic 重复 JSON Key 的扫描结果确定性一致。
func TestDuplicateJSONKeysScanDeterministic(t *testing.T) {
	text := `{"password":"S3cretPass!","password":"AnotherPass#2"}` + "\n" +
		`{"password":"S3cretPass!","password":"AnotherPass#2"}`
	a := secScan(text, engine.Options{})
	b := secScan(text, engine.Options{})
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("重复 key 扫描结果不确定:\n%+v\n%+v", a, b)
	}
}

// TestLocationCountBounded 同值大量出现时 Count 精确、Locations 折叠有上限（20）。
func TestLocationCountBounded(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 1000; i++ {
		b.WriteString("13912345678\n")
	}
	fs := secScan(b.String(), engine.Options{})
	if len(fs) == 0 {
		t.Fatal("应命中手机号")
	}
	for _, f := range fs {
		if f.RuleID != "cn_mobile" {
			continue
		}
		if f.Count != 1000 {
			t.Fatalf("Count=%d 期望 1000", f.Count)
		}
		if len(f.Locations) > 20 {
			t.Fatalf("Locations 应折叠到 ≤20，实际 %d", len(f.Locations))
		}
		return
	}
	t.Fatal("未找到 cn_mobile finding")
}
