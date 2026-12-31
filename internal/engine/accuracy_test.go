package engine_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cormorant/internal/engine"
	"cormorant/internal/input"
	"cormorant/internal/rule"
)

// requireSample 样本文件缺失时跳过测试（clone 未带 testdata 时不报错）；
// 样本存在但内容不对仍由各测试断言失败。
func requireSample(t testing.TB, path string) string {
	t.Helper()
	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Skipf("缺少 testdata 样本 %s，跳过", path)
	} else if err != nil {
		t.Fatal(err)
	}
	return path
}

// loadLabeled 读取按规则分类的认证集；样本之间用 "# SAMPLE" 分隔，支持 PEM 等多行样本。
func loadLabeled(t testing.TB, kind string) map[string][]string {
	t.Helper()
	root := filepath.Join("..", "..", "testdata", "labeled", kind)
	requireSample(t, root)
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("读取认证集 %s 失败: %v", kind, err)
	}
	out := map[string][]string{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".txt") {
			continue
		}
		rid := strings.TrimSuffix(e.Name(), ".txt")
		data, err := os.ReadFile(filepath.Join(root, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		// 按行识别 "# SAMPLE" 分隔符，避免文件头注释里提到该字面量时被误切。
		samples := []string{}
		var cur []string
		flush := func() {
			if s := strings.TrimSpace(strings.Join(cur, "\n")); s != "" {
				samples = append(samples, s)
			}
			cur = nil
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimRight(line, "\r")
			if strings.HasPrefix(line, "# SAMPLE") {
				flush()
				continue
			}
			if strings.HasPrefix(line, "#") && len(cur) == 0 {
				continue // 文件头注释
			}
			cur = append(cur, line)
		}
		flush()
		out[rid] = samples
	}
	return out
}

// ruleConfidence 返回某规则在该样本上的最高置信度；0 表示未命中。
// 认证口径：A/B 类反例中低于 60 的占位/待确认线索不计为误报（与 GUI 默认过滤一致）。
func ruleConfidence(text, rid string) int {
	opt := engine.Options{}
	eng := newTestEngine(rule.All(), opt)
	col := newTestCollector(opt)
	eng.ScanText(col, "labeled", text)
	best := 0
	for _, f := range col.Findings() {
		if f.RuleID == rid && f.Confidence > best {
			best = f.Confidence
		}
	}
	return best
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 80 {
		s = s[:80] + "…"
	}
	return s
}

func prf(tp, fp, fn int) (float64, float64, float64) {
	p, r := 0.0, 0.0
	if tp+fp > 0 {
		p = float64(tp) / float64(tp+fp)
	}
	if tp+fn > 0 {
		r = float64(tp) / float64(tp+fn)
	}
	f := 0.0
	if p+r > 0 {
		f = 2 * p * r / (p + r)
	}
	return p, r, f
}

// TestCertificationAccuracy 是发版门禁：用独立标注集计算按规则的 Precision / Recall / F1。
// 分级验收口径：A 类反例 0 命中且召回 >= 95%；B 类召回 >= 95%；C 类只统计不设门槛。
func TestCertificationAccuracy(t *testing.T) {
	pos := loadLabeled(t, "pos")
	neg := loadLabeled(t, "neg")
	totalTP, totalFP, totalFN := 0, 0, 0

	t.Logf("\n%-18s %4s %4s %4s %8s %8s %7s", "规则", "正例", "TP", "FP", "精确率", "召回率", "F1")
	seen := map[string]bool{}
	for _, r := range rule.All() {
		if seen[r.ID] { // 17 个规则对象里有同 ID 的变体，按规则 ID 去重
			continue
		}
		seen[r.ID] = true
		rid := r.ID
		ps, ok := pos[rid]
		if !ok || len(ps) == 0 {
			t.Errorf("认证集缺少 %s 的正例", rid)
			continue
		}
		ns, ok := neg[rid]
		if !ok || len(ns) == 0 {
			t.Errorf("认证集缺少 %s 的反例", rid)
			continue
		}
		tp, fn := 0, 0
		for _, s := range ps {
			if ruleConfidence(s, rid) > 0 {
				tp++
			} else {
				fn++
				t.Logf("  漏报 %s: %q", rid, firstLine(s))
			}
		}
		fp := 0
		for _, s := range ns {
			conf := ruleConfidence(s, rid)
			// A/B 类只把 conf>=60 算误报；C 类任何命中都记入（但门槛放宽）。
			bad := conf > 0 && (conf >= 60 || string(r.Tier) == "C")
			if bad {
				fp++
				t.Logf("  误报 %s (conf=%d): %q", rid, conf, firstLine(s))
			}
		}
		p, rec, f1 := prf(tp, fp, fn)
		totalTP += tp
		totalFP += fp
		totalFN += fn
		t.Logf("%-18s %4d %4d %4d %7.1f%% %7.1f%% %6.3f",
			rid, len(ps), tp, fp, p*100, rec*100, f1)

		switch string(r.Tier) {
		case "A":
			if fp > 0 {
				t.Errorf("%s（A 类）反例出现 %d 条命中，违反 0 命中门槛", rid, fp)
			}
			if rec < 0.95 {
				t.Errorf("%s（A 类）召回率 %.1f%% 低于 95%%", rid, rec*100)
			}
		case "B":
			if rec < 0.95 {
				t.Errorf("%s（B 类）召回率 %.1f%% 低于 95%%", rid, rec*100)
			}
		}
	}
	p, rec, f1 := prf(totalTP, totalFP, totalFN)
	t.Logf("\n总体: TP=%d FP=%d FN=%d  Precision=%.1f%% Recall=%.1f%% F1=%.3f",
		totalTP, totalFP, totalFN, p*100, rec*100, f1)
}

func benchText(size int) string {
	unit := "这是一段没有任何敏感信息的普通日志内容。"
	seed := "联系 13912345678 处理\n"
	var sb strings.Builder
	for i := 0; sb.Len() < size; i++ {
		sb.WriteString(unit)
		if i%500 == 0 {
			sb.WriteString(seed)
		}
	}
	return sb.String()[:size]
}

func BenchmarkScanText1MB(b *testing.B) {
	text := benchText(1 << 20)
	opt := engine.Options{}
	eng := newTestEngine(rule.All(), opt)
	b.SetBytes(int64(len(text)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		col := newTestCollector(opt)
		eng.ScanText(col, "bench", text)
	}
}

func benchHAR(size int) []byte {
	entry := map[string]any{
		"request": map[string]any{"method": "GET", "url": "https://api.example.com/list"},
		"response": map[string]any{"status": 200, "content": map[string]any{
			"mimeType": "application/json",
			"text":     `{"data":{"phone":"13912345678","note":"` + strings.Repeat("ordinary text ", 200) + `"}}`,
		}},
	}
	one, _ := json.Marshal(entry)
	n := size/len(one) + 1
	entries := make([]json.RawMessage, 0, n)
	for i := 0; i < n; i++ {
		entries = append(entries, one)
	}
	data, _ := json.Marshal(map[string]any{"log": map[string]any{"version": "1.2", "entries": entries}})
	return data
}

func BenchmarkHAR10MB(b *testing.B) {
	data := benchHAR(10 << 20)
	opt := engine.Options{}
	eng := newTestEngine(rule.All(), opt)
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		chunks, err := input.ParseSource("bench.har", data)
		if err != nil {
			b.Fatal(err)
		}
		col := newTestCollector(opt)
		for _, ch := range chunks {
			eng.ScanChunk(col, ch.Source, ch.Path, ch.Text)
		}
	}
}
