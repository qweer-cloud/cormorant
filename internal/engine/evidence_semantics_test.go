package engine_test

import (
	"strings"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/input"
	"cormorant/internal/rule"
)

func mustRule(t *testing.T, id string) *rule.Rule {
	t.Helper()
	r := ruleByID(id)
	if r == nil {
		t.Fatalf("规则 %s 不存在", id)
	}
	return r
}

// TestChunkMetaPropagatesHTTPSemantics 引擎把解析层传入的 HTTP 语义完整写入
// Finding 位置（Part/Method/URL/Status/MIME/EntryIndex）；HAR 片段不伪造 byte_offset。
func TestChunkMetaPropagatesHTTPSemantics(t *testing.T) {
	opt := engine.Options{ContextWidth: 110}
	eng := newTestEngine([]*rule.Rule{mustRule(t, "cn_mobile")}, opt)
	col := newTestCollector(opt)
	idx := 0
	text := `resp {"phone":"13912345678"} body`
	eng.ScanChunkMeta(col, "traffic.har", "entries[0].response.body", text, engine.ChunkMeta{
		Part:       input.PartRespBody,
		EntryIndex: &idx,
		ReqMethod:  "POST",
		ReqURL:     "https://api.example.com/login",
		RespStatus: 201,
		MimeType:   "application/json",
	})
	if err := col.Err(); err != nil {
		t.Fatalf("Collector.Err: %v", err)
	}
	fs := col.Findings()
	if len(fs) != 1 {
		t.Fatalf("应命中 1 条，实际 %d", len(fs))
	}
	f := fs[0]
	if f.Count != 1 || len(f.Locations) != 1 {
		t.Fatalf("命中计数/位置数异常: count=%d locs=%d", f.Count, len(f.Locations))
	}
	loc := f.Locations[0]
	if loc.Part != input.PartRespBody || loc.EntryIndex == nil || *loc.EntryIndex != 0 ||
		loc.ReqMethod != "POST" || loc.ReqURL != "https://api.example.com/login" ||
		loc.RespStatus != 201 || loc.MimeType != "application/json" {
		t.Fatalf("HTTP 语义未完整传递: %+v", loc)
	}
	if loc.ByteOffset != nil {
		t.Fatalf("HAR 片段经过解码，不得声称精确 byte_offset: %d", *loc.ByteOffset)
	}
}

// TestPlainChunkByteOffsetAndNoHTTP 普通文本片段：无 HTTP 字段（不伪造），
// 当调用方声明原始字节基址时 byte_offset = ByteBase + 命中字节起点。
func TestPlainChunkByteOffsetAndNoHTTP(t *testing.T) {
	opt := engine.Options{ContextWidth: 110}
	eng := newTestEngine([]*rule.Rule{mustRule(t, "cn_mobile")}, opt)
	text := "前缀 13912345678 后缀"
	zero := int64(0)
	col := newTestCollector(opt)
	eng.ScanChunkMeta(col, "plain.txt", "", text, engine.ChunkMeta{ByteBase: &zero})
	if err := col.Err(); err != nil {
		t.Fatalf("Collector.Err: %v", err)
	}
	fs := col.Findings()
	if len(fs) != 1 || len(fs[0].Locations) != 1 {
		t.Fatalf("应命中 1 条 1 位置，实际 %+v", fs)
	}
	loc := fs[0].Locations[0]
	if loc.Part != string(domain.PartText) || loc.EntryIndex != nil || loc.ReqMethod != "" || loc.ReqURL != "" ||
		loc.RespStatus != 0 || loc.MimeType != "" {
		t.Fatalf("普通文本不得伪造 HTTP 语义: %+v", loc)
	}
	want := int64(strings.Index(text, "13912345678"))
	if loc.ByteOffset == nil || *loc.ByteOffset != want {
		t.Fatalf("byte_offset=%v 期望 %d", loc.ByteOffset, want)
	}

	// 未声明精确映射（默认约定 meta 为空）不得填写 byte_offset。
	col2 := newTestCollector(opt)
	eng.ScanChunkMeta(col2, "unknown.txt", "", text, engine.ChunkMeta{})
	if fs2 := col2.Findings(); len(fs2) != 1 || fs2[0].Locations[0].ByteOffset != nil {
		t.Fatalf("没有原始字节映射时不得填写 byte_offset: %+v", fs2)
	}
}

// TestLocationCapCountAndRawEffectiveContract 统计契约：
// RawHits=校验后原始命中（过滤/消歧/聚合之前）；EffectiveHits=过滤与消歧后的有效命中；
// Count=该指纹的全部有效命中（不受 20 位置上限影响）；Locations≤20 且超限标记截断。
func TestLocationCapCountAndRawEffectiveContract(t *testing.T) {
	opt := engine.Options{ContextWidth: 110}
	eng := newTestEngine([]*rule.Rule{mustRule(t, "cn_mobile")}, opt)

	// 20 处：恰好不截断。
	col20 := newTestCollector(opt)
	eng.ScanChunkMeta(col20, "twenty.txt", "", strings.Repeat("13912345678\n", 20), engine.ChunkMeta{})
	f20 := col20.Findings()
	if col20.RawHits != 20 || col20.EffectiveHits != 20 || len(f20) != 1 || f20[0].Count != 20 ||
		len(f20[0].Locations) != 20 || f20[0].LocationsTruncated {
		t.Fatalf("20 处边界统计/截断错误: raw=%d eff=%d findings=%d finding=%+v",
			col20.RawHits, col20.EffectiveHits, len(f20), f20[0])
	}

	// 25 处：Count 仍为 25，位置仅保存前 20 条，截断标记为 true。
	col25 := newTestCollector(opt)
	eng.ScanChunkMeta(col25, "twentyfive.txt", "", strings.Repeat("13912345678\n", 25), engine.ChunkMeta{})
	f25 := col25.Findings()
	if col25.RawHits != 25 || col25.EffectiveHits != 25 || len(f25) != 1 {
		t.Fatalf("25 处统计错误: raw=%d eff=%d findings=%d", col25.RawHits, col25.EffectiveHits, len(f25))
	}
	if f25[0].Count != 25 || len(f25[0].Locations) != 20 || !f25[0].LocationsTruncated {
		t.Fatalf("超限截断契约错误: count=%d locs=%d truncated=%v",
			f25[0].Count, len(f25[0].Locations), f25[0].LocationsTruncated)
	}
	for i, loc := range f25[0].Locations {
		if loc.Line != i+1 || loc.Column != 1 {
			t.Fatalf("位置 %d 行列错误: line=%d col=%d", i, loc.Line, loc.Column)
		}
	}
}

// TestFiltersAffectEffectiveNotRaw 置信度/tentative 过滤只影响有效命中与结果集，
// RawHits 保持校验后的原始命中总数。
func TestFiltersAffectEffectiveNotRaw(t *testing.T) {
	rules := []*rule.Rule{mustRule(t, "cn_mobile"), mustRule(t, "internal_domain")}
	text := "访问 oa.corp 联系 13912345678"

	// 默认：两条都保留（内部域名为 C 类 tentative）。
	opt := engine.Options{ContextWidth: 110}
	eng := newTestEngine(rules, opt)
	col := newTestCollector(opt)
	eng.ScanChunkMeta(col, "mixed.txt", "", text, engine.ChunkMeta{})
	fs := col.Findings()
	if col.RawHits != 2 || col.EffectiveHits != 2 || len(fs) != 2 {
		t.Fatalf("默认统计错误: raw=%d eff=%d findings=%d", col.RawHits, col.EffectiveHits, len(fs))
	}
	if findRule(fs, "internal_domain") == nil || !findRule(fs, "internal_domain").Tentative {
		t.Fatalf("internal_domain 应为 tentative: %+v", fs)
	}

	// HideTentative：C 类线索不进入结果与有效命中，但 RawHits 不变。
	optHide := engine.Options{ContextWidth: 110, HideTentative: true}
	engHide := newTestEngine(rules, optHide)
	colHide := newTestCollector(optHide)
	engHide.ScanChunkMeta(colHide, "mixed.txt", "", text, engine.ChunkMeta{})
	fsHide := colHide.Findings()
	if colHide.RawHits != 2 || colHide.EffectiveHits != 1 || len(fsHide) != 1 {
		t.Fatalf("HideTentative 统计错误: raw=%d eff=%d findings=%d",
			colHide.RawHits, colHide.EffectiveHits, len(fsHide))
	}
	if findRule(fsHide, "cn_mobile") == nil || fsHide[0].Count != 1 {
		t.Fatalf("HideTentative 应只保留手机号: %+v", fsHide)
	}

	// MinConfidence=60：同样只保留手机号；RawHits 不变。
	optMin := engine.Options{ContextWidth: 110, MinConfidence: 60}
	engMin := newTestEngine(rules, optMin)
	colMin := newTestCollector(optMin)
	engMin.ScanChunkMeta(colMin, "mixed.txt", "", text, engine.ChunkMeta{})
	if colMin.RawHits != 2 || colMin.EffectiveHits != 1 || len(colMin.Findings()) != 1 ||
		colMin.Findings()[0].RuleID != "cn_mobile" {
		t.Fatalf("MinConfidence 统计错误: raw=%d eff=%d fs=%+v",
			colMin.RawHits, colMin.EffectiveHits, colMin.Findings())
	}

	// MinConfidence=100：全部被过滤；RawHits 仍为 2，有效命中与结果集为 0。
	optDrop := engine.Options{ContextWidth: 110, MinConfidence: 100}
	engDrop := newTestEngine(rules, optDrop)
	colDrop := newTestCollector(optDrop)
	engDrop.ScanChunkMeta(colDrop, "mixed.txt", "", text, engine.ChunkMeta{})
	if colDrop.RawHits != 2 || colDrop.EffectiveHits != 0 || len(colDrop.Findings()) != 0 {
		t.Fatalf("全部过滤统计错误: raw=%d eff=%d findings=%d",
			colDrop.RawHits, colDrop.EffectiveHits, len(colDrop.Findings()))
	}
}

// TestDisambiguationRawVsEffective 高优先级规则占坑丢弃重叠低优先级候选：
// 消歧发生在 RawHits 之后、EffectiveHits/Count 之前。
func TestDisambiguationRawVsEffective(t *testing.T) {
	opt := engine.Options{ContextWidth: 110}
	rules := []*rule.Rule{mustRule(t, "db_dsn"), mustRule(t, "private_ip")}
	eng := newTestEngine(rules, opt)
	col := newTestCollector(opt)
	text := "dsn=jdbc:mysql://root:R00tPass@10.20.30.40:3306/demo?useSSL=false"
	eng.ScanChunkMeta(col, "cfg.txt", "", text, engine.ChunkMeta{})
	fs := col.Findings()
	if col.RawHits != 2 || col.EffectiveHits != 1 || len(fs) != 1 || fs[0].RuleID != "db_dsn" ||
		fs[0].Count != 1 {
		t.Fatalf("区间消歧统计错误: raw=%d eff=%d fs=%+v", col.RawHits, col.EffectiveHits, fs)
	}
}
