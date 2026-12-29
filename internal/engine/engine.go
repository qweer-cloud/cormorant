// Package engine 实现扫描调度：规则候选 → 区间消歧 → 归一化去重 → 位置与上下文。
package engine

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net/url"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"cormorant/internal/domain"
	"cormorant/internal/rule"
)

// Options 控制扫描行为（Raw-First：提取结果始终保留原始值与完整原始上下文）。
type Options struct {
	MinConfidence int  // 低于该置信度的命中直接丢弃
	HideTentative bool // 丢弃待确认线索（C 类/loose 宽松规则/JS 非请求引用）
	NoContext     bool // 不生成上下文片段
	ContextWidth  int  // 上下文单行最大字符数，默认 110

	// Fingerprint 是生产必须注入的 HMAC 指纹计算函数（fingerprint.Service.Compute）。
	// 为 nil 或计算失败时引擎 fail closed（Collector.Err 非空、不产生结果），
	// 不静默回退到未加密钥的 SHA-256（SEC-11）。
	Fingerprint func(ruleID, normalizedValue string) (domain.FingerprintValue, error)
}

// ErrMissingFingerprint 未配置 HMAC 指纹器（拒绝弱指纹回退）。
var ErrMissingFingerprint = errors.New("engine: 未配置 HMAC 指纹器")

// Location 是一次命中的出处。
//
// HTTP/定位语义由调用方经 ChunkMeta 显式传入（来自解析层），引擎不做路径推断；
// 普通文件/文本片段的 HTTP 字段保持零值（omitempty 不输出），ByteOffset 仅在
// 原始输入字节映射精确可知时填写。
type Location struct {
	Source     string `json:"source"`
	Path       string `json:"path,omitempty"`
	JSONPath   string `json:"json_path,omitempty"`
	Line       int    `json:"line,omitempty"`
	Column     int    `json:"column,omitempty"`
	Context    string `json:"context,omitempty"`
	Part       string `json:"part,omitempty"`
	EntryIndex *int   `json:"entry_index,omitempty"`
	ReqMethod  string `json:"req_method,omitempty"`
	ReqURL     string `json:"req_url,omitempty"`
	RespStatus int    `json:"resp_status,omitempty"`
	MimeType   string `json:"mime_type,omitempty"`
	ByteOffset *int64 `json:"byte_offset,omitempty"`
}

// ChunkMeta 是解析层随片段提供的来源语义（HTTP 事务字段、可靠部位、原始字节基址）。
type ChunkMeta struct {
	Part       string
	EntryIndex *int
	ReqMethod  string
	ReqURL     string
	RespStatus int
	MimeType   string
	ByteBase   *int64
	// ReqHeaderNames/ReqBodyParams 是 HAR 请求的非标准头名与体参数名
	// （只有名字），供 request.url 合成端点填充 meta。
	ReqHeaderNames []string
	ReqBodyParams  []string
	// OriginPath 是进入引擎前的来源路径/标签（Service 将 Source 绑定为 InputID 后仍保留），
	// 仅用于识别 .js/.mjs/.cjs 输入；不写入报告、不落库。
	OriginPath string
}

// Finding 是按规范化值聚合后的结果。
type Finding struct {
	Fingerprint string `json:"fingerprint"`
	RuleID      string `json:"rule_id"`
	Type        string `json:"type"`
	Tier        string `json:"tier"`
	Description string `json:"description,omitempty"`
	Value       string `json:"value"` // 原始提取值（Raw-First，不做掩码）
	Normalized  string `json:"-"`     // 规范化值（规则 Validate 产出），供 HMAC 指纹计算；不进 JSON 报告
	Confidence  int    `json:"confidence"`
	Tentative   bool   `json:"tentative,omitempty"`
	// Loose 表示宽松规则线索（批次 5）：置信已封顶（rule.LooseConfidenceCap）、
	// Tentative 必为 true，报告单独分区“线索（待确认）”。
	// 接线点：批次 2 双状态/confirmed 集合与批次 3 门禁应以本字段
	// （或持久化后 Meta["loose"]=="1"）排除 loose 项，不得仅凭 Tier 推断。
	Loose       bool       `json:"loose,omitempty"`
	Placeholder bool       `json:"placeholder,omitempty"`
	Count       int        `json:"count"`
	Locations   []Location `json:"locations"`
	// LocationsTruncated 表示 Count > len(Locations)：位置列表已按每 Finding 上限折叠，
	// Count 仍是过滤后的有效命中总数（不受位置上限影响）。
	LocationsTruncated bool `json:"locations_truncated,omitempty"`
	// CountUnknown/LocationsTruncatedUnknown 用于旧库历史数据：旧版本未记录
	// 完整有效命中数与位置截断状态，读取时不得伪造 Count 或声称未截断。
	CountUnknown              bool `json:"count_unknown,omitempty"`
	LocationsTruncatedUnknown bool `json:"locations_truncated_unknown,omitempty"`
	// RawCount 是该指纹对应的原始命中数（含同指纹被过滤/消歧候选），仅内存使用，
	// 不进入 JSON 报告；用于快照截断时准确统计 DroppedRawHitCount。
	RawCount int               `json:"-"`
	Meta     map[string]string `json:"meta,omitempty"`
}

const maxLocationsPerFinding = 20

// Engine 持有规则集与选项，可复用于多次扫描。
// 并发契约：Engine 可被多个 goroutine 并发使用（规则在 New 时深拷贝为只读副本）；
// Collector 的 ScanChunk/Findings/Err/AddSource 亦并发安全（内部加锁串行化聚合）。
// Collector 的公开计数字段（RawHits 等）应在扫描 goroutine 全部结束后读取。
type Engine struct {
	rules      []*rule.Rule
	prefilters []*rule.Prefilter
	pfSet      *rule.PrefilterSet // 全部规则预筛的共享求值器（事实只扫一次）
	opt        Options
	jsRule     *rule.Rule
	broken     []string // Pattern 非 nil 但 Validate/ValidateAll 均 nil 的规则 ID
}

func New(rules []*rule.Rule, opt Options) *Engine {
	if opt.ContextWidth <= 0 {
		opt.ContextWidth = 110
	}
	e := &Engine{opt: opt}
	e.rules = make([]*rule.Rule, len(rules))
	e.prefilters = make([]*rule.Prefilter, len(rules))
	for i, r := range rules {
		if r == nil {
			continue
		}
		cp := *r // 深拷贝规则结构体，调用方后续改动不污染引擎/全局
		e.rules[i] = &cp
		if cp.Pattern != nil {
			e.prefilters[i] = rule.PrefilterFor(&cp)
			if cp.Validate == nil && cp.ValidateAll == nil {
				e.broken = append(e.broken, cp.ID)
			}
		}
		if cp.ID == jsRuleID {
			e.jsRule = &cp
		}
	}
	e.pfSet = rule.NewPrefilterSet(e.prefilters)
	return e
}

// mergeOptions 合并 Engine 与 Collector 两处 Options（单一语义，任一处传都生效）：
// Fingerprint 优先 Engine、缺失用 Collector；MinConfidence 取较大者；
// HideTentative/NoContext 任一为 true 即生效；ContextWidth 优先 Engine 的显式值。
func mergeOptions(engineOpt, collectorOpt Options) Options {
	out := engineOpt
	if out.Fingerprint == nil {
		out.Fingerprint = collectorOpt.Fingerprint
	}
	if collectorOpt.MinConfidence > out.MinConfidence {
		out.MinConfidence = collectorOpt.MinConfidence
	}
	out.HideTentative = out.HideTentative || collectorOpt.HideTentative
	out.NoContext = out.NoContext || collectorOpt.NoContext
	if out.ContextWidth <= 0 {
		out.ContextWidth = collectorOpt.ContextWidth
	}
	if out.ContextWidth <= 0 {
		out.ContextWidth = 110
	}
	return out
}

type candidate struct {
	r        *rule.Rule
	m        rule.Match
	fp       string // 预计算的 HMAC 指纹（过滤/消歧之前计算，fail closed）
	kept     bool   // 是否进入结果集（未过滤且未被区间消歧丢弃）
	filtered bool   // 因 MinConfidence / HideTentative 被过滤（区别于区间消歧丢弃）
}

// ScanChunk 扫描一个文本片段（无附加来源语义的便捷入口）。
func (e *Engine) ScanChunk(c *Collector, source, path, text string) {
	e.ScanChunkMeta(c, source, path, text, ChunkMeta{})
}

// ScanChunkMeta 扫描一个文本片段。source 是来源名（文件路径或 <text>），
// path 是片段在来源内的逻辑位置（如 HAR 的 entries[0].response.body），纯文本可为空；
// meta 是解析层提供的 HTTP/原始字节语义（普通文件/文本为空值，不推断）。
func (e *Engine) ScanChunkMeta(c *Collector, source, path, text string, meta ChunkMeta) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return
	}
	opt := mergeOptions(e.opt, c.opt)
	// Fingerprint 依赖是引擎的硬性契约：即使后续所有命中都会被过滤，也必须在
	// 扫描入口 fail closed，不能被 MinConfidence/HideTentative 绕过。
	if opt.Fingerprint == nil {
		c.err = ErrMissingFingerprint
		return
	}
	for _, id := range e.broken {
		c.addWarning("规则 " + id + " 缺少校验函数，已跳过")
	}
	c.Chunks++
	c.addSourceLocked(source)
	if strings.TrimSpace(text) == "" {
		return
	}
	// HAR form body 先 percent-decode 再评估（password=Sup3rSecret%21 的
	// 真值是 Sup3rSecret!）；证据上下文随之呈现解码后文本，原始编码值
	// 仍在源 HAR 中，命中 meta 标 url_decoded 说明来源。
	formDecoded := false
	if meta.Part == string(domain.PartReqBody) &&
		strings.Contains(strings.ToLower(meta.MimeType), "application/x-www-form-urlencoded") {
		if dec, changed := decodeFormBody(text); changed {
			text = dec
			formDecoded = true
		}
	}

	// 全量候选：包含随后被置信度/tentative 过滤或区间消歧丢弃的命中。
	// 上下文重绘必须知道这些命中位置，否则被过滤内容会以原文残留
	// 在其他命中的上下文里（D2）。
	var cands []candidate
	budget := &backtrackBudget{
		bytesLeft: 4*len(text) + 256*1024,
		stepsLeft: 60000,
	}
	pfMatch := e.pfSet.MatchAll(text)
	for ri, r := range e.rules {
		if r == nil || r.Pattern == nil {
			continue
		}
		// HTTP 头是运行时会话语境：token/Authorization/Cookie 头里的值
		// 不是硬编码凭据，不报 hardcoded_cred（authorization/api_token/
		// jwt 等格式规则照常）。
		if (meta.Part == string(domain.PartReqHeaders) || meta.Part == string(domain.PartRespHeaders)) &&
			(r.ID == "hardcoded_cred" || r.ID == "hardcoded_cred_html") {
			continue
		}
		if ri < len(pfMatch) && !pfMatch[ri] {
			continue
		}
		cands = append(cands, e.collectRuleMatches(text, r, budget, e.prefilters[ri].MinMatchLen())...)
	}
	if len(cands) == 0 {
		e.scanJSChunk(c, source, path, text, meta, opt)
		return
	}

	// 在过滤/消歧之前为全部通过规则校验的候选计算指纹：
	//   - 指纹器缺失/出错时任何筛选配置都无法绕过 fail-closed；
	//   - 为每个指纹累计 RawCount，供快照截断统计 DroppedRawHitCount。
	for i := range cands {
		k := &cands[i]
		if formDecoded && k.r.ID == "hardcoded_cred" {
			if k.m.Meta == nil {
				k.m.Meta = map[string]string{}
			}
			k.m.Meta["url_decoded"] = "1"
		}
		norm := k.m.Normalized
		if norm == "" {
			norm = text[k.m.Start:k.m.End]
		}
		fpv, err := opt.Fingerprint(k.r.ID, norm)
		if err != nil {
			c.err = fmt.Errorf("engine: 计算指纹失败: %w", err)
			return
		}
		if fpv == "" {
			c.err = errors.New("engine: 指纹结果为空")
			return
		}
		k.fp = string(fpv)
	}
	for i := range cands {
		c.rawByFP[cands[i].fp]++
	}

	// 过滤视图：低于置信度 / 隐藏 tentative 的候选在此丢弃出结果集。
	var eligible []int
	for i := range cands {
		k := &cands[i]
		if k.m.Confidence < opt.MinConfidence {
			k.filtered = true
			continue
		}
		if opt.HideTentative && k.m.Tentative {
			k.filtered = true
			continue
		}
		eligible = append(eligible, i)
	}

	// 区间消歧：高优先级规则先占坑，重叠的低优先级候选丢弃。
	// 例："jdbc:mysql://..." 整体归 db_dsn，里面的内网 IP 不再单独报。
	sort.SliceStable(eligible, func(x, y int) bool {
		a, b := cands[eligible[x]], cands[eligible[y]]
		if a.r.Priority != b.r.Priority {
			return a.r.Priority > b.r.Priority
		}
		if a.m.Start != b.m.Start {
			return a.m.Start < b.m.Start
		}
		return a.m.End > b.m.End
	})
	var keptIdx []int
	// SEC-2：已保留候选两两不重叠，按起点有序维护（treap 查询前驱）；
	// 若与全部 kept 逐一比较，10 万级命中会退化为 O(n²)（实测 60s+）。
	ks := &intervalSet{}
	for _, ei := range eligible {
		k := &cands[ei]
		if ks.overlaps(k.m.Start, k.m.End) {
			continue
		}
		k.kept = true
		ks.insert(k.m.Start, k.m.End)
		keptIdx = append(keptIdx, ei)
	}

	// 按出现顺序输出，位置列表更可读。
	sort.SliceStable(keptIdx, func(x, y int) bool {
		return cands[keptIdx[x]].m.Start < cands[keptIdx[y]].m.Start
	})

	// RawHits 是经过规则校验的原始命中总数（在置信度/tentative 过滤、区间消歧与
	// 指纹聚合/位置折叠之前）；指纹失败（col.Err()!=nil）时已在上方返回，不计数。
	c.RawHits += len(cands)
	if len(keptIdx) == 0 {
		e.scanJSChunk(c, source, path, text, meta, opt)
		return
	}
	spans := jsonValueSpans(text)
	var ranges [][2]int
	if isHTMLChunk(meta, source, path) {
		ranges = scriptRanges(text)
	}
	ti := indexText(text)
	var rsc rawSnippetCache
	var pc posCursor

	for _, ki := range keptIdx {
		k := cands[ki]
		raw := text[k.m.Start:k.m.End]
		line, col := pc.lineCol(text, ti, k.m.Start)
		ctx := ""
		if !opt.NoContext {
			if meta.Part == string(domain.PartReqURL) {
				if meta.ReqURL != "" {
					ctx = clipContext(strings.TrimSpace(meta.ReqMethod+" "+meta.ReqURL), opt.ContextWidth)
				}
			} else {
				ctx = rawSnippetWidth(text, k.m.Start, ti, &rsc, opt.ContextWidth)
			}
		}
		c.addHit(source, path, jsonPathAt(spans, k.m.Start), line, col, k.r, k.m, raw, ctx, meta, ranges, k.fp)
		if c.err != nil {
			return
		}
	}
	e.scanJSChunk(c, source, path, text, meta, opt)
}

// backtrackBudget 约束被拒候选内层回溯的总工作量：bytesLeft 为可再扫描的
// 子串总字节数，stepsLeft 为回溯搜索次数。两者任一耗尽即停止内层挖掘，
// 保证大输入下回溯总代价 O(len(text)) 量级，不出现 O(n²) 爆炸。
type backtrackBudget struct {
	bytesLeft int
	stepsLeft int
}

const maxBacktrackDepth = 6

// maxBacktrackSpan 被拒候选 span 超过此长度不再内层挖掘（校验器成本随 span 增长，
// 大 span 递归挖掘会放大为超线性；数字/凭据类真内层远小于此上限）。
const maxBacktrackSpan = 2048

// collectRuleMatches 收集单条规则在文本中的全部命中：
// 初始 FindAll 非重叠候选逐个校验；被拒候选在其 span 内继续搜索内层候选
// （有界回溯，深度/字节/步数三重上限），避免长候选吞掉内层真命中（A-H3）。
// 内层命中按规则 InnerConfidenceCap 封顶置信并标记 embedded。
func (e *Engine) collectRuleMatches(text string, r *rule.Rule, budget *backtrackBudget, minMatchLen int) []candidate {
	var out []candidate
	type seenKey struct {
		start, end int
		norm       string
	}
	var seen map[seenKey]bool
	add := func(m *rule.Match, inner bool) {
		if m == nil || m.Start < 0 || m.End > len(text) || m.End <= m.Start {
			return
		}
		key := seenKey{m.Start, m.End, m.Normalized}
		if seen[key] {
			return
		}
		if seen == nil {
			seen = map[seenKey]bool{}
		}
		seen[key] = true
		mm := *m
		mm.Tentative = mm.Tentative || r.Tier == rule.TierC
		if inner && r.InnerConfidenceCap > 0 && mm.Confidence > r.InnerConfidenceCap {
			mm.Confidence = r.InnerConfidenceCap
		}
		// 批次 5：宽松规则统一处理（不靠各规则 Validate 自写降级）。
		// 封顶为取 min：与表达式 40 / 占位 32 / InnerConfidenceCap 等既有
		// 逐条降级只取更低者，不叠加扣分、不抬升已降级项。
		// Loose 蕴含 Tentative（与既有 TierC 语义对齐，HideTentative 一并隐藏）。
		if r.Loose {
			mm.Loose = true
			mm.Tentative = true
			if mm.Confidence > rule.LooseConfidenceCap {
				mm.Confidence = rule.LooseConfidenceCap
			}
			// Meta["loose"] 是 loose 标记的持久化通道：domain/store 无需改
			// schema 即可随 Meta 落库，批次 2/3 从 Meta 或本字段读取。
			if mm.Meta == nil {
				mm.Meta = map[string]string{}
			} else {
				cp := make(map[string]string, len(mm.Meta)+1)
				for k, v := range mm.Meta {
					cp[k] = v
				}
				mm.Meta = cp
			}
			mm.Meta["loose"] = "1"
		}
		if inner {
			if mm.Meta == nil {
				mm.Meta = map[string]string{}
			} else {
				cp := make(map[string]string, len(mm.Meta)+1)
				for k, v := range mm.Meta {
					cp[k] = v
				}
				mm.Meta = cp
			}
			if mm.Meta["embedded"] == "" {
				mm.Meta["embedded"] = "1"
			}
		}
		out = append(out, candidate{r: r, m: mm})
	}
	if r.ValidateAll != nil {
		all := r.Pattern.FindAllStringSubmatchIndex(text, -1)
		for _, m := range r.ValidateAll(text, all) {
			add(m, false)
		}
		return out
	}
	if r.Validate == nil {
		return nil // 坏规则已在 New 时记录并告警，不 panic
	}
	perRuleBytes := len(text) + 64*1024
	var visit func(idx []int, inner bool, depth int)
	visit = func(idx []int, inner bool, depth int) {
		if len(idx) < 2 || idx[0] < 0 || idx[1] > len(text) || idx[1] <= idx[0] {
			return
		}
		if m := r.Validate(text, idx); m != nil {
			add(m, inner)
			return
		}
		// 被拒候选：span 内继续搜索（从候选起点+1 开始，避免原地循环）。
		// 内层窗口字节数小于规则最小 match rune 数时不可能容纳内层命中
		// （字节数 >= rune 数），直接跳过（如 USCC 定长 18 的被拒候选）。
		if depth >= maxBacktrackDepth || idx[1]-idx[0] > maxBacktrackSpan ||
			idx[1]-idx[0]-1 < minMatchLen {
			return
		}
		if inner {
			if budget.stepsLeft <= 0 {
				return
			}
			budget.stepsLeft--
		}
		start := idx[0] + 1
		if start >= idx[1] {
			return
		}
		subLen := idx[1] - start
		if subLen > perRuleBytes || subLen > budget.bytesLeft || budget.stepsLeft <= 0 {
			return
		}
		perRuleBytes -= subLen
		budget.bytesLeft -= subLen
		budget.stepsLeft--
		sub := text[start:idx[1]]
		for _, si := range r.Pattern.FindAllStringSubmatchIndex(sub, -1) {
			// si 是 FindAll 新分配的切片，就地平移坐标避免逐候选再分配。
			for j, v := range si {
				if v >= 0 {
					si[j] = v + start
				}
			}
			visit(si, true, depth+1)
		}
	}
	for _, idx := range r.Pattern.FindAllStringSubmatchIndex(text, -1) {
		visit(idx, false, 0)
	}
	return out
}

// decodeFormBody 按 form-urlencoded 语义逐段解码（%XX 与 +），
// 解码失败的段保留原文；返回是否发生变化。
func decodeFormBody(text string) (string, bool) {
	if !strings.ContainsAny(text, "%+") {
		return text, false
	}
	segs := strings.Split(text, "&")
	changed := false
	for i, seg := range segs {
		name, val, hasEq := strings.Cut(seg, "=")
		dn, err1 := url.QueryUnescape(name)
		dv, err2 := url.QueryUnescape(val)
		if err1 != nil || err2 != nil {
			continue
		}
		if hasEq {
			segs[i] = dn + "=" + dv
		} else {
			segs[i] = dn
		}
		if segs[i] != seg {
			changed = true
		}
	}
	if !changed {
		return text, false
	}
	return strings.Join(segs, "&"), true
}

func clipContext(s string, maxRunes int) string {
	if maxRunes <= 0 {
		maxRunes = 110
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	if maxRunes <= 1 {
		return "…"
	}
	return string(r[:maxRunes-1]) + "…"
}

// ScanText 是扫描单个纯文本片段的便捷方法。
func (e *Engine) ScanText(c *Collector, source, text string) {
	e.ScanChunk(c, source, "", text)
}

// rawSnippetCache 缓存同一行的原始文本与 rune 起始偏移，避免大量命中同一长行时 O(m²)。
type rawSnippetCache struct {
	valid     bool
	ls, le    int
	line      string
	leadTrim  int
	runes     []rune
	runeStart []int
}

func buildRawSnippetLine(text string, ls, le int) rawSnippetCache {
	raw := text[ls:le]
	lead := len(raw) - len(strings.TrimLeft(raw, " \t"))
	trail := len(raw)
	for trail > lead && (raw[trail-1] == ' ' || raw[trail-1] == '\t' || raw[trail-1] == '\r') {
		trail--
	}
	line := raw[lead:trail]
	c := rawSnippetCache{valid: true, ls: ls, le: le, line: line, leadTrim: lead}
	for i, r := range line {
		c.runes = append(c.runes, r)
		c.runeStart = append(c.runeStart, i)
	}
	c.runeStart = append(c.runeStart, len(line))
	return c
}

// rawSnippet 截取命中所在行的原始上下文片段（保留换行外原文，不做内容掩码）。
func rawSnippetWidth(text string, start int, ti textIndex, cache *rawSnippetCache, contextWidth int) string {
	ls, le := ti.lineBoundsIn(text, start)
	if ls < 0 {
		ls = 0
	}
	if le > len(text) {
		le = len(text)
	}
	var c rawSnippetCache
	if cache != nil && cache.valid && cache.ls == ls && cache.le == le {
		c = *cache
	} else {
		c = buildRawSnippetLine(text, ls, le)
		if cache != nil {
			*cache = c
		}
	}
	if c.line == "" {
		return ""
	}
	width := contextWidth
	if width <= 0 {
		width = 110
	}
	r := c.runes
	if len(r) <= width {
		return c.line
	}
	relByte := start - (ls + c.leadTrim)
	if relByte < 0 {
		relByte = 0
	}
	if relByte > len(c.line) {
		relByte = len(c.line)
	}
	center := len(r)
	if n := len(c.runeStart); n > 0 {
		center = sort.Search(n-1, func(i int) bool { return c.runeStart[i] >= relByte })
		if center > len(r) {
			center = len(r)
		}
	}
	lo := center - width/3
	if lo < 0 {
		lo = 0
	}
	hi := lo + width
	if hi > len(r) {
		hi = len(r)
		lo = hi - width
		if lo < 0 {
			lo = 0
		}
	}
	out := string(r[lo:hi])
	if lo > 0 {
		out = "…" + out
	}
	if hi < len(r) {
		out += "…"
	}
	return out
}

// intervalSet 已保留候选的有序区间集合（两两不重叠）。
// 通过「起点小于区间终点的最大起点区间」判断是否重叠：若该区间的 End > 目标
// Start 则重叠；否则由两两不重叠可知更早区间也不可能相交。O(log n) 查询/插入。
type intervalSet struct {
	root *intervalNode
}

type intervalNode struct {
	start, end int
	prio       uint64
	left       *intervalNode
	right      *intervalNode
}

func intervalPrio(start int) uint64 {
	// 随机优先级：确定性散列可被离线构造命中偏移使优先级单调、treap 退化为链表；
	// 随机源使退化概率可忽略（rand/v2 全局源并发安全）。
	return rand.Uint64()
}

func (s *intervalSet) insert(start, end int) {
	s.root = insertInterval(s.root, &intervalNode{start: start, end: end, prio: intervalPrio(start)})
}

func insertInterval(n, x *intervalNode) *intervalNode {
	if n == nil {
		return x
	}
	if x.start < n.start {
		n.left = insertInterval(n.left, x)
		if n.left.prio > n.prio {
			n = rotateRight(n)
		}
	} else {
		n.right = insertInterval(n.right, x)
		if n.right.prio > n.prio {
			n = rotateLeft(n)
		}
	}
	return n
}

func rotateRight(n *intervalNode) *intervalNode {
	l := n.left
	n.left = l.right
	l.right = n
	return l
}

func rotateLeft(n *intervalNode) *intervalNode {
	r := n.right
	n.right = r.left
	r.left = n
	return r
}

// predecessorEnd 返回起点 < key 的区间中「起点最大者」的 End；不存在返回 (0,false)。
func (s *intervalSet) predecessorEnd(key int) (int, bool) {
	n := s.root
	var (
		end int
		ok  bool
	)
	for n != nil {
		if n.start < key {
			end, ok = n.end, true
			n = n.right
		} else {
			n = n.left
		}
	}
	return end, ok
}

func (s *intervalSet) overlaps(start, end int) bool {
	predEnd, ok := s.predecessorEnd(end)
	return ok && predEnd > start
}

// textIndex 是一次 chunk 内预计算的行索引（SEC-2：避免每个命中从文本开头
// 线性数换行导致 O(命中数 × 文本长度)）。行分隔同时认 \n、\r\n 与纯 \r。
type textIndex struct {
	lineStarts []int // 每行起始偏移（升序，首个为 0）
	lineEnds   []int // 每行结束偏移（不含行分隔符）
}

func indexText(text string) textIndex {
	ti := textIndex{lineStarts: []int{0}}
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\r':
			ti.lineEnds = append(ti.lineEnds, i)
			if i+1 < len(text) && text[i+1] == '\n' {
				i++
			}
			ti.lineStarts = append(ti.lineStarts, i+1)
		case '\n':
			ti.lineEnds = append(ti.lineEnds, i)
			ti.lineStarts = append(ti.lineStarts, i+1)
		}
	}
	ti.lineEnds = append(ti.lineEnds, len(text))
	return ti
}

// lineIndexOf 返回偏移所在行下标（0-based）。
func (ti textIndex) lineIndexOf(off int) int {
	n := sort.Search(len(ti.lineStarts), func(i int) bool { return ti.lineStarts[i] > off }) - 1
	if n < 0 {
		return 0
	}
	if n >= len(ti.lineStarts) {
		return len(ti.lineStarts) - 1
	}
	return n
}

// lineColIn 返回 1-based 行号与列号（列按 rune 计）。
func (ti textIndex) lineColIn(text string, off int) (line, col int) {
	if off < 0 {
		off = 0
	}
	if off > len(text) {
		off = len(text)
	}
	n := ti.lineIndexOf(off)
	ls := ti.lineStarts[n]
	col = utf8.RuneCountInString(text[ls:off]) + 1
	return n + 1, col
}

// posCursor 按命中起点递增顺序增量计算行号/列号（SEC-2）。
type posCursor struct {
	valid     bool
	lineStart int
	countedTo int
	runes     int
}

func (pc *posCursor) lineCol(text string, ti textIndex, off int) (line, col int) {
	if off < 0 {
		off = 0
	}
	if off > len(text) {
		off = len(text)
	}
	n := ti.lineIndexOf(off)
	ls := ti.lineStarts[n]
	if pc.valid && pc.lineStart == ls && off >= pc.countedTo {
		pc.runes += utf8.RuneCountInString(text[pc.countedTo:off])
	} else {
		pc.runes = utf8.RuneCountInString(text[ls:off])
		pc.lineStart = ls
		pc.valid = true
	}
	pc.countedTo = off
	return n + 1, pc.runes + 1
}

func (ti textIndex) lineBoundsIn(text string, start int) (ls, lineEnd int) {
	if start < 0 {
		start = 0
	}
	if start > len(text) {
		start = len(text)
	}
	n := ti.lineIndexOf(start)
	return ti.lineStarts[n], ti.lineEnds[n]
}

// Collector 汇总多次 ScanChunk 的命中，按指纹去重。
//
// 统计契约：
//   - RawHits:       通过规则校验的原始命中总数（过滤/消歧/聚合之前，不受
//     MinConfidence/HideTentative 与位置上限影响）；
//   - EffectiveHits: 经过置信度/tentative 过滤与区间消歧后的有效命中数
//     （= Σ Finding.Count，不受位置上限影响）；
//   - Finding.Count: 该指纹的有效命中数（不因 Locations 上限 20 而失真）；
//   - Finding.Locations: 实际保存的位置（≤20），超出时 LocationsTruncated=true。
type Collector struct {
	mu            sync.Mutex
	opt           Options
	byFP          map[string]*Finding
	rawByFP       map[string]int
	order         []string
	RawHits       int
	EffectiveHits int
	Chunks        int
	sources       map[string]struct{}
	SourceList    []string
	// Warnings 收集扫描过程中分析器产生的非致命告警（如 JS 语法错误容错、超深 AST 截断），
	// 按字符串去重；供上层（service/runner）合并进任务 Warnings 持久化。
	Warnings []string
	warnSet  map[string]struct{}
	err      error
	// jsCanon/jsBareFP 记录端点归一化键到代表指纹，用于把裸字符串引用
	// 合并进同文件已有请求端点（或反之），不重复输出 POST+UNKNOWN 两条。
	jsCanon  map[string]string
	jsBareFP map[string]bool
}

func NewCollector(opt Options) *Collector {
	return &Collector{
		opt: opt, byFP: map[string]*Finding{},
		rawByFP: map[string]int{}, sources: map[string]struct{}{},
		warnSet: map[string]struct{}{},
	}
}

const maxCollectorWarnings = 256

// addWarning 去重追加一条非致命分析告警（上限 256 条防止异常输入产生海量不同告警）。
func (c *Collector) addWarning(w string) {
	w = strings.TrimSpace(w)
	if w == "" || len(c.Warnings) >= maxCollectorWarnings {
		return
	}
	if c.warnSet == nil {
		c.warnSet = map[string]struct{}{}
	}
	if _, ok := c.warnSet[w]; ok {
		return
	}
	c.warnSet[w] = struct{}{}
	c.Warnings = append(c.Warnings, w)
}

// Err 返回扫描过程中首个指纹/内部错误；非 nil 时该次扫描结果不可用（fail closed）。
func (c *Collector) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func (c *Collector) AddSource(s string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.addSourceLocked(s)
}

func (c *Collector) addSourceLocked(s string) {
	if c.sources == nil {
		c.sources = map[string]struct{}{}
	}
	if _, ok := c.sources[s]; ok {
		return
	}
	c.sources[s] = struct{}{}
	c.SourceList = append(c.SourceList, s)
}

func (c *Collector) addHit(source, path, jsonPath string, line, col int, r *rule.Rule, m rule.Match, raw, ctx string, meta ChunkMeta, ranges [][2]int, fp string) {
	if c.err != nil {
		return
	}
	norm := m.Normalized
	if norm == "" {
		norm = raw
	}
	c.EffectiveHits++
	f, ok := c.byFP[fp]
	if !ok {
		f = &Finding{
			Fingerprint: fp,
			RuleID:      r.ID,
			Type:        r.Name,
			Tier:        string(r.Tier),
			Description: r.Description,
			Value:       raw,
			Normalized:  norm,
			Confidence:  m.Confidence,
			Tentative:   m.Tentative,
			Loose:       m.Loose,
			Placeholder: m.Meta != nil && m.Meta["placeholder"] == "1",
			Meta:        m.Meta,
		}
		c.byFP[fp] = f
		c.order = append(c.order, fp)
	} else if m.Confidence > f.Confidence {
		f.Confidence = m.Confidence
		f.Value = raw
		f.Normalized = norm
		f.Tentative = m.Tentative
		f.Loose = m.Loose
		// 分类字段跟随高置信条目（同指纹跨规则/跨版本合并时不保留旧分类）。
		f.RuleID = r.ID
		f.Type = r.Name
		f.Tier = string(r.Tier)
		f.Description = r.Description
		// Meta/Placeholder 属于证据字段，必须跟随高置信条目，
		// 否则先出现的低置信命中会覆盖关键词提示等可解释信息。
		f.Meta = m.Meta
		f.Placeholder = m.Meta != nil && m.Meta["placeholder"] == "1"
	}
	f.Count++
	if len(f.Locations) < maxLocationsPerFinding {
		part := partForMatch(meta, source, path, ranges, m.Start)
		loc := Location{
			Source:     source,
			Path:       path,
			JSONPath:   jsonPath,
			Line:       line,
			Column:     col,
			Context:    ctx,
			Part:       part,
			ReqMethod:  meta.ReqMethod,
			ReqURL:     meta.ReqURL,
			RespStatus: meta.RespStatus,
			MimeType:   meta.MimeType,
		}
		if meta.EntryIndex != nil {
			v := *meta.EntryIndex
			loc.EntryIndex = &v
		}
		if meta.ByteBase != nil {
			v := *meta.ByteBase + int64(m.Start)
			loc.ByteOffset = &v
		}
		f.Locations = append(f.Locations, loc)
	} else {
		f.LocationsTruncated = true
	}
}

// Findings 返回按置信度降序排列的去重结果。
func (c *Collector) Findings() []*Finding {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*Finding, 0, len(c.order))
	for _, fp := range c.order {
		f := c.byFP[fp]
		if c.rawByFP != nil {
			f.RawCount = c.rawByFP[fp]
		}
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Confidence != b.Confidence {
			return a.Confidence > b.Confidence
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		if a.Tier != b.Tier {
			return a.Tier < b.Tier
		}
		return a.RuleID < b.RuleID
	})
	return out
}
