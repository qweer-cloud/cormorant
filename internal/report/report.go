// Package report 负责把扫描结果渲染为文本、Markdown、JSON、CSV 或 HTML。
//
// Raw-First：所有渲染函数直接输出传入 Report 中的原始值与上下文，不做自动脱敏；
// 保留 HTML 转义、JSON 编码、CSV 转义/公式注入防护、Markdown 转义以及终端/GUI
// 控制字符与双向文本中和（SEC-5，属于展示安全而非脱敏）。
package report

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"cormorant/internal/engine"
)

// httpSummary 返回位置的 HTTP 语义摘要（方法/URL/状态码/MIME），
// 非 HTTP 来源（纯文本/文件）返回空串，不伪造字段。
// httpSummaryCompact 供紧凑表格使用：只保留方法/状态码/MIME，不展开长 URL。
func httpSummaryCompact(loc engine.Location) string {
	var parts []string
	if loc.ReqMethod != "" {
		parts = append(parts, loc.ReqMethod)
	}
	if loc.RespStatus != 0 {
		parts = append(parts, strconv.Itoa(loc.RespStatus))
	}
	if loc.MimeType != "" {
		parts = append(parts, loc.MimeType)
	}
	return strings.Join(parts, " · ")
}

func httpSummary(loc engine.Location) string {
	var parts []string
	if loc.ReqMethod != "" || loc.ReqURL != "" {
		parts = append(parts, strings.TrimSpace(loc.ReqMethod+" "+loc.ReqURL))
	}
	if loc.RespStatus != 0 {
		parts = append(parts, strconv.Itoa(loc.RespStatus))
	}
	if loc.MimeType != "" {
		parts = append(parts, loc.MimeType)
	}
	return strings.Join(parts, " · ")
}

type Stats struct {
	Sources int `json:"sources"`
	Chunks  int `json:"chunks"`
	// RawHits 通过规则校验的原始命中总数（置信度/tentative 过滤之前）。
	RawHits int `json:"raw_hits"`
	// EffectiveHits 完整扫描（或历史数据已知部分）的有效命中数；
	// 会话快照截断时仍表示完整扫描统计，不等于当前可见 Finding 的合计。
	EffectiveHits int `json:"effective_hits"`
	// Findings 当前报告实际可见（已展示）的 Finding 数；TotalFindings 为截断前
	// 完整扫描的 Finding 数（正常无截断时两者相等）。
	Findings      int `json:"findings"`
	TotalFindings int `json:"total_findings"`
	// VisibleEffectiveHits 当前可见 Finding 的 Σ Finding.Count（受快照截断影响）。
	VisibleEffectiveHits int `json:"visible_effective_hits"`
	// Truncated 表示会话快照因容量上限被截断，当前 Finding 明细不完整。
	Truncated                bool `json:"truncated"`
	DroppedFindingCount      int  `json:"dropped_finding_count,omitempty"`
	DroppedEffectiveHitCount int  `json:"dropped_effective_hit_count,omitempty"`
	DroppedRawHitCount       int  `json:"dropped_raw_hit_count,omitempty"`
	// StatsIncomplete 表示历史数据缺少完整命中统计（旧库行 hit_count 未知），
	// EffectiveHits/VisibleEffectiveHits 仅为已知部分之和。
	StatsIncomplete     bool `json:"stats_incomplete,omitempty"`
	UnknownFindingCount int  `json:"unknown_finding_count,omitempty"`
	// LooseFindings 当前可见 Finding 中宽松规则线索（Loose=true）的条数
	// （批次 5）。口径：Findings = 非 loose 条数 + LooseFindings；
	// 渲染 JSON/HTML 时由 normalizeReportSlices 按实际明细重算，
	// 不依赖构建方填写，避免统计与明细不一致。
	LooseFindings int            `json:"loose_findings,omitempty"`
	ByType        map[string]int `json:"by_type,omitempty"`
}

type Report struct {
	Version     string   `json:"version"`
	GeneratedAt string   `json:"generated_at"`
	Warnings    []string `json:"warnings,omitempty"`
	// ResultsDB 是本次扫描结果落库路径（CLI scan 填充；与 MCP 的
	// mcp.db 是两个库，明确告知避免跨入口查不到）。
	ResultsDB string            `json:"results_db,omitempty"`
	Stats     Stats             `json:"stats"`
	Findings  []*engine.Finding `json:"findings"`
}

// findingCountText 返回 Finding 次数展示文本（旧库未知时明确显示未知）。
func findingCountText(f *engine.Finding) string {
	if f == nil {
		return ""
	}
	if f.CountUnknown {
		return "未知"
	}
	return strconv.Itoa(f.Count)
}

// findingLocationCountText 返回位置数量/截断状态展示文本。
func findingLocationCountText(f *engine.Finding) string {
	if f == nil {
		return ""
	}
	if f.CountUnknown || f.LocationsTruncatedUnknown {
		return fmt.Sprintf("%d（截断状态未知）", len(f.Locations))
	}
	if f.LocationsTruncated || f.Count > len(f.Locations) {
		return fmt.Sprintf("%d（共 %d，已截断）", len(f.Locations), f.Count)
	}
	return strconv.Itoa(len(f.Locations))
}

// findingFlags 返回 Finding 标记列表（含旧库统计未知标记）。
func findingFlags(f *engine.Finding) []string {
	flags := make([]string, 0, 5)
	if f.Loose {
		flags = append(flags, "宽松线索")
	}
	if f.Tentative {
		flags = append(flags, "待确认")
	}
	if f.Placeholder {
		flags = append(flags, "占位示例")
	}
	if f.CountUnknown {
		flags = append(flags, "命中次数未知")
	}
	if f.LocationsTruncatedUnknown {
		flags = append(flags, "位置截断状态未知")
	}
	return flags
}

// indexedFinding 携带 Finding 在原报告中的序号（分区后编号不变，
// 明细与出处可交叉引用，统计口径与原报告一致）。
type indexedFinding struct {
	idx int // 0-based 原序号
	f   *engine.Finding
}

// partitionFindings 把明细分为主发现与 loose 线索两区（批次 5），
// 各区内保持原相对顺序。分区只看 Loose 标记：非 loose 的 Tentative
// （如 JS 非请求引用）仍在主区并带“待确认”标记，不与宽松线索混同。
func partitionFindings(findings []*engine.Finding) (main, loose []indexedFinding) {
	for i, f := range findings {
		if f != nil && f.Loose {
			loose = append(loose, indexedFinding{i, f})
		} else {
			main = append(main, indexedFinding{i, f})
		}
	}
	return main, loose
}

// countLoose 统计 loose 线索条数（nil 安全）。
func countLoose(findings []*engine.Finding) int {
	n := 0
	for _, f := range findings {
		if f != nil && f.Loose {
			n++
		}
	}
	return n
}

// normalizeReportSlices 返回报告浅拷贝：nil Findings / nil Locations 归一为非 nil
// 空切片，保证 JSON 与 HTML 内嵌 JSON 序列化为数组（[]）而非 null（前端 .length/
// .forEach 直接可用，外部消费者结构一致）；不修改调用方的切片或 Finding 结构体。
func normalizeReportSlices(rep *Report) *Report {
	if rep == nil {
		return &Report{Findings: []*engine.Finding{}}
	}
	cp := *rep
	cp.Stats.LooseFindings = countLoose(cp.Findings)
	if cp.Findings == nil {
		cp.Findings = []*engine.Finding{}
		return &cp
	}
	needCopy := false
	for _, f := range cp.Findings {
		if f != nil && f.Locations == nil {
			needCopy = true
			break
		}
	}
	if needCopy {
		fs := make([]*engine.Finding, len(cp.Findings))
		for i, f := range cp.Findings {
			if f != nil && f.Locations == nil {
				fc := *f
				fc.Locations = []engine.Location{}
				fs[i] = &fc
			} else {
				fs[i] = f
			}
		}
		cp.Findings = fs
	}
	return &cp
}

// FilteredReport 构造过滤后子集的导出报告：明细为 findings，统计按导出集
// 重算（Findings/ByType/VisibleEffectiveHits），生成时间更新为导出时刻，
// 并在 Warnings 中标注过滤子集与原始条数，避免统计与明细不一致（B23）。
// Sources/Chunks/RawHits/EffectiveHits 保留完整扫描口径（标注中说明）。
// Raw-First：值与上下文原样保留，不做脱敏。
func FilteredReport(base *Report, findings []*engine.Finding, filterNote string) *Report {
	out := &Report{Findings: findings}
	if out.Findings == nil {
		out.Findings = []*engine.Finding{}
	}
	origTotal := 0
	if base != nil {
		out.Version = base.Version
		out.Warnings = append([]string(nil), base.Warnings...)
		out.Stats = base.Stats
		origTotal = len(base.Findings)
	}
	out.GeneratedAt = time.Now().Format(time.RFC3339)
	out.Stats.Findings = len(findings)
	out.Stats.ByType = map[string]int{}
	visible := 0
	for _, f := range findings {
		if f == nil {
			continue
		}
		out.Stats.ByType[f.Type]++
		if !f.CountUnknown {
			visible += f.Count
		}
	}
	out.Stats.VisibleEffectiveHits = visible
	out.Stats.LooseFindings = countLoose(findings)
	note := fmt.Sprintf("本报告为过滤后子集：原始 %d 条，导出 %d 条", origTotal, len(findings))
	if filterNote != "" {
		note += "（" + filterNote + "）"
	}
	note += "；来源/片段/原始命中/完整有效命中为完整扫描口径，条数与类型汇总按导出集重算"
	out.Warnings = append(out.Warnings, note)
	return out
}

// RenderJSON 直接输出带缩进的原始报告 JSON（不转义 HTML 字符，避免 & < > 变样）。
func RenderJSON(w io.Writer, rep *Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(normalizeReportSlices(rep))
}

// RenderMarkdown 输出带出处的 Markdown 报告（Raw-First：值与上下文为原始内容）。
func RenderMarkdown(w io.Writer, rep *Report) error {
	return renderMarkdown(w, rep)
}

func renderMarkdown(w io.Writer, rep *Report) (err error) {
	if rep == nil {
		rep = &Report{}
	}
	bw := bufio.NewWriter(w)
	defer func() {
		if ferr := bw.Flush(); err == nil {
			err = ferr
		}
	}()

	fmt.Fprintln(bw, "# Cormorant 敏感信息扫描报告")
	fmt.Fprintln(bw)
	fmt.Fprintf(bw, "- 版本: v%s\n", escapeMD(rep.Version))
	fmt.Fprintf(bw, "- 生成时间: %s\n", escapeMD(rep.GeneratedAt))
	if rep.Stats.Truncated || rep.Stats.StatsIncomplete {
		total := rep.Stats.TotalFindings
		if total < rep.Stats.Findings {
			total = rep.Stats.Findings
		}
		if rep.Stats.Truncated {
			fmt.Fprintf(bw, "- 扫描范围: %d 个来源 / %d 个片段；原始命中 %d 处，完整有效命中 %d 处，当前显示 %d / %d 条（可见有效命中 %d 处）\n\n",
				rep.Stats.Sources, rep.Stats.Chunks, rep.Stats.RawHits, rep.Stats.EffectiveHits, rep.Stats.Findings, total, rep.Stats.VisibleEffectiveHits)
			fmt.Fprintf(bw, "> **注意：会话快照因容量上限被截断**：仅展示 %d / %d 条 Finding（丢弃 %d 条，其中有效命中 %d 处、原始命中 %d 处）；当前可见有效命中 %d 处，完整扫描有效命中 %d 处。\n\n",
				rep.Stats.Findings, total, rep.Stats.DroppedFindingCount, rep.Stats.DroppedEffectiveHitCount, rep.Stats.DroppedRawHitCount, rep.Stats.VisibleEffectiveHits, rep.Stats.EffectiveHits)
		} else {
			fmt.Fprintf(bw, "- 扫描范围: %d 个来源 / %d 个片段；原始命中 %d 处，有效命中的已知部分 %d 处；显示 %d 条\n\n",
				rep.Stats.Sources, rep.Stats.Chunks, rep.Stats.RawHits, rep.Stats.EffectiveHits, rep.Stats.Findings)
		}
		if rep.Stats.StatsIncomplete {
			fmt.Fprintf(bw, "> **注意：历史数据不完整**：%d 条旧记录缺少完整命中统计，有效命中总数仅统计已知部分（%d 处）。\n\n",
				rep.Stats.UnknownFindingCount, rep.Stats.EffectiveHits)
		}
	} else {
		fmt.Fprintf(bw, "- 扫描范围: %d 个来源 / %d 个片段；原始命中 %d 处，有效命中 %d 处，去重后 %d 条\n\n",
			rep.Stats.Sources, rep.Stats.Chunks, rep.Stats.RawHits, rep.Stats.EffectiveHits, rep.Stats.Findings)
	}

	if len(rep.Warnings) > 0 {
		fmt.Fprintln(bw, "## 解析告警")
		fmt.Fprintln(bw)
		for _, w := range rep.Warnings {
			fmt.Fprintf(bw, "- %s\n", escapeMD(w))
		}
		fmt.Fprintln(bw)
	}

	// 明细是否为空以实际 Findings 为准，不以 Stats.Findings 判定，
	// 统计与明细不一致时不得隐藏明细（B19）。
	if len(rep.Findings) == 0 {
		if rep.Stats.Truncated {
			fmt.Fprintln(bw, "当前快照因容量上限被截断，未包含可展示的 Finding 明细。")
		} else {
			fmt.Fprintln(bw, "未发现敏感信息。")
		}
		if rep.ResultsDB != "" {
			fmt.Fprintf(bw, "已写入库 results_db: %s\n", rep.ResultsDB)
		}
		return nil
	}

	fmt.Fprintln(bw, "## 类型汇总")
	fmt.Fprintln(bw)
	fmt.Fprintln(bw, "| 类型 | 条数 |")
	fmt.Fprintln(bw, "| --- | ---: |")
	for _, it := range sortedCounts(rep.Stats.ByType) {
		fmt.Fprintf(bw, "| %s | %d |\n", escapeMD(it.k), it.v)
	}
	fmt.Fprintln(bw)

	// 批次 5：loose 线索单独分区，不与高置信发现混排；无 loose 时
	// 输出与旧版一致。编号保留原序号，统计口径：总数 = 明细 + 线索。
	mainFindings, looseFindings := partitionFindings(rep.Findings)
	if len(looseFindings) > 0 {
		fmt.Fprintf(bw, "- 其中线索（待确认）: %d 条（宽松规则命中，置信已封顶，单独分区于文末，不计入高置信发现）\n\n", len(looseFindings))
	}
	writeMDTable := func(list []indexedFinding) {
		fmt.Fprintln(bw, "| # | 类型 | 规则 | 级别 | 置信度 | 值 | 次数 | 标记 |")
		fmt.Fprintln(bw, "| ---: | --- | --- | --- | ---: | --- | ---: | --- |")
		for _, it := range list {
			f := it.f
			flags := findingFlags(f)
			// 值不包裹反引号：转义后的 \* 在普通文本中会正确渲染，
			// 放在代码跨度内反而会原样显示反斜杠。
			fmt.Fprintf(bw, "| %d | %s | `%s` | %s | %d | %s | %s | %s |\n",
				it.idx+1, escapeMD(f.Type), escapeCodeSpan(f.RuleID), escapeMD(f.Tier), f.Confidence, escapeMD(f.Value), findingCountText(f), strings.Join(flags, "、"))
		}
		fmt.Fprintln(bw)
	}

	fmt.Fprintln(bw, "## 明细")
	fmt.Fprintln(bw)
	if len(mainFindings) == 0 {
		fmt.Fprintln(bw, "（无高置信发现，全部为下方线索。）")
		fmt.Fprintln(bw)
	} else {
		writeMDTable(mainFindings)
	}
	if len(looseFindings) > 0 {
		fmt.Fprintln(bw, "## 线索（待确认）")
		fmt.Fprintln(bw)
		fmt.Fprintln(bw, "以下为宽松规则（内网域名 / 服务器路径 / 报错堆栈等）命中，天然易误报、置信已封顶，只作线索，人工核实前不计入确认发现。")
		fmt.Fprintln(bw)
		writeMDTable(looseFindings)
	}

	writeMDLocations := func(list []indexedFinding) {
		for _, it := range list {
			i, f := it.idx, it.f
			fmt.Fprintf(bw, "### [%d] %s（`%s`，置信度 %d，出现 %s 处）\n\n", i+1, escapeMD(f.Type), escapeCodeSpan(f.RuleID), f.Confidence, findingCountText(f))
			for _, loc := range f.Locations {
				where := loc.Source
				if loc.Path != "" {
					where += " · " + loc.Path
				}
				if loc.JSONPath != "" {
					where += " · " + loc.JSONPath
				}
				if loc.Line > 0 {
					where += fmt.Sprintf("（第 %d 行第 %d 列）", loc.Line, loc.Column)
				}
				if http := httpSummary(loc); http != "" {
					where += " · " + http
				}
				if loc.ByteOffset != nil {
					where += fmt.Sprintf(" · 字节偏移 %d", *loc.ByteOffset)
				}
				fmt.Fprintf(bw, "- %s\n", escapeMD(where))
				if loc.Context != "" {
					fmt.Fprintf(bw, "  > %s\n", escapeMD(loc.Context))
				}
			}
			if !f.CountUnknown && !f.LocationsTruncatedUnknown {
				if extra := f.Count - len(f.Locations); extra > 0 {
					fmt.Fprintf(bw, "- … 另有 %d 处相同值已折叠（位置仅保存前 %d 处，Count=%d 为完整有效命中数）\n", extra, len(f.Locations), f.Count)
				}
			} else if f.CountUnknown {
				fmt.Fprintf(bw, "- … 历史数据缺少完整命中统计，无法还原真实命中次数/位置截断状态\n")
			}
			fmt.Fprintln(bw)
		}
	}

	fmt.Fprintln(bw, "## 出处")
	fmt.Fprintln(bw)
	if len(mainFindings) == 0 {
		fmt.Fprintln(bw, "（无）")
		fmt.Fprintln(bw)
	} else {
		writeMDLocations(mainFindings)
	}
	if len(looseFindings) > 0 {
		fmt.Fprintln(bw, "## 线索（待确认）出处")
		fmt.Fprintln(bw)
		writeMDLocations(looseFindings)
	}
	if rep.ResultsDB != "" {
		fmt.Fprintf(bw, "已写入库 results_db: %s\n", rep.ResultsDB)
	}
	return nil
}

// escapeMD 转义 Markdown 特殊字符并中和控制/双向文本，所有字段一律当纯文本。
func escapeMD(s string) string {
	s = sanitizeTerminal(s)
	s = strings.ReplaceAll(s, `\`, `\\`)    // 先转义反斜杠，避免吃掉后续转义
	s = strings.ReplaceAll(s, "&", "&amp;") // & 先于 < > 转义，避免实体被解释（B21）
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, "[", `\[`)
	s = strings.ReplaceAll(s, "]", `\]`)
	s = strings.ReplaceAll(s, "`", "\\`")
	s = strings.ReplaceAll(s, "*", `\*`)
	s = strings.ReplaceAll(s, "_", `\_`)
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

// escapeCodeSpan 用于 Markdown 行内代码跨度：反引号替换为单引号避免提前闭合，
// 其余字符保留字面量（不引入反斜杠转义）。
func escapeCodeSpan(s string) string {
	s = sanitizeTerminal(s)
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "`", "'")
	return s
}

// SanitizeDisplay 中和不可信文本中的 C0/C1 控制字符、ANSI 转义起始、双向文本
// 控制符与行/段分隔符，供终端、Markdown、HTML 与 GUI 展示层统一使用（SEC-5）。
// 保留 \n 与 \t 作为格式字符。该函数只做终端/显示安全中和，不做任何敏感值掩码。
func SanitizeDisplay(s string) string {
	return sanitizeTerminal(s)
}

// sanitizeTerminal 把不可信文本中的控制字符与双向文本控制符转为可见空白，防止
// 恶意 HAR 内容通过 ANSI 转义序列改写终端标题、伪造彩色输出（D5），或通过
// RLO/LRO/RLI/LRI/FSI/PDI 等双向控制符造成视觉欺骗（Trojan Source，SEC-5）。
// 保留 \n 与 \t 作为格式字符。
func sanitizeTerminal(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '\n', '\t':
			return r
		}
		if isUnsafeDisplayRune(r) {
			return ' '
		}
		return r
	}, s)
}

// isUnsafeDisplayRune 报告 rune 是否属于展示层必须中和的不可见/控制字符：
// C0、DEL、C1、双向文本标记与嵌入/覆盖/隔离控制符、行/段分隔符、零宽与 BOM 字符。
func isUnsafeDisplayRune(r rune) bool {
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return true
	}
	switch r {
	case 0x00AD, // SOFT HYPHEN
		0x061C,                 // ARABIC LETTER MARK (ALM)
		0x200B, 0x200C, 0x200D, // ZWSP / ZWNJ / ZWJ
		0x200E, 0x200F, // LRM / RLM
		0x2028, 0x2029, // LINE / PARAGRAPH SEPARATOR
		0x202A, 0x202B, 0x202C, 0x202D, 0x202E, // LRE / RLE / PDF / LRO / RLO
		0x2060, 0x2066, 0x2067, 0x2068, 0x2069, // WORD JOINER / LRI / RLI / FSI / PDI
		0xFEFF: // BOM / ZWNBSP
		return true
	}
	return false
}

// sanitizingWriter 包裹底层 writer，对所有终端输出统一过滤控制字符。
// 有状态：跨 Write 分片的多字节 UTF-8 字符尾部字节被暂存，与下一片拼接后
// 再过滤，避免 bufio 分片边界把中文/emoji 损坏为 U+FFFD（B19）。
type sanitizingWriter struct {
	w       io.Writer
	pending []byte
}

func (sw *sanitizingWriter) Write(p []byte) (int, error) {
	data := p
	if len(sw.pending) > 0 {
		data = append(sw.pending, p...)
		sw.pending = nil
	}
	// 末尾不完整 UTF-8 序列（最多 3 字节）暂存待下一片。
	hold := 0
	for i := 1; i <= 3 && i <= len(data); i++ {
		if !utf8.FullRune(data[len(data)-i:]) {
			hold = i
		}
	}
	if hold > 0 {
		sw.pending = append([]byte(nil), data[len(data)-hold:]...)
		data = data[:len(data)-hold]
	}
	if len(data) > 0 {
		if _, err := sw.w.Write([]byte(sanitizeTerminal(string(data)))); err != nil {
			return 0, err
		}
	}
	return len(p), nil // 已消费全部输入字节，即使过滤后变短
}

// flush 写出暂存的尾部字节（不完整序列按 U+FFFD 中和）。
func (sw *sanitizingWriter) flush() error {
	if len(sw.pending) == 0 {
		return nil
	}
	data := sw.pending
	sw.pending = nil
	_, err := sw.w.Write([]byte(sanitizeTerminal(string(data))))
	return err
}

// RenderText 直接输出供人阅读的原始文本清单（不做脱敏）。
// 写失败返回错误，不得吞掉（B19）。
func RenderText(w io.Writer, rep *Report) error {
	return renderText(w, rep)
}

func renderText(w io.Writer, rep *Report) (err error) {
	if rep == nil {
		rep = &Report{}
	}
	sw := &sanitizingWriter{w: w}
	bw := bufio.NewWriter(sw)
	defer func() {
		if ferr := bw.Flush(); err == nil {
			err = ferr
		}
		if ferr := sw.flush(); err == nil {
			err = ferr
		}
	}()

	fmt.Fprintf(bw, "Cormorant v%s · 敏感信息提取内核\n", rep.Version)
	if rep.Stats.Truncated || rep.Stats.StatsIncomplete {
		total := rep.Stats.TotalFindings
		if total < rep.Stats.Findings {
			total = rep.Stats.Findings
		}
		if rep.Stats.Truncated {
			fmt.Fprintf(bw, "扫描 %d 个来源 / %d 个片段 · 原始命中 %d 处 · 完整有效命中 %d 处 · 当前可见有效命中 %d 处 → 显示 %d / %d 条\n",
				rep.Stats.Sources, rep.Stats.Chunks, rep.Stats.RawHits, rep.Stats.EffectiveHits, rep.Stats.VisibleEffectiveHits, rep.Stats.Findings, total)
			fmt.Fprintf(bw, "警告：会话快照因容量上限被截断，仅展示 %d / %d 条 Finding（丢弃 %d 条：有效命中 %d 处、原始命中 %d 处）。\n",
				rep.Stats.Findings, total, rep.Stats.DroppedFindingCount, rep.Stats.DroppedEffectiveHitCount, rep.Stats.DroppedRawHitCount)
		} else {
			fmt.Fprintf(bw, "扫描 %d 个来源 / %d 个片段 · 原始命中 %d 处 · 有效命中的已知部分 %d 处 → 显示 %d 条\n",
				rep.Stats.Sources, rep.Stats.Chunks, rep.Stats.RawHits, rep.Stats.EffectiveHits, rep.Stats.Findings)
		}
		if rep.Stats.StatsIncomplete {
			fmt.Fprintf(bw, "警告：历史数据不完整，%d 条旧记录缺少完整命中统计，有效命中仅统计已知部分（%d 处）。\n", rep.Stats.UnknownFindingCount, rep.Stats.EffectiveHits)
		}
		fmt.Fprintln(bw)
	} else {
		fmt.Fprintf(bw, "扫描 %d 个来源 / %d 个片段 · 原始命中 %d 处 · 有效命中 %d 处 → 去重后 %d 条\n\n",
			rep.Stats.Sources, rep.Stats.Chunks, rep.Stats.RawHits, rep.Stats.EffectiveHits, rep.Stats.Findings)
	}

	if len(rep.Warnings) > 0 {
		for _, w := range rep.Warnings {
			fmt.Fprintf(bw, "解析告警: %s\n", w)
		}
		fmt.Fprintln(bw)
	}

	if len(rep.Findings) == 0 {
		if rep.Stats.Truncated {
			fmt.Fprintln(bw, "当前快照因容量上限被截断，未包含可展示的 Finding 明细。")
		} else {
			fmt.Fprintln(bw, "未发现敏感信息。")
		}
		if rep.ResultsDB != "" {
			fmt.Fprintf(bw, "已写入库 results_db: %s\n", rep.ResultsDB)
		}
		return nil
	}

	// 批次 5：loose 线索单独分区；无 loose 时输出与旧版一致，编号保留原序号。
	mainFindings, looseFindings := partitionFindings(rep.Findings)
	if len(looseFindings) > 0 {
		fmt.Fprintf(bw, "其中线索（待确认）%d 条（宽松规则命中，置信已封顶，单独分区于文末）\n\n", len(looseFindings))
		fmt.Fprintf(bw, "== 发现（%d 条）==\n\n", len(mainFindings))
		if len(mainFindings) == 0 {
			fmt.Fprintln(bw, "（无高置信发现）")
			fmt.Fprintln(bw)
		}
	}
	ordered := append(append([]indexedFinding{}, mainFindings...), looseFindings...)
	hasTentative, hasPlaceholder := false, false
	for pos, it := range ordered {
		i, f := it.idx, it.f
		if len(looseFindings) > 0 && f.Loose && pos == len(mainFindings) {
			fmt.Fprintf(bw, "== 线索（待确认）（%d 条）==\n\n", len(looseFindings))
		}
		flags := []string{
			fmt.Sprintf("置信度 %d", f.Confidence),
			f.Tier + " 类",
		}
		if f.Loose {
			flags = append(flags, "宽松线索")
		}
		if f.Tentative {
			flags = append(flags, "待确认")
			hasTentative = true
		}
		if f.Placeholder {
			flags = append(flags, "占位示例")
			hasPlaceholder = true
		}
		if f.CountUnknown {
			flags = append(flags, "命中次数未知（历史数据）")
		}
		if f.LocationsTruncatedUnknown {
			flags = append(flags, "位置截断状态未知（历史数据）")
		}
		fmt.Fprintf(bw, "[%d] %s (%s) · %s · 出现 %s 处\n", i+1, f.Type, f.RuleID, strings.Join(flags, " · "), findingCountText(f))
		fmt.Fprintf(bw, "    值: %s\n", f.Value)
		if extra := formatMeta(f.Meta); extra != "" {
			fmt.Fprintf(bw, "    注: %s\n", extra)
		}
		for j, loc := range f.Locations {
			branch, pad := "├─", "│  "
			if j == len(f.Locations)-1 {
				branch, pad = "└─", "   "
			}
			where := loc.Source
			if loc.Path != "" {
				where += " · " + loc.Path
			}
			if loc.JSONPath != "" {
				where += " · " + loc.JSONPath
			}
			if loc.Line > 0 {
				where += fmt.Sprintf(" 第 %d 行第 %d 列", loc.Line, loc.Column)
			}
			if http := httpSummary(loc); http != "" {
				where += " · " + http
			}
			if loc.ByteOffset != nil {
				where += fmt.Sprintf(" · 字节偏移 %d", *loc.ByteOffset)
			}
			fmt.Fprintf(bw, "    %s %s\n", branch, where)
			if loc.Context != "" {
				fmt.Fprintf(bw, "    %s %s\n", pad, loc.Context)
			}
		}
		if !f.CountUnknown && !f.LocationsTruncatedUnknown {
			if extra := f.Count - len(f.Locations); extra > 0 {
				fmt.Fprintf(bw, "    … 另有 %d 处相同值已折叠（位置仅保存前 %d 处，Count=%d 为完整有效命中数）\n", extra, len(f.Locations), f.Count)
			}
		} else if f.CountUnknown {
			fmt.Fprintln(bw, "    … 历史数据缺少完整命中统计，无法还原真实命中次数/位置截断状态")
		}
		fmt.Fprintln(bw)
	}

	fmt.Fprintf(bw, "按类型: %s\n", formatByType(rep.Stats.ByType))
	if hasTentative {
		fmt.Fprintln(bw, "提示: 标记“待确认”的是低置信线索（内网域名 / 服务器路径 / 报错堆栈），请人工核实；可用 --min-confidence 或 --hide-tentative 过滤。")
	}
	if hasPlaceholder {
		fmt.Fprintln(bw, "提示: 标记“占位示例”的常见于示例域名或占位符，通常不是真实泄漏，可用 --min-confidence 60 过滤。")
	}
	if rep.ResultsDB != "" {
		fmt.Fprintf(bw, "已写入库 results_db: %s\n", rep.ResultsDB)
	}
	return nil
}

func formatMeta(meta map[string]string) string {
	if len(meta) == 0 {
		return ""
	}
	keys := make([]string, 0, len(meta))
	for k := range meta {
		if k == "placeholder" || k == "hint" || k == "loose" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+meta[k])
	}
	return strings.Join(parts, " ")
}

type countItem struct {
	k string
	v int
}

func sortedCounts(m map[string]int) []countItem {
	list := make([]countItem, 0, len(m))
	for k, v := range m {
		list = append(list, countItem{k, v})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].v != list[j].v {
			return list[i].v > list[j].v
		}
		return list[i].k < list[j].k
	})
	return list
}

func formatByType(m map[string]int) string {
	parts := make([]string, 0, len(m))
	for _, it := range sortedCounts(m) {
		parts = append(parts, fmt.Sprintf("%s %d", it.k, it.v))
	}
	return strings.Join(parts, " · ")
}
