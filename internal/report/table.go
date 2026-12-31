package report

import (
	"bufio"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"unicode"

	"cormorant/internal/engine"
)

// RenderTable 输出一行一条的紧凑表格（Raw-First：值不做掩码；表格列宽截断仅为终端排版）。
// 写失败返回错误，不得吞掉（B19）。
func RenderTable(w io.Writer, rep *Report) error {
	return renderTable(w, rep)
}

func renderTable(w io.Writer, rep *Report) (err error) {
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

	fmt.Fprintf(bw, "Cormorant v%s · 表格视图\n", rep.Version)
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

	headers := []string{"#", "类型", "规则", "级", "置信", "次数", "位置", "值", "标记", "首个出处"}
	// 批次 5：loose 线索单独成表，不与高置信发现混排；编号保留原序号。
	mainFindings, looseFindings := partitionFindings(rep.Findings)
	rows := make([][]string, 0, len(mainFindings))
	looseRows := make([][]string, 0, len(looseFindings))
	hasTentative, hasPlaceholder := false, false
	truncatedCells := false
	trunc := func(v string, max int) string {
		out := truncateCell(v, max)
		if out != strings.ReplaceAll(strings.ReplaceAll(v, "\r", " "), "\n", " ") {
			truncatedCells = true
		}
		return out
	}
	for i, f := range rep.Findings {
		if f.Tentative {
			hasTentative = true
		}
		if f.Placeholder {
			hasPlaceholder = true
		}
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
			flags = append(flags, "次数未知")
		}
		if f.LocationsTruncatedUnknown {
			flags = append(flags, "截断未知")
		}
		row := []string{
			fmt.Sprintf("%d", i+1),
			trunc(f.Type, 12),
			f.RuleID,
			f.Tier,
			fmt.Sprintf("%d", f.Confidence),
			findingCountText(f),
			findingLocationCountText(f),
			trunc(f.Value, 28),
			strings.Join(flags, ","),
			trunc(firstWhere(f), 80),
		}
		if f.Loose {
			looseRows = append(looseRows, row)
		} else {
			rows = append(rows, row)
		}
	}

	widths := make([]int, len(headers))
	for j, h := range headers {
		widths[j] = dispWidth(h)
	}
	for _, r := range append(append([][]string{}, rows...), looseRows...) {
		for j, c := range r {
			if dw := dispWidth(c); dw > widths[j] {
				widths[j] = dw
			}
		}
	}
	printRow := func(cells []string) {
		var b strings.Builder
		for j, c := range cells {
			b.WriteString(c)
			if j < len(cells)-1 {
				b.WriteString(strings.Repeat(" ", widths[j]-dispWidth(c)+2))
			}
		}
		fmt.Fprintln(bw, strings.TrimRight(b.String(), " "))
	}
	seps := make([]string, len(headers))
	for j := range seps {
		seps[j] = strings.Repeat("-", widths[j])
	}
	printTable := func(list [][]string) {
		printRow(headers)
		printRow(seps)
		for _, r := range list {
			printRow(r)
		}
	}
	if len(looseRows) > 0 {
		fmt.Fprintf(bw, "发现（%d 条）\n", len(rows))
	}
	if len(rows) > 0 {
		printTable(rows)
	} else if len(looseRows) > 0 {
		fmt.Fprintln(bw, "（无高置信发现）")
	}
	if len(looseRows) > 0 {
		fmt.Fprintln(bw)
		fmt.Fprintf(bw, "线索（待确认）（%d 条，宽松规则命中，置信已封顶）\n", len(looseRows))
		printTable(looseRows)
	}

	fmt.Fprintln(bw)
	if truncatedCells {
		fmt.Fprintln(bw, "注: 表格为紧凑视图，部分值/出处已按列宽截断（…）；完整原始内容见 text/json/csv/md/html 报告。")
	}
	fmt.Fprintf(bw, "按类型: %s\n", formatByType(rep.Stats.ByType))
	if hasTentative {
		fmt.Fprintln(bw, "提示: 标记“待确认”的是低置信线索，请人工核实；可用 --hide-tentative 或 --min-confidence 过滤。")
	}
	if hasPlaceholder {
		fmt.Fprintln(bw, "提示: 标记“占位示例”的常见于示例域名或占位符，可用 --min-confidence 60 过滤。")
	}
	if rep.ResultsDB != "" {
		fmt.Fprintf(bw, "已写入库 results_db: %s\n", rep.ResultsDB)
	}
	return nil
}

func firstWhere(f *engine.Finding) string {
	if len(f.Locations) == 0 {
		return ""
	}
	loc := f.Locations[0]
	source := loc.Source
	// HAR 片段的路径本身足够定位，来源只保留文件名，避免列宽被目录吃掉。
	if loc.Path != "" && source != "" {
		source = filepath.Base(source)
	}
	parts := []string{source}
	if loc.Path != "" {
		parts = append(parts, loc.Path)
	}
	if loc.JSONPath != "" {
		parts = append(parts, loc.JSONPath)
	}
	s := strings.Join(parts, " · ")
	if loc.Line > 0 {
		s += fmt.Sprintf(" 第 %d 行第 %d 列", loc.Line, loc.Column)
	}
	if http := httpSummaryCompact(loc); http != "" {
		s += " · " + http
	}
	if loc.ByteOffset != nil {
		s += fmt.Sprintf(" · 字节偏移 %d", *loc.ByteOffset)
	}
	return s
}

// truncateCell 按显示宽度截断单元格，超出部分用 … 结尾（终端列宽排版，不是脱敏）。
func truncateCell(s string, max int) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	if dispWidth(s) <= max {
		return s
	}
	var b strings.Builder
	w := 0
	for _, r := range s {
		rw := runeWidth(r)
		if w+rw > max-1 {
			break
		}
		b.WriteRune(r)
		w += rw
	}
	return b.String() + "…"
}

// dispWidth 估算字符串在等宽终端里的显示宽度（CJK 等宽字符按 2 计）。
func dispWidth(s string) int {
	w := 0
	for _, r := range s {
		w += runeWidth(r)
	}
	return w
}

func runeWidth(r rune) int {
	switch {
	case r == 0x200B || r == 0xFE0F || r == 0xFEFF:
		return 0
	case r < 0x20 || r == 0x7F:
		return 0
	case r >= 0x1100 && r <= 0x115F: // Hangul Jamo
		return 2
	case r >= 0x2E80 && r <= 0xA4CF: // CJK 部首、汉字、假名等
		return 2
	case r >= 0xAC00 && r <= 0xD7A3: // Hangul 音节
		return 2
	case r >= 0xF900 && r <= 0xFAFF: // CJK 兼容表意文字
		return 2
	case r >= 0xFE30 && r <= 0xFE4F: // CJK 兼容形式
		return 2
	case r >= 0xFF00 && r <= 0xFF60: // 全角 ASCII
		return 2
	case r >= 0xFFE0 && r <= 0xFFE6: // 全角符号
		return 2
	case r >= 0x1F300 && r <= 0x1FAFF: // emoji
		return 2
	case unicode.Is(unicode.Han, r):
		return 2
	}
	return 1
}
