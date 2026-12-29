package report

import (
	"encoding/csv"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"cormorant/internal/engine"
)

// RenderCSV 输出与 GUI/CLI 统一的报告 CSV（UTF-8 BOM）。
// Raw-First：直接输出报告中的原始 Finding 值、上下文与请求 URL，不做脱敏；
// 保留 CSV 标准转义（encoding/csv）与电子表格公式注入防护（SEC-14）。
func RenderCSV(w io.Writer, rep *Report) error {
	return renderCSV(w, rep)
}

func renderCSV(w io.Writer, rep *Report) error {
	if rep == nil {
		rep = &Report{}
	}
	if _, err := w.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	header := []string{
		"级别", "类型", "规则ID", "置信度", "出现次数", "值", "标记", "出处",
		"Finding指纹", "位置序号", "位置总数", "位置截断状态", "计数状态",
		"部位", "条目索引", "请求方法", "请求URL", "响应状态", "MIME类型",
		"JSON路径", "行", "列", "字节偏移",
		// B21 补齐证据链列（追加在末尾，不改变既有列序）：上下文/描述/元数据。
		"上下文", "描述", "元数据",
		// 批次 5 追加：宽松线索标记与报告分区（同样只追加，不动既有列序）。
		"宽松线索", "报告分区",
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, finding := range rep.Findings {
		if finding == nil {
			continue
		}
		flags := findingFlags(finding)
		looseText, sectionText := "否", "发现"
		if finding.Loose {
			looseText, sectionText = "是", "线索（待确认）"
		}
		countText := findingCountText(finding)
		truncState := "未截断"
		countState := "已知"
		if finding.CountUnknown {
			truncState = "未知"
			countState = "未知"
		} else {
			if finding.LocationsTruncated || finding.Count > len(finding.Locations) {
				truncState = "已截断"
			}
			if finding.LocationsTruncatedUnknown {
				truncState = "未知"
			}
		}
		base := []string{
			csvCell(finding.Tier),
			csvCell(finding.Type),
			csvCell(finding.RuleID),
			strconv.Itoa(finding.Confidence),
			countText,
			csvCellMultiline(finding.Value),
			csvCell(strings.Join(flags, "、")),
		}
		if len(finding.Locations) == 0 {
			// 无位置时同样严格输出 len(header) 列：出处留空（index 7），
			// 指纹(index 8)、位置序号留空(index 9)、位置总数 "0"(index 10)、
			// 截断/计数状态(index 11/12) 之后的位置明细列（13..22）全部留空。
			row := append(append([]string{}, base...), "")
			row = append(row,
				csvCell(finding.Fingerprint), "", "0", truncState, countState,
			)
			for len(row) < len(header)-5 {
				row = append(row, "")
			}
			row = append(row, "", csvCellMultiline(finding.Description), csvCellMultiline(metaText(finding.Meta)), looseText, sectionText)
			if err := cw.Write(row); err != nil {
				return err
			}
			continue
		}
		for i, loc := range finding.Locations {
			entryIdx := ""
			if loc.EntryIndex != nil {
				entryIdx = strconv.Itoa(*loc.EntryIndex)
			}
			byteOff := ""
			if loc.ByteOffset != nil {
				byteOff = strconv.FormatInt(*loc.ByteOffset, 10)
			}
			status := ""
			if loc.RespStatus != 0 {
				status = strconv.Itoa(loc.RespStatus)
			}
			lineNo, colNo := "", ""
			if loc.Line > 0 {
				lineNo = strconv.Itoa(loc.Line)
			}
			if loc.Column > 0 {
				colNo = strconv.Itoa(loc.Column)
			}
			row := append(append([]string{}, base...), csvCell(reportLocationText(loc)))
			row = append(row,
				csvCell(finding.Fingerprint),
				strconv.Itoa(i+1),
				strconv.Itoa(len(finding.Locations)),
				truncState,
				countState,
				csvCell(loc.Part),
				entryIdx,
				csvCell(loc.ReqMethod),
				csvCell(loc.ReqURL),
				status,
				csvCell(loc.MimeType),
				csvCell(loc.JSONPath),
				lineNo,
				colNo,
				byteOff,
				csvCellMultiline(loc.Context),
				csvCellMultiline(finding.Description),
				csvCellMultiline(metaText(finding.Meta)),
				looseText,
				sectionText,
			)
			if err := cw.Write(row); err != nil {
				return err
			}
		}
	}
	cw.Flush()
	return cw.Error()
}

func reportDisplayValue(s string) string {
	s = SanitizeDisplay(s)
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " ")
}

// metaText 把 Meta 渲染为 k=v 列表（键排序，完整保留原始值）。
func metaText(meta map[string]string) string {
	if len(meta) == 0 {
		return ""
	}
	keys := make([]string, 0, len(meta))
	for k := range meta {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+meta[k])
	}
	return strings.Join(parts, "; ")
}

// csvCell 做 CSV 单元格文本规范化与公式注入缓解（不修改敏感值字符内容）。
func csvCell(s string) string {
	return csvFormulaGuard(reportDisplayValue(s))
}

// csvCellMultiline 与 csvCell 相同，但保留值内换行（CSV 引号可承载多行，
// Raw-First 完整原始内容不压平，B21）；控制/双向字符仍中和。
func csvCellMultiline(s string) string {
	return csvFormulaGuard(SanitizeDisplay(s))
}

// csvFormulaGuard 缓解电子表格公式注入：跳过 ASCII/Unicode 空白与 BOM 前缀后
// 以 = + - @ 或制表/回车开头的单元格前置单引号（B21）。
func csvFormulaGuard(s string) string {
	if s == "" {
		return s
	}
	trimmed := strings.TrimLeftFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || r == '\uFEFF'
	})
	if trimmed == "" {
		return s
	}
	switch trimmed[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

func reportLocationText(loc engine.Location) string {
	parts := make([]string, 0, 4)
	if loc.Source != "" {
		parts = append(parts, SanitizeDisplay(loc.Source))
	}
	if loc.Path != "" {
		parts = append(parts, SanitizeDisplay(loc.Path))
	}
	if loc.JSONPath != "" {
		parts = append(parts, SanitizeDisplay(loc.JSONPath))
	}
	if loc.Part != "" && loc.Part != "text" {
		parts = append(parts, SanitizeDisplay(loc.Part))
	}
	s := strings.Join(parts, " · ")
	if loc.Line > 0 {
		s += fmt.Sprintf(" 第%d行第%d列", loc.Line, loc.Column)
	}
	httpParts := make([]string, 0, 3)
	if loc.ReqMethod != "" || loc.ReqURL != "" {
		httpParts = append(httpParts, reportDisplayValue(strings.TrimSpace(loc.ReqMethod+" "+loc.ReqURL)))
	}
	if loc.RespStatus != 0 {
		httpParts = append(httpParts, strconv.Itoa(loc.RespStatus))
	}
	if loc.MimeType != "" {
		httpParts = append(httpParts, reportDisplayValue(loc.MimeType))
	}
	if len(httpParts) > 0 {
		s += " · " + strings.Join(httpParts, " · ")
	}
	if loc.ByteOffset != nil {
		s += fmt.Sprintf(" 字节偏移%d", *loc.ByteOffset)
	}
	return s
}
