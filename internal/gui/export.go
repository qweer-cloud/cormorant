//go:build windows

package gui

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"cormorant/internal/engine"
	"cormorant/internal/report"
)

// createExportFile 以最小权限创建导出文件（SEC-10）：POSIX 0600，Windows 由
// 目录继承 ACL 控制；文件已存在时同样收紧到 0600（POSIX）。
func createExportFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" {
		if cerr := os.Chmod(path, 0o600); cerr != nil {
			_ = f.Close()
			return nil, cerr
		}
	}
	return f, nil
}

// cellText 把不可信文本中和为可安全展示的单元格文本（控制字符/双向文本 → 空格，
// 换行折叠为空格），用于 GUI 单行表格与详情字段展示（不做敏感值掩码）。
func cellText(s string) string {
	s = report.SanitizeDisplay(s)
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

// csvSafe 缓解电子表格公式注入（SEC-14）：以 = + - @ 或制表/回车开头的单元格
// 在 Excel 等工具中可能被当作公式执行，前置单引号使其保持纯文本。
func csvSafe(s string) string {
	if s == "" {
		return s
	}
	trimmed := strings.TrimLeft(s, " \t")
	if trimmed == "" {
		return s
	}
	switch trimmed[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

// ExportCSV 导出统一报告 CSV（Raw-First：包含完整原始值与请求 URL，不做脱敏）。
func ExportCSV(findings []*engine.Finding, path string) error {
	rep := &report.Report{Version: "export", GeneratedAt: "", Findings: findings}
	f, err := createExportFile(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return report.RenderCSV(f, rep)
}

func findingFlagsCSV(f *engine.Finding) []string {
	flags := make([]string, 0, 4)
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

func findingCountCSV(f *engine.Finding) string {
	if f.CountUnknown {
		return "未知"
	}
	return strconv.Itoa(f.Count)
}

func displayValue(f *engine.Finding) string {
	if f == nil {
		return ""
	}
	return report.SanitizeDisplay(f.Value)
}

// httpSummaryText 返回位置 HTTP 语义的展示文本（已做展示层中和）；
// 普通文本/文件没有该语义时返回空串。
func httpSummaryText(loc engine.Location) string {
	var parts []string
	if loc.ReqMethod != "" || loc.ReqURL != "" {
		parts = append(parts, cellText(strings.TrimSpace(loc.ReqMethod+" "+loc.ReqURL)))
	}
	if loc.RespStatus != 0 {
		parts = append(parts, strconv.Itoa(loc.RespStatus))
	}
	if loc.MimeType != "" {
		parts = append(parts, cellText(loc.MimeType))
	}
	return strings.Join(parts, " · ")
}

func firstLocation(f *engine.Finding) string {
	if len(f.Locations) == 0 {
		return ""
	}
	return locationText(f.Locations[0])
}

func locationText(loc engine.Location) string {
	parts := make([]string, 0, 4)
	if loc.Source != "" {
		parts = append(parts, cellText(loc.Source))
	}
	if loc.Path != "" {
		parts = append(parts, cellText(loc.Path))
	}
	if loc.JSONPath != "" {
		parts = append(parts, cellText(loc.JSONPath))
	}
	if loc.Part != "" && loc.Part != "text" {
		parts = append(parts, cellText(loc.Part))
	}
	s := strings.Join(parts, " · ")
	if loc.Line > 0 {
		s += fmt.Sprintf(" 第%d行第%d列", loc.Line, loc.Column)
	}
	if http := httpSummaryText(loc); http != "" {
		s += " · " + http
	}
	if loc.ByteOffset != nil {
		s += fmt.Sprintf(" 字节偏移%d", *loc.ByteOffset)
	}
	return s
}

// ExportDir 选择目录后按格式给出导出文件路径。文件名带导出时间戳，
// 同目录重复导出不静默覆盖旧报告（B23）；同秒冲突时追加序号。
func ExportDir(dir string, formatIndex int, findings []*engine.Finding) (string, error) {
	exts := map[int]string{0: ".csv", 1: ".json", 2: ".md", 3: ".html"}
	ext, ok := exts[formatIndex]
	if !ok {
		return "", fmt.Errorf("未知导出格式: %d", formatIndex)
	}
	base := "cormorant-report-" + time.Now().Format("20060102-150405")
	path := filepath.Join(dir, base+ext)
	for i := 2; ; i++ {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			return path, nil
		} else if err != nil {
			return path, nil
		}
		path = filepath.Join(dir, fmt.Sprintf("%s-%d%s", base, i, ext))
	}
}
