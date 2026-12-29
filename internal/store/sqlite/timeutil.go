package sqlite

import (
	"database/sql"
	"fmt"
	"time"
)

// 时间以 UTC + 固定 9 位小数秒（纳秒精度）文本落库：
// "2006-01-02T15:04:05.000000000Z"（30 字符定宽）。
//
// 定宽保证字典序 == 时间序。RFC3339Nano 会截断尾随零——整秒
// "…10:00:00Z" 与非整秒 "…10:00:00.5Z" 混排时字符串序与时间序颠倒
// （P1.2 复审 S2），ORDER BY 与 Prune(at < ?) 会得出错误结果。
// 读取兼容旧 RFC3339Nano 变宽格式（parseTime 宽进、formatTime 严出）。

// timeLayout 固定宽度时间布局：9 位小数秒 + 字面 Z（formatTime 先转 UTC）。
const timeLayout = "2006-01-02T15:04:05.000000000Z07:00"

func formatTime(t time.Time) string {
	return t.UTC().Format(timeLayout)
}

func formatTimeNowUTC() string {
	return formatTime(time.Now())
}

// formatTimePtr 可空时间 → NULL / 文本。
func formatTimePtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return formatTime(*t)
}

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, fmt.Errorf("sqlite: 时间字段为空")
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("sqlite: 解析时间 %q: %w", s, err)
	}
	return t, nil
}

// scanTimePtr 扫描可空时间列。
func scanTimePtr(ns sql.NullString) (*time.Time, error) {
	if !ns.Valid || ns.String == "" {
		return nil, nil
	}
	t, err := parseTime(ns.String)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// nullStr 空字符串落 NULL（用于 TaskID 历史指针等）。
func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func strOrEmpty(ns sql.NullString) string {
	if !ns.Valid {
		return ""
	}
	return ns.String
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func intToBool(n int) bool { return n != 0 }

func int64PtrOrNil(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

func intPtrOrNil(p *int) any {
	if p == nil {
		return nil
	}
	return *p
}

func toInt64Ptr(ns sql.NullInt64) *int64 {
	if !ns.Valid {
		return nil
	}
	v := ns.Int64
	return &v
}

func toIntPtr(ns sql.NullInt64) *int {
	if !ns.Valid {
		return nil
	}
	v := int(ns.Int64)
	return &v
}
