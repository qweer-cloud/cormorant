package sqlite

import (
	"testing"
	"time"
)

// S2 回归：固定宽度时间序列化（UTC + 9 位小数秒）。
//
// RFC3339Nano 尾零截断会在整秒/非整秒混排时颠倒字符串序与时间序
// （P1.2 复审 S2 复现："10:00:00Z" > "10:00:00.5Z"），定宽布局消除该问题。

// TestFormatTimeFixedWidth 整秒 / 毫秒 / 纳秒均为定宽输出。
func TestFormatTimeFixedWidth(t *testing.T) {
	cases := []struct {
		name string
		t    time.Time
		want string
	}{
		{
			name: "整秒",
			t:    time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC),
			want: "2026-12-22T10:00:00.000000000Z",
		},
		{
			name: "毫秒",
			t:    time.Date(2026, 12, 22, 10, 0, 0, 500000000, time.UTC),
			want: "2026-12-22T10:00:00.500000000Z",
		},
		{
			name: "纳秒",
			t:    time.Date(2026, 12, 22, 10, 0, 0, 123456789, time.UTC),
			want: "2026-12-22T10:00:00.123456789Z",
		},
	}
	for _, c := range cases {
		got := formatTime(c.t)
		if got != c.want {
			t.Errorf("%s: formatTime = %q, want %q", c.name, got, c.want)
		}
		if len(got) != 30 {
			t.Errorf("%s: 输出必须 30 字符定宽，实际 %d (%q)", c.name, len(got), got)
		}
	}
}

// TestFormatTimeStringOrderMatchesTimeOrder 审查报告复现序列：
// 整秒与带小数时间戳混排，字符串序必须与时间序一致。
// （旧 RFC3339Nano 下 base="…00Z" > base+0.5s="…00.5Z"，字典序颠倒。）
func TestFormatTimeStringOrderMatchesTimeOrder(t *testing.T) {
	base := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	times := []time.Time{
		base.Add(2 * time.Second),               // 10:00:02.000000000
		base.Add(1500 * time.Millisecond),       // 10:00:01.500000000
		base.Add(time.Second + time.Nanosecond), // 10:00:01.000000001
		base.Add(1999999999 * time.Nanosecond),  // 10:00:01.999999999
		base,                                    // 10:00:00.000000000（整秒，修复前与 .5 混排会颠倒）
		base.Add(500 * time.Millisecond),        // 10:00:00.500000000
	}

	for i := 0; i < len(times); i++ {
		for j := i + 1; j < len(times); j++ {
			si, sj := formatTime(times[i]), formatTime(times[j])
			if times[i].Before(times[j]) && !(si < sj) {
				t.Errorf("时间序 %v < %v 但字符串序 %q >= %q", times[i], times[j], si, sj)
			}
			if times[j].Before(times[i]) && !(sj < si) {
				t.Errorf("时间序 %v < %v 但字符串序 %q >= %q", times[j], times[i], sj, si)
			}
			if times[i].Equal(times[j]) && si != sj {
				t.Errorf("同一时刻序列化不一致: %q vs %q", si, sj)
			}
		}
	}
}

// TestFormatTimeTimezoneNormalized 同一时刻不同时区输入 → 同一字符串。
func TestFormatTimeTimezoneNormalized(t *testing.T) {
	utc := time.Date(2026, 12, 22, 10, 0, 0, 123456789, time.UTC)
	loc8 := time.FixedZone("UTC+8", 8*3600)
	locm5 := time.FixedZone("UTC-5", -5*3600)
	same1 := time.Date(2026, 12, 22, 18, 0, 0, 123456789, loc8) // 与 utc 同一时刻
	same2 := time.Date(2026, 12, 22, 5, 0, 0, 123456789, locm5) // 与 utc 同一时刻

	want := formatTime(utc)
	if formatTime(same1) != want {
		t.Errorf("UTC+8 输入序列化不一致: %q vs %q", formatTime(same1), want)
	}
	if formatTime(same2) != want {
		t.Errorf("UTC-5 输入序列化不一致: %q vs %q", formatTime(same2), want)
	}
}

// TestParseTimeRoundTrip 往返精度与旧格式宽进兼容。
func TestParseTimeRoundTrip(t *testing.T) {
	ns := []int{0, 500000000, 1, 123456789, 999999999}
	for _, n := range ns {
		orig := time.Date(2026, 12, 22, 10, 0, 0, n, time.UTC)
		got, err := parseTime(formatTime(orig))
		if err != nil {
			t.Fatalf("parseTime(%q): %v", formatTime(orig), err)
		}
		if !got.Equal(orig) {
			t.Errorf("往返精度丢失: %v -> %v", orig, got)
		}
	}
	// 旧 RFC3339Nano 变宽格式（尾零截断）仍可读取（宽进）。
	for _, legacy := range []string{
		"2026-12-22T10:00:00Z",
		"2026-12-22T10:00:00.5Z",
		"2026-12-22T18:00:00+08:00",
	} {
		if _, err := parseTime(legacy); err != nil {
			t.Errorf("旧格式 %q 应可解析: %v", legacy, err)
		}
	}
}
