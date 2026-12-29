package mcp

import "testing"

// L0 失败分类：固定枚举、不含路径/原文；非 failed 为 nil。
func TestFailReasonCategory(t *testing.T) {
	cases := []struct {
		status, raw string
		warnings    []string
		want        string // 空表示期望 nil
	}{
		{"failed", "interrupted", nil, "interrupted"},
		{"failed", "service: 任务没有可扫描的输入", nil, "no_scannable_input"},
		{"failed", "service: 任务没有可扫描的输入: a.txt: 无可分析内容（二进制/空文件/解析无片段），未计入有效分析文件", nil, "no_scannable_input"},
		{"failed", `读取失败: stat C:\Users\secret\gone.txt: no such file or directory`, nil, "input_not_found"},
		{"failed", "open /home/u/x: permission denied", nil, "permission_denied"},
		{"failed", "service: 资源预算耗尽且无保留输入: input: 资源预算耗尽", nil, "input_too_large"},
		{"failed", "文件超过 64 MB，已跳过", nil, "input_too_large"},
		{"failed", "HAR 解析失败: entries 中没有可扫描内容（所有 entry 为空或损坏）", nil, "parse_error"},
		{"failed", "service: 执行 panic: boom", nil, "internal_error"},
		{"failed", "", nil, "unknown"},
		{"failed", "某种没见过的失败", nil, "unknown"},
		// warnings 参与分类（reason 本身不含原因时）。
		{"failed", "service: 任务没有可扫描的输入", []string{"x: Access is denied"}, "permission_denied"},
		{"completed", "", nil, ""},
		{"cancelled", "cancelled via MCP", nil, ""},
		{"running", "", nil, ""},
		{"pending", "", nil, ""},
	}
	for _, c := range cases {
		got := failReasonCategory(c.status, c.raw, c.warnings)
		if c.want == "" {
			if got != nil {
				t.Errorf("status=%s raw=%q: 期望 nil，实际 %q", c.status, c.raw, *got)
			}
			continue
		}
		if got == nil || *got != c.want {
			t.Errorf("status=%s raw=%q: 期望 %s，实际 %v", c.status, c.raw, c.want, got)
		}
	}
}
