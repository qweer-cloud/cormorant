package mcp

import (
	"fmt"
	"strings"
	"testing"
)

// 合成样本（非 agent 真实 49 文件批）：6 个真实请求端点 + 61 条引用类，
// 验证默认折叠后接口列表只剩真实端点，召回与噪声可量化。
func TestSyntheticSampleReferenceFolding(t *testing.T) {
	e := newMCPTestEnv(t, mcpTestEnvOpts{})
	var b strings.Builder
	for i := 0; i < 6; i++ {
		fmt.Fprintf(&b, "fetch(\"/api/real%d/list\");\n", i)
	}
	for i := 0; i < 25; i++ {
		fmt.Fprintf(&b, "var s%d=\"/api/bare%d/list\";\n", i, i)
	}
	for i := 0; i < 18; i++ {
		fmt.Fprintf(&b, "location.href=\"/api/loc%d/list\";\n", i)
	}
	for i := 0; i < 18; i++ {
		fmt.Fprintf(&b, "var c%d={url:\"/api/cfg%d/list\"};\n", i, i)
	}
	e.callOK("analyze", map[string]any{
		"target": "example.edu.cn",
		"inputs": []map[string]any{{"path": "sample.js", "text": b.String()}},
		"wait":   true,
	})
	def := e.callOK("list_findings", map[string]any{
		"target": "*", "rule_ids": []string{"js_api_endpoint"}, "limit": 200,
	})
	all := e.callOK("list_findings", map[string]any{
		"target": "*", "rule_ids": []string{"js_api_endpoint"}, "limit": 200,
		"include_references": true,
	})
	defItems, _ := def["items"].([]any)
	allItems, _ := all["items"].([]any)
	hidden, _ := def["references_hidden"].(float64)
	t.Logf("synthetic sample: total=%d default=%d references_hidden=%.0f", len(allItems), len(defItems), hidden)
	real := 0
	for _, it := range defItems {
		m := it.(map[string]any)
		if v, _ := m["value"].(string); strings.Contains(v, "/api/real") {
			real++
		}
	}
	if real != 6 {
		t.Fatalf("real recall=%d/6 default=%d total=%d", real, len(defItems), len(allItems))
	}
	if len(defItems) != 6 {
		t.Fatalf("default list should fold references: default=%d hidden=%.0f total=%d", len(defItems), hidden, len(allItems))
	}
}
