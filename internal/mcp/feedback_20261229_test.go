package mcp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 实机反馈 2026-12-29：PATH_FORBIDDEN 回显 allowed_roots、
// analyze paths/inputs wait 链路、list_findings q 关键词过滤。
func TestFeedback20261229(t *testing.T) {
	root := t.TempDir()
	js := `function load(comboBoxName, paramValue) {
  var url = _webRootPath + "frame/droplist/getDropLists.action";
  var data = {comboBoxName, paramValue};
  jQuery.ajax({type: "POST", url: url, data: data});
}`
	if err := os.WriteFile(filepath.Join(root, "a.js"), []byte(js), 0o600); err != nil {
		t.Fatal(err)
	}
	e := newMCPTestEnv(t, mcpTestEnvOpts{Roots: []string{root}})

	env := e.mustErrCode("analyze", map[string]any{
		"paths": []string{filepath.Join(t.TempDir(), "outside.js")}, "wait": true,
	}, "PATH_FORBIDDEN")
	roots, _ := env.Details["allowed_roots"].([]any)
	if len(roots) != 1 || !strings.Contains(roots[0].(string), filepath.Base(root)) {
		t.Fatalf("allowed_roots 未回显: %v", env.Details)
	}
	if h, _ := env.Details["how_to_enable"].(string); !strings.Contains(h, "--allow-read-root") {
		t.Fatalf("how_to_enable 缺失: %v", env.Details)
	}

	out := e.callOK("analyze", map[string]any{
		"paths": []string{filepath.Join(root, "a.js")}, "wait": true, "wait_timeout_ms": 30000,
	})
	if out["status"] != "completed" {
		t.Fatalf("paths wait 未完成: %v", out)
	}
	tid := out["task_id"].(string)

	out = e.callOK("analyze", map[string]any{
		"inputs": []map[string]any{{"path": "x.js", "text": `$.post("api/save.action",{id:1});`}},
		"wait":   true,
	})
	if out["status"] != "completed" {
		t.Fatalf("inputs wait 未完成: %v", out)
	}

	lf := e.callOK("list_findings", map[string]any{"task_id": tid, "q": "getDropLists", "limit": 50})
	items, _ := lf["items"].([]any)
	if len(items) == 0 {
		t.Fatalf("q=getDropLists 无结果: %v", lf)
	}
	for _, it := range items {
		m := it.(map[string]any)
		// js_api_endpoint 非敏感默认可见；q 不得放行敏感规则 raw。
		if m["rule_id"] != "js_api_endpoint" && m["value"] != nil {
			t.Fatalf("q 过滤不应放行敏感 raw value: %v", m)
		}
	}
	lf = e.callOK("list_findings", map[string]any{"task_id": tid, "q": "不存在的关键词zzz", "limit": 50})
	if n, _ := lf["returned"].(float64); n != 0 {
		t.Fatalf("q 无匹配应返回 0: %v", lf)
	}
}
