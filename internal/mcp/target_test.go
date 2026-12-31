package mcp

import "testing"

func TestNormalizeAndInferTarget(t *testing.T) {
	cases := map[string]string{
		"jwgl.example.edu.cn":          "example.edu.cn",
		"https://a.b.example.com.cn": "example.com.cn",
		"ZZULI.EDU.CN":               "example.edu.cn",
		"192.168.1.10:8080":          "192.168.1.10",
	}
	for in, want := range cases {
		if got := normalizeTarget(in); got != want {
			t.Errorf("normalizeTarget(%q)=%q want %q", in, got, want)
		}
	}
	if got := inferTarget([]string{"C:/work/example.edu.cn_SRC挖洞/js"}, nil); got != "example.edu.cn" {
		t.Errorf("infer dir=%q", got)
	}
	if got := inferTarget(nil, []InlineInput{{Path: "x.har", Text: `{"url":"https://jwgl.example.edu.cn/a.do"}`}}); got != "example.edu.cn" {
		t.Errorf("infer har=%q", got)
	}
	if got := inferTarget(nil, []InlineInput{{Path: "x", Text: `https://a.example.com/ https://b.other.com/`}}); got != "" {
		t.Errorf("infer ambiguous=%q want empty", got)
	}
}

func TestTargetToolsClaimUnassigned(t *testing.T) {
	e := newMCPTestEnv(t, mcpTestEnvOpts{})
	// 未声明且无法推断：进 unassigned，不丢扫描。
	out := e.callOK("analyze", map[string]any{
		"inputs": []map[string]any{{"path": "a.js", "text": `fetch("/api/users/list")`}},
		"wait":   true,
	})
	if out["target"] != "unassigned" {
		t.Fatalf("target=%v want unassigned: %+v", out["target"], out)
	}
	if ctx, ok := out["context"].(map[string]any); !ok || ctx["current_target"] != "unassigned" {
		t.Fatalf("context header missing: %+v", out["context"])
	}
	st := e.callOK("set_target", map[string]any{"target": "jwgl.example.edu.cn", "note": "进度:已扫JS"})
	if st["target"] != "example.edu.cn" || st["claimed_tasks"] != float64(1) {
		t.Fatalf("set_target=%+v", st)
	}
	lt := e.callOK("list_targets", map[string]any{})
	items, _ := lt["items"].([]any)
	found := false
	for _, it := range items {
		m := it.(map[string]any)
		if m["target"] == "example.edu.cn" && m["current"] == true {
			found = true
		}
	}
	if !found {
		t.Fatalf("list_targets=%+v", lt)
	}
	gc := e.callOK("get_context", map[string]any{})
	if gc["target"] != "example.edu.cn" || gc["note"] != "进度:已扫JS" {
		t.Fatalf("get_context=%+v", gc)
	}
	// 绑定后串目标拦截：显式不同 target 直接拒绝。
	e.mustErrCode("analyze", map[string]any{
		"target": "other.edu.cn",
		"inputs": []map[string]any{{"path": "b.js", "text": `fetch("/api/x/list")`}},
		"wait":   true,
	}, "INVALID_ARGUMENT")
}
