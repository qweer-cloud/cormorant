package jsanalyzer

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestCoreJSDeepNestingNoStackOverflow 构造 30,000 层与 50,000 层超深嵌套输入，
// 断言分析器正常返回、不触发 Go stack overflow、且深度保护产生受控告警、
// 超深语句之后的浅层正常请求调用仍被提取。
func TestCoreJSDeepNestingNoStackOverflow(t *testing.T) {
	build := func(kind string, d int) string {
		switch kind {
		case "paren":
			return "fetch(" + strings.Repeat("(", d) + `"/api/deep"` + strings.Repeat(")", d) + ")"
		case "array":
			return "const x = " + strings.Repeat("[", d) + "1" + strings.Repeat("]", d) + `; fetch("/api/after_array")`
		case "object":
			return "const x = " + strings.Repeat("{a:", d) + "1" + strings.Repeat("}", d) + `; fetch("/api/after_obj")`
		case "call":
			return strings.Repeat("f(", d) + "1" + strings.Repeat(")", d) + `; fetch("/api/after_call")`
		case "template":
			return "const x = `" + strings.Repeat("${", d) + "a" + strings.Repeat("}", d) + "`; fetch(\"/api/after_tmpl\")"
		}
		return ""
	}

	for _, tc := range []struct {
		kind  string
		depth int
	}{
		{"paren", 30000},
		{"array", 30000},
		{"object", 30000},
		{"call", 30000},
		{"template", 30000},
		{"paren", 50000},
		{"array", 50000},
	} {
		name := fmt.Sprintf("%s_%d", tc.kind, tc.depth)
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			eps, warns := AnalyzeDetailed([]byte(build(tc.kind, tc.depth)))
			if time.Since(start) > 5*time.Second {
				t.Fatalf("超深输入分析耗时异常过长: %s", time.Since(start))
			}
			// 深度保护输入必须有深度截断告警（模板超深由预解析词法截断兜底）。
			foundDepthWarn := false
			for _, w := range warns {
				if strings.Contains(w, "深度") {
					foundDepthWarn = true
				}
			}
			if !foundDepthWarn {
				t.Fatalf("期望包含深度截断告警，实际 warns=%v (eps=%d)", warns, len(eps))
			}
			// 浅层请求调用点（超深语句之后的独立语句）仍正常提取。
			switch tc.kind {
			case "array":
				found := false
				for _, ep := range eps {
					if ep.URL == "/api/after_array" && ep.Method == "GET" {
						found = true
					}
				}
				if !found {
					t.Fatalf("超深 array 后的浅层 fetch 未提取: %v", summarizeEPS(eps))
				}
			case "template":
				found := false
				for _, ep := range eps {
					if ep.URL == "/api/after_tmpl" {
						found = true
					}
				}
				if !found {
					t.Fatalf("超深 template 后的浅层 fetch 未提取: %v", summarizeEPS(eps))
				}
			case "object":
				found := false
				for _, ep := range eps {
					if ep.URL == "/api/after_obj" && ep.Method == "GET" {
						found = true
					}
				}
				if !found {
					t.Fatalf("超深 object 后的浅层 fetch 未提取: %v", summarizeEPS(eps))
				}
			}
		})
	}
}

// TestCoreJSDeeperrorTreeTraversalSafe 覆盖含语法错误的超深树：触发 collectLeafTokens /
// walkAllASTNodes / collectOriginalShadowScopes / fallbackErrorSegments 路径仍不崩溃。
func TestCoreJSDeeperrorTreeTraversalSafe(t *testing.T) {
	// 超深未闭合对象模式并附带一个局部遮蔽 request 调用，使 a.hasError 为 true。
	src := "const x = " + strings.Repeat("{a:", 4000) + "1" + ";\nfunction f(request){ request({url:\"/api/shadowed_err\"}); }\nfetch(\"/api/recover_err\")"
	eps, warns := AnalyzeDetailed([]byte(src))
	if len(warns) == 0 {
		t.Fatal("语法错误超深片段应返回非空告警")
	}
	for _, ep := range eps {
		if ep.SourceKind == "api_endpoint" && ep.URL == "/api/shadowed_err" {
			t.Fatalf("容错分片恢复在原始位置遮蔽下误报 request: %+v", ep)
		}
	}
}
