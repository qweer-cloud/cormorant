package jsanalyzer

import "testing"

// 批次 5 端点过滤误杀审计样本矩阵：每行对应 classifyEndpoint 一道过滤，
// 期望分三档——保留（确定端点）、降级保留（Tentative 线索/封顶）、
// 丢弃（纯噪声，误杀面已在代码注释与 report-g5.md 说明）。
func TestEndpointFilterAuditMatrixG5(t *testing.T) {
	cases := []struct {
		name      string
		js        string
		url       string // 期望出现的 URL；空表示期望零端点
		tentative bool   // 期望 Tentative（降级保留）
		maxConf   int    // >0 时置信上限
	}{
		// .json 接口：请求/裸字符串/配置/带查询串都不误杀。
		{"json_request", `fetch("/data/list.json")`, "/data/list.json", false, 0},
		{"json_bare", `const u = "/data/list.json";`, "/data/list.json", true, 59},
		{"json_config", `const c = {url: "/data/list.json"};`, "/data/list.json", true, 59},
		{"json_query", `fetch("/data/list.json?page=1&size=20")`, "/data/list.json?page=1&size=20", false, 0},
		// api. 子域及变体：强信号。
		{"api_subdomain", `fetch("https://api.example.com/users")`, "https://api.example.com/users", false, 0},
		{"api2_subdomain_bare", `const u = "https://api2.example.com/users";`, "https://api2.example.com/users", true, 59},
		{"openapi_subdomain", `fetch("https://openapi.example.com/v1/users")`, "https://openapi.example.com/v1/users", false, 0},
		// 带查询串的接口：查询串不参与扩展名判定，裸引用靠查询串弱信号保留。
		{"query_request", `fetch("/users/list?id=1")`, "/users/list?id=1", false, 0},
		{"query_bare_single_seg", `const u = "/search?keyword=test";`, "/search?keyword=test", true, 59},
		{"query_pdf_export", `fetch("/export/report.pdf?token=abc")`, "/export/report.pdf?token=abc", true, 62},
		// .js 后缀接口：请求/配置降级保留，裸字符串与静态目录仍丢弃。
		{"js_suffix_request", `fetch("/service/user.js")`, "/service/user.js", true, 62},
		{"js_suffix_config", `const c = {url: "/service/user.js"};`, "/service/user.js", true, 59},
		{"js_suffix_bare_dropped", `const u = "/service/user.js";`, "", false, 0},
		{"js_static_request_dropped", `fetch("/static/js/app.js")`, "", false, 0},
		{"js_static_query_dropped", `fetch("/static/app.js?v=123")`, "", false, 0},
		// 静态特征救援：强 API 特征/带参/非 GET 降级保留，纯静态丢弃。
		{"api_pdf", `fetch("/api/export.pdf")`, "/api/export.pdf", true, 62},
		{"assets_api", `fetch("/assets/api/users")`, "/assets/api/users", true, 62},
		{"captcha_png_query", `fetch("/captcha/image.png?t=123")`, "/captcha/image.png?t=123", true, 62},
		{"upload_png_post", `axios.post("/upload/avatar.png", fd)`, "/upload/avatar.png", true, 62},
		{"static_png_dropped", `fetch("/assets/img/a.png")`, "", false, 0},
		{"static_css_dropped", `fetch("/styles/a.css")`, "", false, 0},
		{"static_json_dropped", `fetch("/static/config.json")`, "", false, 0},
		// 页面路由：请求/显式方法配置保留，裸引用/跳转丢弃。
		{"route_request", `fetch("/login")`, "/login", false, 72},
		{"route_config_post", `const c = {url: "/admin/login", method: "POST"};`, "/admin/login", true, 59},
		{"route_bare_dropped", `const r = ["/login", "/app/profile"];`, "", false, 0},
		{"route_location_dropped", `location.href = "/dashboard";`, "", false, 0},
		// 路由形态弱信号：带前导斜杠与相对写法同等对待；文件系统路径排除。
		{"route_shape_bare", `const u = "/users/list";`, "/users/list", true, 59},
		{"route_shape_relative", `const u = "users/list";`, "users/list", true, 59},
		{"fs_path_bare_dropped", `const p = "/etc/passwd";`, "", false, 0},
		{"mime_bare_dropped", `const m = "application/json";`, "", false, 0},
		// 非 HTTP scheme 与纯占位：丢弃。
		{"doc_url_bare_dropped", `const DOC = "https://github.com/org/repo/pull/123";`, "", false, 0},
		{"scheme_dropped", `window.open("javascript:alert(1)"); const a = "webpack://src/main.ts";`, "", false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eps := Analyze([]byte(tc.js))
			if tc.url == "" {
				if len(eps) != 0 {
					t.Errorf("期望零端点，实际 %+v", eps)
				}
				return
			}
			var found *Endpoint
			for i := range eps {
				if eps[i].URL == tc.url {
					found = &eps[i]
				}
			}
			if found == nil {
				t.Fatalf("端点 %s 被误杀，实际 %+v", tc.url, eps)
			}
			if found.Tentative != tc.tentative {
				t.Errorf("%s Tentative=%v，期望 %v（conf=%d kind=%s）",
					tc.url, found.Tentative, tc.tentative, found.Confidence, found.SourceKind)
			}
			if tc.maxConf > 0 && found.Confidence > tc.maxConf {
				t.Errorf("%s 置信 %d 超过期望上限 %d", tc.url, found.Confidence, tc.maxConf)
			}
			if found.Reason == "" {
				t.Errorf("%s 缺少置信理由", tc.url)
			}
		})
	}
}
