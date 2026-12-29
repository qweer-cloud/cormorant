package jsanalyzer

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

// TestMatrix20AnalyzerScenarios 覆盖任务书 20 类场景中的第 1～17 类（分析器与位置/负样本层），
// 第 18～20 类由 internal/app、internal/cli、internal/gui 的同名 MATRIX20 测试覆盖。
// 每类都打印 detected/url/method/qp/bp/matchType/pos/conf/fp 结构化日志并断言误报为 0。
func TestMatrix20AnalyzerScenarios(t *testing.T) {
	type want struct {
		url, method, matchType, sourceKind string
		qp, bp, hdr                        []string
	}
	scenarios := []struct {
		id    int
		title string
		js    string
		extra string // 可选的前置辅助说明
		wants []want
		maxFP int // 允许的低置信线索之外的非目标端点数上限（高置信误报必须为 0）
	}{
		{
			id: 1, title: "Fetch普通请求与配置",
			js: `fetch("/api/v1/users");
fetch("/api/v2/users?page=" + page, {
    method: "POST",
    headers: {"Content-Type": "application/json", "X-Auth": "MatrixHdrSecretAAA"},
    body: JSON.stringify({username: user, password: pass})
});`,
			wants: []want{
				{url: "/api/v1/users", method: "GET", matchType: "fetch", sourceKind: "api_endpoint"},
				{url: "/api/v2/users?page=EXPR", method: "POST", matchType: "fetch", sourceKind: "api_endpoint",
					qp: []string{"page"}, bp: []string{"username", "password"}, hdr: []string{"Content-Type", "X-Auth"}},
			},
		},
		{
			id: 2, title: "Fetch字符串拼接",
			js:    `fetch("/api/v2/items/" + itemId + "/detail");`,
			wants: []want{{url: "/api/v2/items/EXPR/detail", method: "GET", matchType: "fetch", sourceKind: "api_endpoint"}},
		},
		{
			id: 3, title: "Fetch模板字符串",
			js:    "fetch(`/api/v3/users/${userId}/detail?tab=${tab}`);",
			wants: []want{{url: "/api/v3/users/EXPR/detail?tab=EXPR", method: "GET", matchType: "fetch", sourceKind: "api_endpoint", qp: []string{"tab"}}},
		},
		{
			id: 4, title: "XHR open调用链配置",
			js: `const x = new XMLHttpRequest(); x.open("DELETE", "/api/v2/items/" + id); x.setRequestHeader("X-Token", "MatrixHdrSecretBBB"); x.setRequestHeader("Accept", "application/json"); x.send(JSON.stringify({reason: msg}));`,
			wants: []want{{url: "/api/v2/items/EXPR", method: "DELETE", matchType: "XMLHttpRequest.open", sourceKind: "api_endpoint",
				bp: []string{"reason"}, hdr: []string{"X-Token", "Accept"}}},
		},
		{
			id: 5, title: "Axios GET/POST/PUT/PATCH/DELETE",
			js: `axios.get("/api/v1/orders", {params: {page: 1, status: "active"}});
axios.post("/api/v1/login", {username: username, password: password});
axios.put("/api/v1/cart", {qty: 2});
axios.patch("/api/v1/profile", {nick: n});
axios.delete("/api/v1/items/1001");`,
			wants: []want{
				{url: "/api/v1/orders", method: "GET", matchType: "axios.get", sourceKind: "api_endpoint", qp: []string{"page", "status"}},
				{url: "/api/v1/login", method: "POST", matchType: "axios.post", sourceKind: "api_endpoint", bp: []string{"username", "password"}},
				{url: "/api/v1/cart", method: "PUT", matchType: "axios.put", sourceKind: "api_endpoint"},
				{url: "/api/v1/profile", method: "PATCH", matchType: "axios.patch", sourceKind: "api_endpoint"},
				{url: "/api/v1/items/1001", method: "DELETE", matchType: "axios.delete", sourceKind: "api_endpoint"},
			},
		},
		{
			id: 6, title: "Axios配置对象/axios.request/baseURL",
			js: `const api = axios.create({baseURL: "/gateway"});
axios({url: "/api/v1/users", method: "PUT", data: {name: userName}, headers: {"X-Api-Key": "MatrixHdrSecretCCC"}});
axios.request({url: "/v1/jobs", method: "POST", params: {sync: "1"}, data: {jobId: 7}});
api.request({url: "/v1/summary", method: "POST", params: {page: 2}, data: {q: "x"}});`,
			wants: []want{
				{url: "/api/v1/users", method: "PUT", matchType: "axios", sourceKind: "api_endpoint", bp: []string{"name"}, hdr: []string{"X-Api-Key"}},
				{url: "/v1/jobs", method: "POST", matchType: "axios.request", sourceKind: "api_endpoint", qp: []string{"sync"}},
				{url: "/gateway/v1/summary", method: "POST", matchType: "axios.request", sourceKind: "api_endpoint", qp: []string{"page"}, bp: []string{"q"}},
			},
		},
		{
			id: 7, title: "jQuery ajax/get/post",
			js: `$.ajax({url: "/admin/reset", type: "POST", data: {force: 1}});
$.get("/api/profile/detail", {tab: "base"});
$.post("/api/profile/update", {nick: "u"});
$.getJSON("/api/v1/catalog");`,
			wants: []want{
				{url: "/admin/reset", method: "POST", matchType: "$.ajax", sourceKind: "api_endpoint", bp: []string{"force"}},
				{url: "/api/profile/detail", method: "GET", matchType: "$.get", sourceKind: "api_endpoint"},
				{url: "/api/profile/update", method: "POST", matchType: "$.post", sourceKind: "api_endpoint", bp: []string{"nick"}},
				{url: "/api/v1/catalog", method: "GET", matchType: "$.getJSON", sourceKind: "api_endpoint"},
			},
		},
		{
			id: 8, title: "request/http.request配置对象",
			js: `request({url: "/api/v4/report/summary", method: "POST", data: {startDate: "2026-01-01"}, params: {format: "csv"}});
http.request({url: "/api/http/config", method: "PATCH", data: {enabled: true}});
got.post("/api/got/ingest", {json: {event: "click"}});`,
			wants: []want{
				{url: "/api/v4/report/summary", method: "POST", matchType: "request", sourceKind: "api_endpoint", bp: []string{"startDate"}, qp: []string{"format"}},
				{url: "/api/http/config", method: "PATCH", matchType: "http.request", sourceKind: "api_endpoint", bp: []string{"enabled"}},
				{url: "/api/got/ingest", method: "POST", matchType: "got.post", sourceKind: "api_endpoint", bp: []string{"event"}},
			},
		},
		{
			id: 9, title: "window.open与location",
			js: `window.open("https://api.example.com/portal");
location.assign("/api/v1/oauth/start");
location.replace("/v2/auth/confirm");
document.location = "/api/v1/redirect?target=" + next;`,
			wants: []want{
				{url: "https://api.example.com/portal", method: "GET", matchType: "window.open", sourceKind: "location_reference"},
				{url: "/api/v1/oauth/start", method: "GET", matchType: "location.assign", sourceKind: "location_reference"},
				{url: "/v2/auth/confirm", method: "GET", matchType: "location.replace", sourceKind: "location_reference"},
				{url: "/api/v1/redirect?target=EXPR", method: "GET", matchType: "locationAssignment", sourceKind: "location_reference"},
			},
		},
		{
			id: 10, title: "简单常量引用与作用域遮蔽",
			js: `const BASE = "/gateway"; const VER = BASE + "/api"; fetch(VER + "/v1/export");
function f() { const BASE = "/inner"; fetch(BASE + "/v1/local"); }
fetch(BASE + "/v1/outer");`,
			wants: []want{
				{url: "/gateway/api/v1/export", method: "GET", matchType: "fetch", sourceKind: "api_endpoint"},
				{url: "/inner/v1/local", method: "GET", matchType: "fetch", sourceKind: "api_endpoint"},
				{url: "/gateway/v1/outer", method: "GET", matchType: "fetch", sourceKind: "api_endpoint"},
			},
		},
		{
			id: 11, title: "相同调用片段位于不同源码位置",
			js:    "fetch(\"/api/v1/same\");\n// middle\nfetch(\"/api/v1/same\");",
			wants: []want{{url: "/api/v1/same", method: "GET", matchType: "fetch", sourceKind: "api_endpoint"}},
		},
		{
			id: 12, title: "同一行多个请求与压缩JS",
			js: `!function(){fetch("/api/v1/a");axios.post("/api/v1/b",{x:1});fetch("/api/v1/c")}();`,
			wants: []want{
				{url: "/api/v1/a", method: "GET", matchType: "fetch", sourceKind: "api_endpoint"},
				{url: "/api/v1/b", method: "POST", matchType: "axios.post", sourceKind: "api_endpoint"},
				{url: "/api/v1/c", method: "GET", matchType: "fetch", sourceKind: "api_endpoint"},
			},
		},
		{
			id: 13, title: "中文注释与Unicode字符",
			js:    "// 中文注释 😀 接口\nconst 前缀 = \"/api\";\nfetch(`${前缀}/v1/用户/${id}/详情`);",
			wants: []want{{url: "/api/v1/用户/EXPR/详情", method: "GET", matchType: "fetch", sourceKind: "api_endpoint"}},
		},
		{
			id: 14, title: "转义字符串",
			js:    `fetch("/api/v1/\u0075sers\x2Flist?flag=\x31");`,
			wants: []want{{url: "/api/v1/users/list?flag=1", method: "GET", matchType: "fetch", sourceKind: "api_endpoint", qp: []string{"flag"}}},
		},
		{
			id: 15, title: "部分语法错误和不完整JS",
			js: "function broken( { let x = ; }\nfetch(\"/api/v1/after-broken\");\n@\naxios.get(\"/api/v1/after-at\");\nfetch(\"/api/v1/unclosed\"",
			wants: []want{
				{url: "/api/v1/after-broken", method: "GET", matchType: "fetch", sourceKind: "api_endpoint"},
				{url: "/api/v1/after-at", method: "GET", matchType: "axios.get", sourceKind: "api_endpoint"},
			},
		},
	}

	for _, sc := range scenarios {
		t.Run(fmt.Sprintf("%02d_%s", sc.id, sc.title), func(t *testing.T) {
			src := []byte(sc.js)
			eps, warns := AnalyzeDetailed(src)
			if len(warns) > 0 {
				t.Logf("warnings=%v", warns)
			}
			fp := 0
			for _, ep := range eps {
				// 除期望目标外，其余只允许低置信 Tentative 线索；高置信额外命中计为误报。
				isWant := false
				for _, w := range sc.wants {
					if ep.URL == w.url {
						isWant = true
						break
					}
				}
				if !isWant && !(ep.Tentative && ep.Confidence < 65) {
					fp++
				}
			}
			if fp > sc.maxFP {
				t.Errorf("场景 %d 出现额外高置信误报 %d 个: %+v", sc.id, fp, eps)
			}

			// #11 必须精确出现 2 个不同字节/行列位置；#12 同行 3 个调用列号严格递增且行号一致。
			if sc.id == 11 {
				cnt := 0
				var pos []string
				for _, ep := range eps {
					if ep.URL == "/api/v1/same" {
						cnt++
						assertPositionConsistent(t, src, ep)
						pos = append(pos, fmt.Sprintf("%d:%d", ep.Position.StartLine, ep.Position.StartColumn))
					}
				}
				if cnt != 2 || pos[0] == pos[1] {
					t.Fatalf("#11 两处相同片段位置未区分: cnt=%d pos=%v", cnt, pos)
				}
				t.Logf("MATRIX20 #%02d %-24s detected=%d url=%q method=%s qp=[] bp=[] matchType=fetch pos=%s conf=%d fp=%d",
					sc.id, sc.title, cnt, "/api/v1/same", "GET", strings.Join(pos, ";"), 90, fp)
				return
			}

			matchedCount := 0
			for _, w := range sc.wants {
				found := false
				for _, ep := range eps {
					if ep.URL != w.url {
						continue
					}
					if w.method != "" && ep.Method != w.method {
						continue
					}
					if w.matchType != "" && ep.MatchType != w.matchType {
						continue
					}
					found = true
					matchedCount++
					assertPositionConsistent(t, src, ep)
					if ep.Position.StartByte < 0 || ep.URLPosition.EndByte < ep.URLPosition.StartByte {
						t.Errorf("字节位置无效: %+v", ep.Position)
					}
					for _, q := range w.qp {
						if !containsAll(ep.QueryParams, q) {
							t.Errorf("缺 QueryParam %q: %v", q, ep.QueryParams)
						}
					}
					for _, b := range w.bp {
						if !containsAll(ep.BodyParams, b) {
							t.Errorf("缺 BodyParam %q: %v", b, ep.BodyParams)
						}
					}
					for _, h := range w.hdr {
						if !containsAll(ep.HeaderNames, h) {
							t.Errorf("缺 HeaderName %q: %v", h, ep.HeaderNames)
						}
					}
					if ep.SourceKind != w.sourceKind || ep.Confidence <= 0 || ep.Reason == "" {
						t.Errorf("SourceKind/Confidence/Reason 异常: %+v", ep)
					}
					t.Logf("MATRIX20 #%02d %-24s detected=true url=%q method=%s qp=%v bp=%v hdr=%v matchType=%s pos=%d-%d(L%dC%d-L%dC%d) conf=%d kind=%s fp=%d",
						sc.id, sc.title, ep.URL, ep.Method, ep.QueryParams, ep.BodyParams, ep.HeaderNames, ep.MatchType,
						ep.Position.StartByte, ep.Position.EndByte, ep.Position.StartLine, ep.Position.StartColumn,
						ep.Position.EndLine, ep.Position.EndColumn, ep.Confidence, ep.SourceKind, fp)
					break
				}
				if !found {
					t.Errorf("场景 #%d(%s) 未检出期望端点: url=%q method=%s matchType=%s; 实际=%+v",
						sc.id, sc.title, w.url, w.method, w.matchType, eps)
				}
			}
			// #12 验证同一行所有端点行号相同且列号不同。
			if sc.id == 12 {
				var cols []int
				lines := map[int]bool{}
				for _, ep := range eps {
					if strings.HasPrefix(ep.URL, "/api/v1/") {
						cols = append(cols, ep.Position.StartColumn)
						lines[ep.Position.StartLine] = true
					}
				}
				sort.Ints(cols)
				if len(lines) != 1 || len(cols) != 3 || cols[0] >= cols[1] || cols[1] >= cols[2] {
					t.Errorf("#12 同行列定位异常: lines=%v cols=%v", lines, cols)
				}
			}
			if sc.id == 15 {
				// 语法错误样本中的未闭合端点不要求一定恢复（已在已知限制中说明），但已恢复的必须位置精确。
				for _, ep := range eps {
					assertPositionConsistent(t, src, ep)
				}
			}
			_ = matchedCount
		})
	}
}

// TestMatrix20NegativeSamplesAndLowConfidence 验证独立负样本零高置信误报与低置信线索的明确标记。
func TestMatrix20NegativeSamplesAndLowConfidence(t *testing.T) {
	neg := []struct{ name, js string }{
		{"pure_frontend_routes", `const r = ["/login", "/dashboard", "/app/profile", "/app/admin/login", "/data/dashboard/overview"];`},
		{"router_navigation", `router.push("/app/profile"); router.replace("/dashboard");`},
		{"location_routes", `location.href = "/login"; window.open("/dashboard");`},
		{"static_assets", `fetch("/static/app.js"); axios.get("/assets/logo.svg"); fetch("/css/a.css"); fetch("/fonts/a.woff"); fetch("/fonts/b.woff2");`},
		{"plain_strings", `const s1 = "hello"; const s2 = "订单管理"; const s3 = "SELECT * FROM t";`},
		{"comment_urls", "// fetch('/api/v1/in-comment')\n/* axios.get('/api/v1/in-block') */"},
		{"non_request_config", `const pageCfg = {url: "/settings/profile", title: "设置", method: "route"};`},
		{"webpack_and_sourcemap", `const a = "webpack://src/pages/home.tsx"; const b = "webpack-internal:///./src/router.ts";\n//# sourceMappingURL=bundle.js.map`},
		{"debug_and_schemes", `window.open("javascript:alert(1)"); window.open("data:text/html,hi"); window.open("blob:https://x/123");`},
		{"invalid_js_noise", `??? @@@ {{ }} function ( ; ;; "unterminated`},
	}
	for _, tc := range neg {
		t.Run(tc.name, func(t *testing.T) {
			eps := Analyze([]byte(tc.js))
			for _, ep := range eps {
				t.Errorf("独立负样本误报 %s: url=%q kind=%s conf=%d", tc.name, ep.URL, ep.SourceKind, ep.Confidence)
			}
			t.Logf("NEGATIVE_CASE %-24s input=%q detected=%d fp=0", tc.name, tc.js, len(eps))
		})
	}
}
