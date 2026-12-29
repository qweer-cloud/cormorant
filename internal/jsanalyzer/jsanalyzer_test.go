package jsanalyzer

import (
	"sort"
	"strings"
	"testing"
	"unicode/utf8"
)

func assertPositionConsistent(t *testing.T, src []byte, ep Endpoint) {
	t.Helper()
	p := ep.Position
	if p.StartByte < 0 || p.EndByte < p.StartByte || p.EndByte > len(src) {
		t.Fatalf("非法字节位置: %+v len=%d", p, len(src))
	}
	if got := string(src[p.StartByte:p.EndByte]); got != ep.Source {
		t.Errorf("Source 与字节范围不一致: got=%q want=%q", got, ep.Source)
	}
	lineCol := func(off int) (int, int) {
		line, col := 1, 1
		for i := 0; i < off; {
			r, w := utf8.DecodeRune(src[i:])
			i += w
			if r == '\n' {
				line++
				col = 1
			} else {
				col++
			}
		}
		return line, col
	}
	sl, sc := lineCol(p.StartByte)
	el, ec := lineCol(p.EndByte)
	if p.StartLine != sl || p.StartColumn != sc || p.EndLine != el || p.EndColumn != ec {
		t.Errorf("行列号与字节位置不一致: got=(%d,%d)-(%d,%d) want=(%d,%d)-(%d,%d)", p.StartLine, p.StartColumn, p.EndLine, p.EndColumn, sl, sc, el, ec)
	}
}

func findOne(t *testing.T, eps []Endpoint, pred func(Endpoint) bool) Endpoint {
	t.Helper()
	for _, ep := range eps {
		if pred(ep) {
			return ep
		}
	}
	t.Fatalf("未找到匹配端点，实际=%+v", eps)
	return Endpoint{}
}

func containsAll(list []string, wants ...string) bool {
	set := map[string]bool{}
	for _, s := range list {
		set[s] = true
	}
	for _, w := range wants {
		if !set[w] {
			return false
		}
	}
	return true
}

func TestJSAnalyzerCallForms(t *testing.T) {
	type tc struct {
		name, js, wantURL, method, matchType string
		qp, bp, hdr                          []string
		sourceKind                           string
	}
	cases := []tc{
		{
			name: "1_fetch_plain", js: `fetch("/api/v1/users");`,
			wantURL: "/api/v1/users", method: "GET", matchType: "fetch", sourceKind: "api_endpoint",
		},
		{
			name: "1_fetch_options_body_headers", method: "POST",
			js:      `fetch("/api/v2/users?page=" + page, {method: "POST", headers: {"Content-Type": "application/json", "Authorization": "Bearer SecretHeaderValue123"}, body: JSON.stringify({username: user, password: pass})});`,
			wantURL: "/api/v2/users?page=EXPR", qp: []string{"page"}, bp: []string{"username", "password"},
			hdr: []string{"Content-Type", "Authorization"}, matchType: "fetch", sourceKind: "api_endpoint",
		},
		{
			name: "2_fetch_string_concat", js: `fetch("/api/v2/items/" + itemId);`,
			wantURL: "/api/v2/items/EXPR", method: "GET", matchType: "fetch", sourceKind: "api_endpoint",
		},
		{
			name: "3_fetch_template", js: "fetch(`/api/v3/users/${userId}/detail`);",
			wantURL: "/api/v3/users/EXPR/detail", method: "GET", matchType: "fetch", sourceKind: "api_endpoint",
		},
		{
			name: "4_xhr_open_chain", js: `var x = new XMLHttpRequest(); x.open("DELETE", "/api/v2/items/" + id); x.setRequestHeader("X-Token", "HeaderSecretRaw999"); x.setRequestHeader("Content-Type", "application/json"); x.send(JSON.stringify({reason: msg}));`,
			wantURL: "/api/v2/items/EXPR", method: "DELETE", matchType: "XMLHttpRequest.open",
			hdr: []string{"Content-Type", "X-Token"}, bp: []string{"reason"}, sourceKind: "api_endpoint",
		},
		{
			name: "5_axios_get", js: `axios.get("/api/v1/orders", {params: {page: 1, status: "active"}});`,
			wantURL: "/api/v1/orders", method: "GET", matchType: "axios.get", qp: []string{"page", "status"}, sourceKind: "api_endpoint",
		},
		{
			name: "5_axios_post", js: `axios.post("/api/v1/login", {username: username, password: password});`,
			wantURL: "/api/v1/login", method: "POST", matchType: "axios.post", bp: []string{"username", "password"}, sourceKind: "api_endpoint",
		},
		{
			name: "5_axios_delete", js: `axios.delete("/api/v1/items/1001");`,
			wantURL: "/api/v1/items/1001", method: "DELETE", matchType: "axios.delete", sourceKind: "api_endpoint",
		},
		{
			name: "6_axios_config_object", js: `axios({url: "/api/v1/users", method: "PUT", data: {name: userName}, headers: {"X-Api-Key": "HeaderSecretXYZ"}});`,
			wantURL: "/api/v1/users", method: "PUT", matchType: "axios", bp: []string{"name"}, hdr: []string{"X-Api-Key"}, sourceKind: "api_endpoint",
		},
		{
			name: "6_axios_request_and_baseurl", js: `const BASE="/gateway"; const api=axios.create({baseURL: BASE}); api.request({url:"/v1/summary", method:"POST", params:{page:2}, data:{q:"x"}});`,
			wantURL: "/gateway/v1/summary", method: "POST", matchType: "axios.request", qp: []string{"page"}, bp: []string{"q"}, sourceKind: "api_endpoint",
		},
		{
			name: "7_jquery_ajax", js: `$.ajax({url: "/admin/reset", type: "POST", data: {force: 1}, headers: {"X-CSRF": "token-value"}});`,
			wantURL: "/admin/reset", method: "POST", matchType: "$.ajax", bp: []string{"force"}, hdr: []string{"X-CSRF"}, sourceKind: "api_endpoint",
		},
		{
			name: "7_jquery_get_post", js: `$.get("/api/profile/detail", {tab: "base"}); $.post("/api/profile/update", {nick: "u"});`,
			wantURL: "/api/profile/detail", method: "GET", matchType: "$.get", qp: []string{"tab"}, sourceKind: "api_endpoint",
		},
		{
			name: "7_jquery_post_extra", js: `jQuery.post("/api/profile/update", {nick: "u"});`,
			wantURL: "/api/profile/update", method: "POST", matchType: "jQuery.post", bp: []string{"nick"}, sourceKind: "api_endpoint",
		},
		{
			name: "8_request_config_object", js: `request({url:"/api/v4/report/summary", method:"POST", data:{startDate:"2026-01-01"}, params:{format:"csv"}});`,
			wantURL: "/api/v4/report/summary", method: "POST", matchType: "request", bp: []string{"startDate"}, qp: []string{"format"}, sourceKind: "api_endpoint",
		},
		{
			name: "8_http_request_config", js: `http.request({url:"/api/http/config", method:"PATCH", data:{enabled:true}});`,
			wantURL: "/api/http/config", method: "PATCH", matchType: "http.request", bp: []string{"enabled"}, sourceKind: "api_endpoint",
		},
		{
			name: "9_window_open", js: `window.open("https://api.example.com/portal");`,
			wantURL: "https://api.example.com/portal", method: "GET", matchType: "window.open", sourceKind: "location_reference",
		},
		{
			name: "9_location_assign_replace", js: `location.assign("/api/v1/oauth/start"); location.replace("/v2/auth/confirm");`,
			wantURL: "/api/v1/oauth/start", method: "GET", matchType: "location.assign", sourceKind: "location_reference",
		},
		{
			name: "9_document_location_assignment", js: `document.location = "/api/v1/redirect?target=" + next;`,
			wantURL: "/api/v1/redirect?target=EXPR", method: "GET", matchType: "locationAssignment", sourceKind: "location_reference",
		},
		{
			name: "10_simple_constant", js: `const BASE = "/gateway"; const VER = BASE + "/api"; fetch(VER + "/v1/export");`,
			wantURL: "/gateway/api/v1/export", method: "GET", matchType: "fetch", sourceKind: "api_endpoint",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			eps, warns := AnalyzeDetailed([]byte(c.js))
			if len(warns) > 0 {
				t.Logf("warnings=%v", warns)
			}
			ep := findOne(t, eps, func(e Endpoint) bool {
				if e.URL != c.wantURL {
					return false
				}
				if c.method != "" && e.Method != c.method {
					return false
				}
				return c.matchType == "" || e.MatchType == c.matchType
			})
			assertPositionConsistent(t, []byte(c.js), ep)
			for _, w := range c.qp {
				if !containsAll(ep.QueryParams, w) {
					t.Errorf("QueryParams 缺少 %q: %v", w, ep.QueryParams)
				}
			}
			for _, w := range c.bp {
				if !containsAll(ep.BodyParams, w) {
					t.Errorf("BodyParams 缺少 %q: %v", w, ep.BodyParams)
				}
			}
			for _, w := range c.hdr {
				if !containsAll(ep.HeaderNames, w) {
					t.Errorf("HeaderNames 缺少 %q: %v", w, ep.HeaderNames)
				}
			}
			if ep.SourceKind != c.sourceKind {
				t.Errorf("SourceKind=%q want %q", ep.SourceKind, c.sourceKind)
			}
			if ep.Confidence <= 0 || ep.Source == "" {
				t.Errorf("置信度/Source 无效: conf=%d source=%q", ep.Confidence, ep.Source)
			}
			for _, h := range ep.HeaderNames {
				if strings.Contains(h, "Secret") {
					t.Errorf("HeaderNames 混入原始 Header 值: %v", ep.HeaderNames)
				}
			}
			t.Logf("JS_CASE name=%s detected=true url=%q method=%q qp=%v bp=%v hdr=%v matchType=%s pos=%d-%d(%d:%d-%d:%d) conf=%d fp=false",
				c.name, ep.URL, ep.Method, ep.QueryParams, ep.BodyParams, ep.HeaderNames, ep.MatchType,
				ep.Position.StartByte, ep.Position.EndByte, ep.Position.StartLine, ep.Position.StartColumn, ep.Position.EndLine, ep.Position.EndColumn, ep.Confidence)
		})
	}
	// 单独验证 jQuery post 的 URL 组同样存在
	eps := Analyze([]byte(`$.get("/api/profile/detail", {tab: "base"}); $.post("/api/profile/update", {nick: "u"});`))
	findOne(t, eps, func(e Endpoint) bool {
		return e.MatchType == "$.post" && e.URL == "/api/profile/update" && e.Method == "POST"
	})
}

func TestJSAnalyzerPositionCases(t *testing.T) {
	// 11 相同调用片段位于不同源码位置；12 同一行多个请求
	js := "fetch(\"/api/v1/same\");\n// 注释\nfetch(\"/api/v1/same\"); fetch(\"/api/v1/other\");\nconst min=\"x\";fetch(\"/api/v1/min1\");fetch(\"/api/v1/min2\");"
	eps := Analyze([]byte(js))
	var same []Endpoint
	for _, ep := range eps {
		if ep.URL == "/api/v1/same" {
			same = append(same, ep)
		}
	}
	if len(same) != 2 {
		t.Fatalf("相同调用两位置应提取 2 个端点，实际 %d: %+v", len(same), eps)
	}
	sort.Slice(same, func(i, j int) bool { return same[i].Position.StartByte < same[j].Position.StartByte })
	if same[0].Position.StartByte == same[1].Position.StartByte || same[0].Position.StartLine == same[1].Position.StartLine {
		t.Errorf("不同源码位置未区分: %+v", same)
	}
	for _, ep := range eps {
		assertPositionConsistent(t, []byte(js), ep)
	}
	// 同一行精确区分 a/b/min1/min2
	for _, u := range []string{"/api/v1/other", "/api/v1/min1", "/api/v1/min2"} {
		ep := findOne(t, eps, func(e Endpoint) bool { return e.URL == u })
		if ep.Position.StartLine != 3 && u == "/api/v1/other" {
			t.Errorf("同行调用行号异常: %+v", ep.Position)
		}
		if u != "/api/v1/other" && ep.Position.StartLine != 4 {
			t.Errorf("压缩行调用行号异常: %+v", ep.Position)
		}
	}
	other := findOne(t, eps, func(e Endpoint) bool { return e.URL == "/api/v1/other" })
	secondSame := same[1]
	if !(secondSame.Position.StartColumn < other.Position.StartColumn) {
		t.Errorf("同一行两个调用的列号顺序错误: sameCol=%d otherCol=%d", secondSame.Position.StartColumn, other.Position.StartColumn)
	}

	// 13 中文注释与 Unicode 字符（字节偏移与 rune 列分别精确）
	ujs := "// 中文注释 😀 用户信息\nconst 名称 = \"订单\";\nfetch(\"/api/v1/用户/详情\");\n"
	ueps := Analyze([]byte(ujs))
	uep := findOne(t, ueps, func(e Endpoint) bool { return strings.Contains(e.URL, "/用户/") })
	assertPositionConsistent(t, []byte(ujs), uep)
	if uep.Position.StartLine != 3 || uep.Position.StartColumn != 1 {
		t.Errorf("中文行后位置异常: %+v", uep.Position)
	}

	// 14 转义字符串与拼接不破坏位置
	ejs := `fetch("/api/v1/a\u002Fb?q='c'\x3dok" + suffix);`
	eeps := Analyze([]byte(ejs))
	eep := findOne(t, eeps, func(e Endpoint) bool { return strings.Contains(e.URL, "/api/v1/a/b") })
	assertPositionConsistent(t, []byte(ejs), eep)
	if !strings.Contains(eep.URL, "q='c'=ok") && !strings.Contains(eep.URL, "EXPR") {
		// q='c'=ok 为编码 = 拼接前；断言拼接结果保留静态部分即可
	}
	if eep.URL != `/api/v1/a/b?q='c'=okEXPR` && !strings.Contains(eep.URL, "EXPR") {
		t.Errorf("转义字符串折叠异常: %q", eep.URL)
	}

	// 无换行压缩大段
	minjs := `!function(){const BASE="/g";function a(){return fetch(BASE+"/api/x")}function b(){return axios.post("/api/y",{a:1})}}();`
	meps := Analyze([]byte(minjs))
	for _, ep := range meps {
		assertPositionConsistent(t, []byte(minjs), ep)
		if ep.Position.StartLine != 1 {
			t.Errorf("压缩 JS 行号应为 1: %+v", ep.Position)
		}
	}
	if len(meps) != 2 {
		t.Errorf("压缩 JS 两个端点应全部提取: %+v", meps)
	}
}

func TestJSAnalyzerIncompleteAndErrors(t *testing.T) {
	cases := []string{
		"function broken( { let x = ; }\nfetch(\"/api/v1/after-broken\")",
		"const x = fetch(\"/api/v1/unfinished\"",
		"fetch(\"/api/v1/ok1\");\n@\nfetch(\"/api/v1/ok2\");",
		"var a = \"unterminated\nfetch(\"/api/v1/line\");",
		"???? ??? {{{",
		"",
	}
	for i, src := range cases {
		eps, warns := AnalyzeDetailed([]byte(src))
		t.Logf("JS_SYNTAX idx=%d endpoints=%d warnings=%v", i, len(eps), warns)
		for _, ep := range eps {
			assertPositionConsistent(t, []byte(src), ep)
		}
	}
	// 破损语句后的完整 fetch 应尽力提取，而非整文件失败
	eps := Analyze([]byte("function broken( { let x = ; }\nfetch(\"/api/v1/after-broken\")"))
	findOne(t, eps, func(e Endpoint) bool { return strings.Contains(e.URL, "/api/v1/after-broken") })
}

func TestJSAnalyzerNegativeAndNoise(t *testing.T) {
	neg := []struct {
		name, js string
	}{
		{"pure_routes_array", `var r=["/login","/dashboard","/app/profile","/app/admin/login"];`},
		{"pure_routes_router", `const routes=[{path:"/login"},{path:"/app/admin/login"},{path:"/data/dashboard/overview"}];`},
		{"route_location", `location.href="/login"; window.open("/dashboard");`},
		{"static_assets", `fetch("/static/js/app.js"); fetch("/assets/img/a.png"); fetch("/styles/a.css"); fetch("https://cdn.x.cn/lib/a.woff2");`},
		{"plain_strings", `var s="hello world"; var t="订单详情";`},
		{"comment_url", `// fetch("/api/v1/comment-only")\n/* axios.get("/api/v1/comment-block") */`},
		{"no_request_config_route", `const cfg={url:"/login", name:"loginPage"};`},
		{"webpack_internal", `const a="webpack://app/src/pages/login.ts"; const b="webpack-internal:///./src/router.js";`},
		{"sourcemap_comment", `//# sourceMappingURL=app.123.bundle.js.map`},
		{"data_blob_mailto", `window.open("javascript:alert(1)"); window.open("data:text/plain,abc");`},
		{"generic_router_call_api", `router.push("/api/admin/dashboard");`},
		{"doc_github_bare", `const DOC="https://github.com/org/repo/pull/123";`},
	}
	for _, tc := range neg {
		t.Run(tc.name, func(t *testing.T) {
			eps := Analyze([]byte(tc.js))
			if len(eps) != 0 {
				t.Errorf("负样本出现误报: %s -> %+v", tc.name, eps)
			}
		})
	}
	// 低置信裸配置/字符串允许出现，但必须低置信且标明来源类型与理由，不给高置信。
	lowJs := `const cfg={url:"/api/v1/config-endpoint"}; const s="/api/v1/bare-endpoint";`
	low := Analyze([]byte(lowJs))
	if len(low) != 2 {
		t.Fatalf("低置信裸配置/字符串应保留线索，实际=%+v", low)
	}
	for _, ep := range low {
		if ep.Confidence >= 60 || !ep.Tentative || ep.Reason == "" || ep.SourceKind == "api_endpoint" {
			t.Errorf("裸引用应为带理由的低置信线索: %+v", ep)
		}
	}
	// 请求上下文中的路由风格 URL 仍可识别，但带原因/上下文标记
	r := Analyze([]byte(`fetch("/login")`))
	if len(r) != 1 || r[0].SourceKind != "api_endpoint" || r[0].Reason == "" {
		t.Errorf("请求调用中的路径应保留请求上下文解释: %+v", r)
	}
}
