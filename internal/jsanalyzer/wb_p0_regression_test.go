package jsanalyzer

import (
	"strings"
	"testing"
)

// evalExprDirect 直接解析单条表达式并用 analyzer 内部求值器折叠，用于精确验证
// JS 值类型与求值结果（不受 URL 过滤器影响，如 "v"+(1+2) => "v3"）。
func evalExprDirect(t *testing.T, expr string) (string, bool) {
	t.Helper()
	src := []byte("const __x = (" + expr + ");")
	a, _, err := newAnalyzer(src)
	if err != nil {
		t.Fatalf("解析测试表达式失败: %v", err)
	}
	defer a.tree.Release()
	env := newScope(nil)
	a.prebind(a.root, env)
	// 找到 __x 的初始值 AST 节点
	var valNode *astNode
	var find func(*astNode)
	find = func(n *astNode) {
		if valNode != nil || n == nil || !n.valid() {
			return
		}
		if n.typ() == "variable_declarator" {
			name := n.childByField("name")
			if name != nil && name.text() == "__x" {
				valNode = n.childByField("value")
				return
			}
		}
		for _, c := range n.namedChildren() {
			find(c)
		}
	}
	find(a.root)
	if valNode == nil {
		t.Fatalf("未找到 __x 初始化 AST 节点")
	}
	return a.evalString(valNode, env, 0)
}

func endpointsOfKind(eps []Endpoint, kind string) []Endpoint {
	var out []Endpoint
	for _, ep := range eps {
		if ep.SourceKind == kind {
			out = append(out, ep)
		}
	}
	return out
}

func TestWBP0NumericPlusSemantics(t *testing.T) {
	// 1) 精确类型与求值语义（直接验证表达式折叠值与 static 标志）
	exprs := []struct {
		expr   string
		want   string
		static bool
	}{
		{"1 + 2", "3", true},
		{`"/api/v" + (1 + 2)`, "/api/v3", true},
		{`"v" + (1 + 2)`, "v3", true},
		{`1 + "2"`, "12", true},
		{`"1" + 2`, "12", true},
		{`1 + 2 + "a"`, "3a", true},       // 左结合：(1+2) 数值 3，再拼接 "a"
		{`"a" + 1 + 2`, "a12", true},      // 左结合：("a"+1) 字符串 "a1"，再拼 "2"
		{`(1 + 2) + (3 + 4)`, "10", true}, // 纯数值加法链保持数值类型：3 + 7 = 10
		{"`v${1 + 2}`", "v3", true},       // 模板字面量共用同一求值语义
		{"`/api/v${1+2}/x`", "/api/v3/x", true},
		{"`/api/${\"pre\" + (1+2)}/x`", "/api/pre3/x", true},
		{"u + 1", "EXPR1", false}, // 未知变量不可静态求值（static 必须为 false，不得伪装为数值运算结果）
	}
	for _, tc := range exprs {
		got, st := evalExprDirect(t, tc.expr)
		t.Logf("P0-1_EXPR expr=%s got=%q static=%v", tc.expr, got, st)
		if got != tc.want || st != tc.static {
			t.Errorf("evalString(%s) = (%q, %v)，期望 (%q, %v)", tc.expr, got, st, tc.want, tc.static)
		}
	}

	// 2) 端到端 URL 提取
	js := `const n = 1 + 2;
fetch("/api/v" + (1 + 2));
fetch("/api/v" + n + "/items");
fetch(` + "`/api/v${1 + 2}/inline`" + `);
fetch("/api/v" + (1 + 2) + "/paren");`
	src := []byte(js)
	eps := Analyze(src)
	wantURLs := []string{"/api/v3", "/api/v3/items", "/api/v3/inline", "/api/v3/paren"}
	for _, u := range wantURLs {
		ep := findOne(t, eps, func(e Endpoint) bool { return e.URL == u && e.SourceKind == "api_endpoint" })
		assertPositionConsistent(t, src, ep)
		if ep.Method != "GET" || ep.MatchType != "fetch" || strings.Contains(ep.URL, "EXPR") {
			t.Errorf("P0-1 完全静态数值路径被标错: %+v", ep)
		}
	}
	for _, bad := range []string{"/api/v12", "/api/v12/items", "/api/v12/inline", "/api/v12/paren"} {
		for _, ep := range eps {
			if ep.URL == bad {
				t.Errorf("P0-1 错误拼接 URL 仍存在: %q", bad)
			}
		}
	}

	// 3) 负向：未知变量/函数结果不得伪装成完全确定的静态路径
	dynJs := `const u = getNum(); fetch("/api/dyn/" + u + "/items");`
	eps2 := Analyze([]byte(dynJs))
	for _, ep := range eps2 {
		if ep.SourceKind != "api_endpoint" {
			continue
		}
		if !strings.Contains(ep.URL, ExpressionPlaceholder) {
			t.Errorf("未知变量参与运算产生了无 EXPR 的伪装静态 URL: %+v", ep)
		}
	}
}

func TestWBP0ReassignmentDataflow(t *testing.T) {
	// 1) 指定样本：只能把新路径作为确定接口，旧路径不得作为 api_endpoint 出现
	src1 := "let api=\"/api/v1/old\";\napi=\"/api/v2/new\";\nfetch(api);"
	eps1 := Analyze([]byte(src1))
	findOne(t, eps1, func(e Endpoint) bool {
		return e.SourceKind == "api_endpoint" && e.URL == "/api/v2/new" && e.Method == "GET" && e.Source == "fetch(api)"
	})
	for _, ep := range eps1 {
		if ep.SourceKind == "api_endpoint" && ep.URL == "/api/v1/old" {
			t.Errorf("P0-2 重赋值后仍输出旧路径高置信接口: %+v", ep)
		}
	}

	// 2) var 重赋值 + axios
	src2 := `var endpoint = "/api/a"; endpoint = "/api/b"; axios.get(endpoint);`
	eps2 := Analyze([]byte(src2))
	findOne(t, eps2, func(e Endpoint) bool {
		return e.SourceKind == "api_endpoint" && e.URL == "/api/b" && e.MatchType == "axios.get"
	})
	for _, ep := range eps2 {
		if ep.SourceKind == "api_endpoint" && ep.URL == "/api/a" {
			t.Errorf("var 重赋值旧值残留: %+v", ep)
		}
	}

	// 3) 动态值覆盖旧常量：旧路径不得继续作为 api_endpoint 报出
	src3 := `let u = "/api/v1/stale"; u = otherValue; fetch(u);`
	eps3 := Analyze([]byte(src3))
	for _, ep := range eps3 {
		if ep.SourceKind == "api_endpoint" && ep.URL == "/api/v1/stale" {
			t.Errorf("动态赋值后继续使用过期常量: %+v", ep)
		}
	}

	// 4) 赋值前与赋值后的调用各取当时值
	src4 := "let a = \"/api/before\";\nfetch(a);\na = \"/api/after\";\nfetch(a);"
	eps4 := Analyze([]byte(src4))
	before := findOne(t, eps4, func(e Endpoint) bool {
		return e.SourceKind == "api_endpoint" && e.URL == "/api/before" && e.Source == "fetch(a)"
	})
	after := findOne(t, eps4, func(e Endpoint) bool {
		return e.SourceKind == "api_endpoint" && e.URL == "/api/after" && e.Source == "fetch(a)"
	})
	if before.Position.StartLine != 2 || after.Position.StartLine != 4 {
		t.Errorf("赋值前后调用取值或位置顺序错误: before=%+v after=%+v", before.Position, after.Position)
	}

	// 5) if / 循环中的不确定赋值后，不得继续使用旧值作为确定接口
	condJs := []string{
		`let u = "/api/v1/old-cond"; if (flag) { u = otherValue; } fetch(u);`,
		`let u = "/api/v1/old-if"; if (flag) { u = "/api/v1/new-if"; } fetch(u);`,
		`let u = "/api/v1/old-loop"; for (let i = 0; i < 3; i++) { u = pickUrl(); } fetch(u);`,
	}
	for _, js := range condJs {
		for _, ep := range Analyze([]byte(js)) {
			if ep.SourceKind == "api_endpoint" && strings.Contains(ep.URL, "old-") {
				t.Errorf("分支/循环不确定赋值后仍保留旧值接口: js=%s ep=%+v", js, ep)
			}
		}
	}

	// 6) 内层遮蔽与未重赋值 const 传播
	shadow := `const C = "/api/outer"; function f() { let C = "/api/inner"; fetch(C); } fetch(C);`
	sEps := Analyze([]byte(shadow))
	findOne(t, sEps, func(e Endpoint) bool { return e.SourceKind == "api_endpoint" && e.URL == "/api/inner" })
	findOne(t, sEps, func(e Endpoint) bool { return e.SourceKind == "api_endpoint" && e.URL == "/api/outer" })

	constJs := `const BASE = "/gateway"; const V = BASE + "/api"; fetch(V + "/v1/export");`
	cEps := Analyze([]byte(constJs))
	cEp := findOne(t, cEps, func(e Endpoint) bool { return e.SourceKind == "api_endpoint" && e.URL == "/gateway/api/v1/export" })
	if cEp.Confidence < 85 || strings.Contains(cEp.URL, ExpressionPlaceholder) {
		t.Errorf("未重赋值 const 静态传播退化: %+v", cEp)
	}
}

func TestWBP0HTTPMethodSemantics(t *testing.T) {
	const dynPrefix = `const dyn = pickMethod();` + "\n"
	cases := []struct {
		name, js, matchType, wantMethod string
		wantHighConf                    bool // true 期望高置信(>=85)，false 期望降置信(<85)
	}{
		{"fetch 未指定", `fetch("/api/m/f-unspec");`, "fetch", "GET", true},
		{"fetch POST", `fetch("/api/m/f-post", {method: "POST"});`, "fetch", "POST", true},
		{"fetch post 小写", `fetch("/api/m/f-lower", {method: "post"});`, "fetch", "POST", true},
		{"fetch 动态", dynPrefix + `fetch("/api/m/f-dyn", {method: dyn});`, "fetch", "UNKNOWN", false},
		{"fetch 非法 route", `fetch("/api/m/f-route", {method: "route"});`, "fetch", "UNKNOWN", false},
		{"request 未指定", `request({url: "/api/m/r-unspec"});`, "request", "GET", true},
		{"request 动态", dynPrefix + `request({url: "/api/m/r-dyn", method: dyn});`, "request", "UNKNOWN", false},
		{"request route", `request({url: "/api/m/r-route", method: "route"});`, "request", "UNKNOWN", false},
		{"jQuery ajax 未指定", `$.ajax({url: "/api/m/jq-unspec"});`, "$.ajax", "GET", true},
		{"jQuery ajax 动态", dynPrefix + `$.ajax({url: "/api/m/jq-dyn", method: dyn});`, "$.ajax", "UNKNOWN", false},
		{"jQuery ajax route", `$.ajax({url: "/api/m/jq-route", method: "route"});`, "$.ajax", "UNKNOWN", false},
		{"jQuery type POST", `$.ajax({url: "/api/m/jq-type", type: "POST"});`, "$.ajax", "POST", true},
		{"axios 配置未指定", `axios({url: "/api/m/ax-unspec"});`, "axios", "GET", true},
		{"axios 配置动态", dynPrefix + `axios({url: "/api/m/ax-dyn", method: dyn});`, "axios", "UNKNOWN", false},
		{"axios.request 动态", dynPrefix + `axios.request({url: "/api/m/axr-dyn", method: dyn});`, "axios.request", "UNKNOWN", false},
		{"XHR 未动态正常方法", `x.open("DELETE", "/api/m/xhr-del");`, "XMLHttpRequest.open", "DELETE", true},
		{"XHR 动态 method", dynPrefix + `x.open(dyn, "/api/m/xhr-dyn");`, "XMLHttpRequest.open", "UNKNOWN", false},
		{"XHR 非法 method", `x.open("route", "/api/m/xhr-route");`, "XMLHttpRequest.open", "UNKNOWN", false},
		{"合法扩展 WebDAV PROPFIND", `fetch("/api/m/dav", {method: "PROPFIND"});`, "fetch", "PROPFIND", true},
		{"合法扩展 WebDAV propfind 小写", `fetch("/api/m/dav2", {method: "propfind"});`, "fetch", "PROPFIND", true},
		{"合法扩展 PURGE", `fetch("/api/m/purge", {method: "PURGE"});`, "fetch", "PURGE", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eps := Analyze([]byte(tc.js))
			ep := findOne(t, eps, func(e Endpoint) bool {
				return e.SourceKind == "api_endpoint" && e.MatchType == tc.matchType && e.Method == tc.wantMethod
			})
			if tc.wantHighConf && ep.Confidence < 85 {
				t.Errorf("%s: 期望高置信，实际 conf=%d", tc.name, ep.Confidence)
			}
			if !tc.wantHighConf && ep.Confidence >= 85 {
				t.Errorf("%s: UNKNOWN Method 未降低置信度: conf=%d", tc.name, ep.Confidence)
			}
			if !tc.wantHighConf && strings.Contains(ep.Reason, "非 GET 方法") {
				t.Errorf("%s: UNKNOWN 不应获得非 GET 方法奖励理由: %s", tc.name, ep.Reason)
			}
			t.Logf("P0-3_METHOD case=%s method=%s conf=%d mt=%s url=%s", tc.name, ep.Method, ep.Confidence, ep.MatchType, ep.URL)
		})
	}
	// 非法方法绝不可作为 Method 直接输出
	for _, js := range []string{`$.ajax({url:"/api/x", method:"route"})`, `fetch("/api/x", {method:"route"})`} {
		for _, ep := range Analyze([]byte(js)) {
			if ep.SourceKind == "api_endpoint" && ep.Method != "UNKNOWN" && !httpMethods[ep.Method] {
				t.Errorf("非法 Method 被直接输出: %q", ep.Method)
			}
		}
	}
}

func TestWBP0ScopeShadowing(t *testing.T) {
	neg := []struct{ name, js, badURL string }{
		{"function request", `function request(x) { return x; } request("/api/v1/local-req-fn");`, "/api/v1/local-req-fn"},
		{"const request", `const request = myFn; request({url: "/api/v1/local-req-const"});`, "/api/v1/local-req-const"},
		{"param request", `function f(request) { request("/api/v1/local-req-param"); }`, "/api/v1/local-req-param"},
		{"function fetch", `function fetch(x){ return x; } fetch("/api/v1/local-fetch-fn");`, "/api/v1/local-fetch-fn"},
		{"const fetch", `const fetch = myLocalFetch; fetch("/api/v1/local-fetch-const");`, "/api/v1/local-fetch-const"},
		{"param axios", `function f(axios) { axios.get("/api/v1/local-axios-param"); }`, "/api/v1/local-axios-param"},
	}
	for _, tc := range neg {
		t.Run(tc.name, func(t *testing.T) {
			eps := Analyze([]byte(tc.js))
			for _, ep := range eps {
				if ep.SourceKind == "api_endpoint" && ep.URL == tc.badURL {
					t.Errorf("局部遮蔽同名函数被误判为 HTTP 请求: %s -> %+v", tc.name, ep)
				}
			}
			t.Logf("P0-4_SHADOW_NEG case=%s detectedApiEndpoint=false", tc.name)
		})
	}
	// 正向：全局未遮蔽 request 与 fetch 正常识别；axios.create 实例不被机械遮蔽
	pos := []struct{ js, url, method, mt string }{
		{`request({url: "/api/v1/global-request", method: "POST"});`, "/api/v1/global-request", "POST", "request"},
		{`function outer() { const request = myLocal; } fetch("/api/v1/global-fetch");`, "/api/v1/global-fetch", "GET", "fetch"},
		{`const api = axios.create({baseURL: "/gw"}); api.get("/v1/items");`, "/gw/v1/items", "GET", "axios.get"},
	}
	for _, tc := range pos {
		eps := Analyze([]byte(tc.js))
		ep := findOne(t, eps, func(e Endpoint) bool { return e.SourceKind == "api_endpoint" && e.URL == tc.url })
		if ep.Method != tc.method || ep.MatchType != tc.mt || ep.Confidence < 85 {
			t.Errorf("未遮蔽全局调用退化: want %+v got %+v", tc, ep)
		}
	}
}

func TestWBP0SemiStaticTemplateConst(t *testing.T) {
	cases := []struct {
		js, url, method, mt, srcWant string
		qpWant                       string
	}{
		{"const tpl = `/api/${x}/items`;\nfetch(tpl);", "/api/EXPR/items", "GET", "fetch", "fetch(tpl)", ""},
		{"const tpl = `/api/v3/tenants/${userId}/devices?active=${tab}`;\nfetch(tpl);", "/api/v3/tenants/EXPR/devices?active=EXPR", "GET", "fetch", "fetch(tpl)", "active"},
		{"const p = \"/api/v1/\" + id;\nfetch(p);", "/api/v1/EXPR", "GET", "fetch", "fetch(p)", ""},
		{"const tpl = `/api/u/${id}`;\naxios.get(tpl);", "/api/u/EXPR", "GET", "axios.get", "axios.get(tpl)", ""},
	}
	for _, tc := range cases {
		src := []byte(tc.js)
		eps := Analyze(src)
		ep := findOne(t, eps, func(e Endpoint) bool {
			return e.SourceKind == "api_endpoint" && e.URL == tc.url && e.Method == tc.method && e.MatchType == tc.mt
		})
		assertPositionConsistent(t, src, ep)
		if ep.Source != tc.srcWant {
			t.Errorf("Source 应为真实调用 %q，实际 %q", tc.srcWant, ep.Source)
		}
		// 位置位于真实调用处：切片 Source 必须包含调用函数名
		if string(src[ep.Position.StartByte:ep.Position.EndByte]) != tc.srcWant {
			t.Errorf("位置未落在调用表达式上: got=%q want=%q", string(src[ep.Position.StartByte:ep.Position.EndByte]), tc.srcWant)
		}
		if !strings.Contains(ep.URL, ExpressionPlaceholder) {
			t.Errorf("动态模板常量被伪装成完全静态路径: %q", ep.URL)
		}
		if tc.qpWant != "" && !containsAll(ep.QueryParams, tc.qpWant) {
			t.Errorf("动态常量 URL 的 QueryParams 丢失 %q: %v", tc.qpWant, ep.QueryParams)
		}
		t.Logf("P0-5_TPL url=%q method=%s mt=%s src=%q pos=%d-%d conf=%d", ep.URL, ep.Method, ep.MatchType, ep.Source, ep.Position.StartByte, ep.Position.EndByte, ep.Confidence)
	}

	// 负向：普通未知变量或非路径纯文本模板不得一律塞进 URL 常量表
	neg := []string{
		`const x = computeSomething(); fetch(x);`,
		`const s = ` + "`hello ${name}`" + `; fetch(s);`,
	}
	for _, js := range neg {
		for _, ep := range Analyze([]byte(js)) {
			if ep.SourceKind == "api_endpoint" {
				t.Errorf("非路径/纯未知常量被错误当作 URL 请求: js=%s ep=%+v", js, ep)
			}
		}
	}
}

func TestWBMatcherPrecisionAllowedTwo(t *testing.T) {
	// 1) apiCredential 不得误判为 configured_url；正常 URL 键与历史 searchApi 仍识别
	credJs := `xhr.send(JSON.stringify({ apiCredential: "SEC_L_XHRBODY_LLL222" }));`
	for _, ep := range Analyze([]byte(credJs)) {
		if ep.MatchType == "configObject" || ep.SourceKind == "configured_url" {
			t.Errorf("apiCredential 普通字段被误判为 configured_url: %+v", ep)
		}
	}
	cfgJs := `const a = { apiUrl: "/api/v1/items", loginUrl: "/api/login" }; const ep = { endpoint: "/api/ep" };`
	cfgEps := endpointsOfKind(Analyze([]byte(cfgJs)), "configured_url")
	for _, u := range []string{"/api/v1/items", "/api/login", "/api/ep"} {
		found := false
		for _, e := range cfgEps {
			if e.URL == u {
				found = true
			}
		}
		if !found {
			t.Errorf("正常 URL 配置键被误伤丢失 %q: %+v", u, cfgEps)
		}
	}
	// 历史 11 样本中的 searchApi 键必须保留 configured_url
	histObj := `var ENDPOINTS = {loginUrl: "/auth/oauth/token", searchApi: "/search/fulltext/query", health: "https://api.example-corp.cn/v1/health"};`
	hEps := endpointsOfKind(Analyze([]byte(histObj)), "configured_url")
	for _, u := range []string{"/auth/oauth/token", "/search/fulltext/query", "https://api.example-corp.cn/v1/health"} {
		found := false
		for _, e := range hEps {
			if e.URL == u {
				found = true
			}
		}
		if !found {
			t.Errorf("历史配置对象 URL 召回下降: 缺 %q 实际=%+v", u, hEps)
		}
	}

	// 2) baseURL 字符串不得再次作为裸 URL 产生重复；含未编码空格整句英文不作 URL
	baseJs := `const cfg = { baseURL: "/api", timeout: 3000 };`
	for _, ep := range Analyze([]byte(baseJs)) {
		if ep.SourceKind == "bare_url_reference" && ep.URL == "/api" {
			t.Errorf("已处理的 baseURL 字符串仍产生重复裸 URL: %+v", ep)
		}
	}
	docJs := `const doc = "this is just documentation: fetch('/api/v1/in-string')";`
	for _, ep := range Analyze([]byte(docJs)) {
		t.Errorf("含未编码空格的整句英文被当成 URL: %+v", ep)
	}
	// 确保不把 .json 加入全局静态扩展名集合（按任务要求避免误过滤 .json API）
	jsonFetch := Analyze([]byte(`fetch("/api/config.json");`))
	findOne(t, jsonFetch, func(e Endpoint) bool {
		return e.SourceKind == "api_endpoint" && e.URL == "/api/config.json" && e.Method == "GET"
	})
}
