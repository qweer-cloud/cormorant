package jsanalyzer

import (
	"reflect"
	"strings"
	"testing"
)

// findAPICall 返回精确匹配 (Method, URL) 的 api_endpoint 调用；要求恰好一条，防止重复或错方法。
func findAPICall(t *testing.T, js, method, rawURL string) Endpoint {
	t.Helper()
	var matches []Endpoint
	for _, ep := range Analyze([]byte(js)) {
		if ep.SourceKind == "api_endpoint" && ep.Method == method && ep.URL == rawURL {
			matches = append(matches, ep)
		}
	}
	if len(matches) != 1 {
		t.Fatalf("期望恰好 1 条 api_endpoint %s %s，实际 %d 条；全部端点=%+v\nJS=%s", method, rawURL, len(matches), summarizeEPS(Analyze([]byte(js))), js)
	}
	ep := matches[0]
	if ep.MatchType == "" || ep.Confidence < 60 {
		t.Fatalf("端点缺少 MatchType 或置信度过低: %+v", ep)
	}
	return ep
}

func summarizeEPS(eps []Endpoint) []string {
	var out []string
	for _, ep := range eps {
		out = append(out, ep.SourceKind+":"+ep.MatchType+":"+ep.Method+" "+ep.URL)
	}
	return out
}

func assertStrSetEqual(t *testing.T, label string, got, want []string) {
	t.Helper()
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s 不符: got=%v want=%v", label, got, want)
	}
}

func TestCoreJSRequestFormsAndParams(t *testing.T) {
	// XHR 链式与变量形式 + header/body 提取
	xhr1 := findAPICall(t, `new XMLHttpRequest().open("DELETE", "/api/xhr_chain")`, "DELETE", "/api/xhr_chain")
	if xhr1.MatchType != "XMLHttpRequest.open" {
		t.Fatalf("xhr_chain MatchType=%q", xhr1.MatchType)
	}
	xhr2 := findAPICall(t, `const xhr = new XMLHttpRequest(); xhr.open("POST", "/api/xhr_var"); xhr.setRequestHeader("X-Trace","1"); xhr.send(JSON.stringify({a:1}));`,
		"POST", "/api/xhr_var")
	assertStrSetEqual(t, "xhr header", xhr2.HeaderNames, []string{"X-Trace"})
	assertStrSetEqual(t, "xhr body", xhr2.BodyParams, []string{"a"})

	// fetch 多上下文
	f := findAPICall(t, `fetch("/api/f1", {method:"POST", headers:new Headers({"X-Trace":"1","Authorization":"x"}), body:{a:1}})`, "POST", "/api/f1")
	assertStrSetEqual(t, "fetch headers", f.HeaderNames, []string{"Authorization", "X-Trace"})
	assertStrSetEqual(t, "fetch body", f.BodyParams, []string{"a"})

	// axios 各动词与 config 调用
	verbsJS := `axios.get("/api/g");axios.post("/api/p");axios.put("/api/pu");axios.delete("/api/d");axios.patch("/api/pa");axios.head("/api/h");axios.request({url:"/api/r",method:"POST"})`
	for _, vc := range [][2]string{{"GET", "/api/g"}, {"POST", "/api/p"}, {"PUT", "/api/pu"}, {"DELETE", "/api/d"}, {"PATCH", "/api/pa"}, {"HEAD", "/api/h"}} {
		ep := findAPICall(t, verbsJS, vc[0], vc[1])
		if ep.MatchType != "axios."+strings.ToLower(vc[0]) {
			t.Fatalf("verb MatchType=%q for %s", ep.MatchType, vc[0])
		}
	}
	rq := findAPICall(t, verbsJS, "POST", "/api/r")
	if rq.MatchType != "axios.request" {
		t.Fatalf("axios.request MatchType=%q", rq.MatchType)
	}
	cf := findAPICall(t, `axios({url:"/api/cfg", method:"POST", data:{x:1}, params:{q:2}})`, "POST", "/api/cfg")
	assertStrSetEqual(t, "axios cfg body", cf.BodyParams, []string{"x"})
	assertStrSetEqual(t, "axios cfg query", cf.QueryParams, []string{"q"})

	// axios.create 链式 / 无 baseURL / 有 baseURL 实例
	cg := findAPICall(t, `axios.create({baseURL:"/gw"}).get("/v1/users")`, "GET", "/gw/v1/users")
	if cg.MatchType != "axios.get" {
		t.Fatalf("chain get MatchType=%q", cg.MatchType)
	}
	cp := findAPICall(t, `axios.create({baseURL:"/gw"}).post("/v1/orders", {a:1})`, "POST", "/gw/v1/orders")
	assertStrSetEqual(t, "chain post body", cp.BodyParams, []string{"a"})
	findAPICall(t, `axios.create({baseURL:"/gw"}).request({url:"/v1/req", method:"PUT"})`, "PUT", "/gw/v1/req")
	findAPICall(t, `const api = axios.create(); api.get("/v1/nobase")`, "GET", "/v1/nobase")
	findAPICall(t, `const api = axios.create({timeout:100}); api.get("/v1/timeoutbase")`, "GET", "/v1/timeoutbase")
	findAPICall(t, `const api = axios.create({baseURL:"/gw"}); api.get("/v1/users")`, "GET", "/gw/v1/users")

	// axios.defaults.baseURL（无第二参数 config 与有 config 两种）
	findAPICall(t, `axios.defaults.baseURL = "/api"; axios("/users")`, "GET", "/api/users")
	defQ := findAPICall(t, `axios.defaults.baseURL = "/api"; axios("/users2", {params:{page:1}})`, "GET", "/api/users2")
	assertStrSetEqual(t, "axios defaults query", defQ.QueryParams, []string{"page"})

	// http / request / got（THIRD_PARTY_NOTICES 声明支持）
	findAPICall(t, `http.get("/api/hg")`, "GET", "/api/hg")
	findAPICall(t, `http.post("/api/hp")`, "POST", "/api/hp")
	findAPICall(t, `http.request("/api/hr", {method:"PUT"})`, "PUT", "/api/hr")
	reqOpt := findAPICall(t, `request("/api/req", {method:"POST", data:{b:2}})`, "POST", "/api/req")
	assertStrSetEqual(t, "request opts body", reqOpt.BodyParams, []string{"b"})
	findAPICall(t, `got("/api/got", {method:"PATCH"})`, "PATCH", "/api/got")

	// 常量拼接 / 模板 / 对象成员常量 / 多轮前向引用收敛
	findAPICall(t, `const BASE = "/api"; fetch(BASE + "/api/v1/users")`, "GET", "/api/api/v1/users")
	findAPICall(t, `fetch("/api/" + id)`, "GET", "/api/EXPR")
	findAPICall(t, "const BASE = \"/api\"; fetch(`${BASE}/v1/${userId}`)", "GET", "/api/v1/EXPR")
	findAPICall(t, `const cfg = {baseURL:"/api", path:"/v1"}; fetch(cfg.baseURL + cfg.path)`, "GET", "/api/v1")
	findAPICall(t, `const BASE="/api"; const u = BASE + PATH, PATH = "/items"; fetch(u)`, "GET", "/api/items")
	findAPICall(t, `const u = BASE + PATH; const BASE = "/api", PATH = "/items"; fetch(u)`, "GET", "/api/items")
	// 超过旧固定 4 轮的反向引用链（6 跳），验证多轮不动点收敛而非固定 4 轮。
	findAPICall(t, `const a = b + "/a"; const b = c + "/b"; const c = d + "/c"; const d = e + "/d"; const e = f + "/e"; const f = "/api/chain"; fetch(a)`,
		"GET", "/api/chain/e/d/c/b/a")
}

func TestCoreJSShadowingNoFalsePositives(t *testing.T) {
	cases := []struct {
		name, js, forbidURL string
	}{
		{"xhr_param", `function f(xhr) { xhr.open("GET", "/api/xhr_shadow") }`, "/api/xhr_shadow"},
		{"obj_param_open", `function f(client) { client.open("GET", "/api/client_shadow") }`, "/api/client_shadow"},
		{"axios_create_param", `function f(axios) { const api = axios.create({baseURL:"/evil"}); api.get("/v1/x"); axios.get("/api/evil2"); }`, "/evil/v1/x"},
		{"axios_get_param", `function f(axios) { const api = axios.create({baseURL:"/evil"}); api.get("/v1/x"); axios.get("/api/evil2"); }`, "/api/evil2"},
		{"jquery_dollar", `function f($) { $.ajax({url:"/api/sh_jq"}); }`, "/api/sh_jq"},
		{"jquery_jQuery", `function f(jQuery) { jQuery.get("/api/sh_jq2"); }`, "/api/sh_jq2"},
		{"request_param", `function f(request) { request({url:"/api/sh_r"}); request("/api/sh_r2"); }`, "/api/sh_r"},
		{"request_url_param", `function f(request) { request("/api/sh_r2"); }`, "/api/sh_r2"},
		{"fetch_param", `function f(fetch) { fetch("/api/sh_f"); }`, "/api/sh_f"},
		{"fetch_const_arrow", `const fetch = (u) => {}; fetch("/api/sh_fc");`, "/api/sh_fc"},
		{"axios_defaults_shadow", `function f(axios) { axios.defaults.baseURL = "/evilbase"; } axios("/real")`, "/evilbase/real"},
	}
	for _, tc := range cases {
		for _, ep := range Analyze([]byte(tc.js)) {
			if ep.SourceKind == "api_endpoint" && ep.URL == tc.forbidURL {
				t.Errorf("[%s] 遮蔽场景产生误报 api_endpoint: %s %s (%s)", tc.name, ep.Method, ep.URL, ep.MatchType)
			}
		}
	}
	// 额外确认 request 参数遮蔽不产生 /api/sh_r2 请求端点，也不让 axios.defaults 被局部遮蔽污染。
	findAPICall(t, `function f(axios) { axios.defaults.baseURL = "/evilbase"; } axios("/real")`, "GET", "/real")

	// 正例对照：同一文件中局部遮蔽函数之外的同名全局调用仍正常识别（遮蔽作用域不外泄）。
	outer := `
		fetch("/api/outer_fetch");
		axios.get("/api/outer_axios");
		$.ajax({url:"/api/outer_jq"});
		function f(fetch, axios, $, xhr) {
			fetch("/api/inner_fetch");
			axios.get("/api/inner_axios");
			$.get("/api/inner_jq");
			xhr.open("GET", "/api/inner_xhr");
		}
	`
	findAPICall(t, outer, "GET", "/api/outer_fetch")
	findAPICall(t, outer, "GET", "/api/outer_axios")
	findAPICall(t, outer, "GET", "/api/outer_jq")
	for _, bad := range []string{"/api/inner_fetch", "/api/inner_axios", "/api/inner_jq", "/api/inner_xhr"} {
		for _, ep := range Analyze([]byte(outer)) {
			if ep.SourceKind == "api_endpoint" && ep.URL == bad {
				t.Fatalf("内部遮蔽调用被误识别: %s %s", ep.Method, ep.URL)
			}
		}
	}
}

// TestCoreJSStaticCapabilityBoundaries 固化解构等运行时/模式绑定边界的现状行为：
// 解构声明不伪造静态常量值（避免把属性键或其他值错绑到本地名），但不影响普通常量与位置端点。
func TestCoreJSStaticCapabilityBoundaries(t *testing.T) {
	for _, js := range []string{
		`const [p] = ["/api/destructured"]; fetch(p)`,
		`const {baseURL} = {baseURL:"/api/destructured_obj"}; fetch(baseURL + "/x")`,
	} {
		for _, ep := range Analyze([]byte(js)) {
			if ep.SourceKind == "api_endpoint" && strings.Contains(ep.URL, "destructured") {
				t.Fatalf("解构绑定不应伪造静态目标 URL: %+v", ep)
			}
		}
	}
}
