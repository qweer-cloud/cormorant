package jsanalyzer

import (
	"strings"
	"testing"
)

func hasApiEndpointURL(eps []Endpoint, u string) bool {
	for _, ep := range eps {
		if ep.SourceKind == "api_endpoint" && ep.URL == u {
			return true
		}
	}
	return false
}

func TestWBFinalScopeBindings(t *testing.T) {
	neg := []struct{ name, js, url string }{
		{"arrow_single_request", `const f = request => request("/api/v1/local-arrow");`, "/api/v1/local-arrow"},
		{"arrow_single_fetch", `const f = fetch => fetch("/api/v1/local-arrow-fetch");`, "/api/v1/local-arrow-fetch"},
		{"arrow_single_axios", `const f = axios => axios.get("/api/v1/local-arrow-axios");`, "/api/v1/local-arrow-axios"},
		{"arrow_async_request", `const f = async request => request("/api/v1/local-async-arrow");`, "/api/v1/local-async-arrow"},
		{"import_named_request", "import { request } from './client';\nrequest(\"/api/v1/imported\");", "/api/v1/imported"},
		{"import_default_fetch", "import fetch from './myfetch';\nfetch(\"/api/v1/imported-fetch\");", "/api/v1/imported-fetch"},
		{"import_default_axios", "import axios from './myaxios';\naxios.get(\"/api/v1/imported-axios\");", "/api/v1/imported-axios"},
		{"import_alias_local_is_request", "import { something as request } from './client';\nrequest(\"/api/v1/imported-alias-local\");", "/api/v1/imported-alias-local"},
		{"import_ns_request", "import * as request from './client';\nrequest(\"/api/v1/ns-import\");", "/api/v1/ns-import"},
		{"destruct_const_request", "const { request } = myClient;\nrequest(\"/api/v1/destruct\");", "/api/v1/destruct"},
		{"destruct_pair_key_request", "const { x: request } = myClient;\nrequest(\"/api/v1/destruct-pair\");", "/api/v1/destruct-pair"},
		{"destruct_require_request", "const { request } = require('./client');\nrequest(\"/api/v1/req-destruct\");", "/api/v1/req-destruct"},
		{"array_destruct_request", "const [request] = arr;\nrequest(\"/api/v1/arr-destruct\");", "/api/v1/arr-destruct"},
		{"catch_param_request", "try { x(); } catch (request) {\n  request(\"/api/v1/catch\");\n}", "/api/v1/catch"},
		{"catch_param_fetch", "try { x(); } catch (fetch) { fetch(\"/api/v1/catch-fetch\"); }", "/api/v1/catch-fetch"},
		{"arrow_destruct_request", `const f = ({ request }) => request("/api/v1/arrow-destruct");`, "/api/v1/arrow-destruct"},
		{"method_param_request", `class C { m(request) { request("/api/v1/method-param"); } }`, "/api/v1/method-param"},
	}
	for _, tc := range neg {
		t.Run(tc.name, func(t *testing.T) {
			eps := Analyze([]byte(tc.js))
			for _, ep := range eps {
				if ep.SourceKind == "api_endpoint" && ep.URL == tc.url {
					t.Errorf("局部绑定遮蔽被误判为高置信 api_endpoint: %s -> %+v", tc.name, ep)
				}
			}
			if hasApiEndpointURL(eps, tc.url) {
				t.Errorf("局部绑定调用生成了 api_endpoint: %s url=%s", tc.name, tc.url)
			}
		})
	}

	// 正向：无局部绑定的全局调用正常识别；解构属性键/导入原名不当作本地绑定名过度遮蔽。
	pos := []string{
		`fetch("/api/v1/global-fetch");`,
		`request({url: "/api/v1/global-request", method: "POST"});`,
		`axios.get("/api/v1/global-axios");`,
	}
	for _, js := range pos {
		eps := Analyze([]byte(js))
		if len(endpointsOfKind(eps, "api_endpoint")) == 0 {
			t.Errorf("未遮蔽全局调用未识别: js=%s", js)
		}
	}
	// 解构别名：仅本地绑定名 r 被声明，属性键 request 不应被 blocked
	keyAlias := `const { request: r } = myClient; request({url: "/api/v1/global-after-key-alias", method: "GET"});`
	findOne(t, Analyze([]byte(keyAlias)), func(e Endpoint) bool {
		return e.SourceKind == "api_endpoint" && e.URL == "/api/v1/global-after-key-alias" && e.MatchType == "request"
	})
	// import 别名 import { request as r }：本地绑定名是 r，不应连带屏蔽全局 request
	impAlias := "import { request as r } from './client';\nrequest({url: \"/api/v1/global-after-import-alias\"});"
	findOne(t, Analyze([]byte(impAlias)), func(e Endpoint) bool {
		return e.SourceKind == "api_endpoint" && e.URL == "/api/v1/global-after-import-alias" && e.MatchType == "request"
	})
	// axios.create 实例不因通用遮蔽逻辑退化
	inst := `const api = axios.create({baseURL: "/gw"}); api.get("/items");`
	findOne(t, Analyze([]byte(inst)), func(e Endpoint) bool {
		return e.SourceKind == "api_endpoint" && e.URL == "/gw/items" && e.MatchType == "axios.get" && e.Confidence >= 85
	})
}

func TestWBFinalFallbackScopeAndRecovery(t *testing.T) {
	// 含语法错误的局部遮蔽样本（覆盖任务要求的全部局部绑定形式）
	brokenShadow := []struct{ name, js, badURL string }{
		{"local_fn_request", "function outer() {\n  function request(x) { return x; }\n  request(\"/api/v1/local-fn-in-err\");\n  let broken = ;\n}\n", "/api/v1/local-fn-in-err"},
		{"param_request", "function outer(request) {\n  request(\"/api/v1/local-param-in-err\");\n  let broken = ;\n}\n", "/api/v1/local-param-in-err"},
		{"param_fetch", "function outer(fetch) {\n  fetch(\"/api/v1/local-fetch-in-err\");\n  let broken = ;\n}\n", "/api/v1/local-fetch-in-err"},
		{"param_axios", "function outer(axios) {\n  axios.get(\"/api/v1/local-axios-in-err\");\n  let broken = ;\n}\n", "/api/v1/local-axios-in-err"},
		{"const_request", "function outer() {\n  const request = myFn;\n  request(\"/api/v1/local-const-in-err\");\n  let broken = ;\n}\n", "/api/v1/local-const-in-err"},
		{"arrow_param_request", "const f = (request => {\n  request(\"/api/fb/arrow-param-in-err\");\n  let broken = ;\n})\n", "/api/fb/arrow-param-in-err"},
		{"import_request", "import { request } from './m';\nrequest(\"/api/fb/import-broken\");\nconst z = ;\n", "/api/fb/import-broken"},
		{"catch_request", "try { x(); } catch (request) {\n  request(\"/api/fb/catch-broken\");\n  const z = ;\n}\n", "/api/fb/catch-broken"},
		{"destruct_request", "function outer() {\n  const { request } = obj;\n  request(\"/api/fb/destruct-broken\");\n  let z = ;\n}\n", "/api/fb/destruct-broken"},
	}
	for _, tc := range brokenShadow {
		t.Run("bad_"+tc.name, func(t *testing.T) {
			eps, warns := AnalyzeDetailed([]byte(tc.js))
			if len(warns) == 0 {
				t.Logf("提示：样本未产生解析告警（AST 主轮已处理）")
			}
			for _, ep := range eps {
				if ep.SourceKind == "api_endpoint" && ep.URL == tc.badURL {
					t.Errorf("容错恢复丢失局部作用域，局部调用被误判为全局请求: %s -> %+v", tc.name, ep)
				}
			}
		})
	}

	// WB round2 原始探针文件内容（自包含嵌入）：局部函数/参数误报须为 0，但尾部全局 fetch 必须恢复
	wbFbBrokenShadow := `function f(request) {
  request("/api/fb/broken-param-request");
  const x = ;
}
function g(fetch) {
  fetch("/api/fb/broken-param-fetch");
  let y = ;
}
function request(x) { return x; }
request("/api/fb/broken-fn-request");
fetch("/api/fb/real-after-error");
`
	eps, _ := AnalyzeDetailed([]byte(wbFbBrokenShadow))
	for _, bad := range []string{"/api/fb/broken-param-request", "/api/fb/broken-param-fetch", "/api/fb/broken-fn-request"} {
		if hasApiEndpointURL(eps, bad) {
			t.Errorf("WB fb_broken_shadow 局部误报未消除: %s", bad)
		}
	}
	findOne(t, eps, func(e Endpoint) bool { return e.SourceKind == "api_endpoint" && e.URL == "/api/fb/real-after-error" })

	// 语法错误后的全局 request 恢复 + 局部函数作用域外恢复
	sg := `function outer() {
  const request = myFn;
  request("/api/v1/local-in-err2");
  let broken = ;
}
request({url:"/api/v1/global-after-err", method:"POST"});
`
	sgEps := Analyze([]byte(sg))
	if hasApiEndpointURL(sgEps, "/api/v1/local-in-err2") {
		t.Error("局部 const request 在 fallback 中被误判")
	}
	findOne(t, sgEps, func(e Endpoint) bool {
		return e.SourceKind == "api_endpoint" && e.URL == "/api/v1/global-after-err" && e.Method == "POST" && e.MatchType == "request"
	})

	// 原有 broken.js / broken2.js / WB fb_broken2.js 正向恢复能力不退化
	posCases := []struct {
		js   string
		want []string
	}{
		{"function broken( { let x = ; }\n@@@\nfetch(\"/api/v1/after-broken?q=1\");\naxios.get(\"/api/v1/after-invalid\");\n",
			[]string{"/api/v1/after-broken?q=1", "/api/v1/after-invalid"}},
		{"const a = ;\nfetch(\"/api/v1/after-semi\");\nconst b = 1;\n$.get(\"/api/v1/after-get\");\n",
			[]string{"/api/v1/after-semi", "/api/v1/after-get"}},
		{"const a = ;\nfetch(\"/api/fb/after-error\");\naxios.post(\"/api/fb/post-after\", {x:1});\nconst b = ;\n$.get(\"/api/fb/get-after\");\n",
			[]string{"/api/fb/after-error", "/api/fb/post-after", "/api/fb/get-after"}},
	}
	for _, pc := range posCases {
		gotEps := Analyze([]byte(pc.js))
		for _, w := range pc.want {
			findOne(t, gotEps, func(e Endpoint) bool { return e.SourceKind == "api_endpoint" && e.URL == w })
		}
	}
}

func TestWBFinalBlockAndTryAssignment(t *testing.T) {
	// 1) 普通无条件代码块：赋值必须传播到外层绑定（块外与块内后续调用均取新值）
	blk := "let u=\"/api/old\";\n{ u=\"/api/new\"; }\nfetch(u);"
	blkEps := Analyze([]byte(blk))
	findOne(t, blkEps, func(e Endpoint) bool {
		return e.SourceKind == "api_endpoint" && e.URL == "/api/new" && e.Source == "fetch(u)"
	})
	if hasApiEndpointURL(blkEps, "/api/old") {
		t.Error("普通代码块赋值后仍输出旧值 /api/old")
	}

	bothBlk := "let u=\"/api/old-b\";\n{ u=\"/api/new-b\"; fetch(u); }\nfetch(u);"
	bEps := Analyze([]byte(bothBlk))
	cntNew := 0
	for _, ep := range bEps {
		if ep.SourceKind == "api_endpoint" && ep.Source == "fetch(u)" {
			if ep.URL == "/api/new-b" {
				cntNew++
			} else {
				t.Errorf("普通块内外调用 URL 不一致/陈旧: %+v", ep)
			}
		}
	}
	if cntNew != 2 {
		t.Errorf("块内与块外两处 fetch(u) 都应取 /api/new-b，实际 %d", cntNew)
	}

	// 多层普通代码块传播
	multi := `let u="/api/l0"; { { { u="/api/l3"; } } } fetch(u);`
	findOne(t, Analyze([]byte(multi)), func(e Endpoint) bool { return e.SourceKind == "api_endpoint" && e.URL == "/api/l3" })

	// 内层 let 局部遮蔽不得覆盖外层变量
	shadowB := `let u="/api/outer"; { let u="/api/inner"; u="/api/inner2"; fetch(u); } fetch(u);`
	sEps := Analyze([]byte(shadowB))
	findOne(t, sEps, func(e Endpoint) bool { return e.SourceKind == "api_endpoint" && e.URL == "/api/inner2" })
	findOne(t, sEps, func(e Endpoint) bool { return e.SourceKind == "api_endpoint" && e.URL == "/api/outer" })

	// 2) try/catch/finally：块后调用不得继续使用已失效旧值
	uncertainJs := []string{
		"let u=\"/api/old-try\";\ntry { u=\"/api/new-try\"; } catch(e) {}\nfetch(u);",
		"let u=\"/api/old-tryd\";\ntry { u=other(); } catch(e) {}\nfetch(u);",
		"let u=\"/api/old-catch\";\ntry { x(); } catch(e) { u=\"/api/new-catch\"; }\nfetch(u);",
		"let u=\"/api/old-finally\";\ntry { x(); } finally { u=\"/api/new-finally\"; }\nfetch(u);",
		"let u=\"/api/old-combo\";\ntry { u=\"/api/t\"; } catch(e) { u=\"/api/c\"; } finally { u=\"/api/f\"; }\nfetch(u);",
	}
	for _, js := range uncertainJs {
		eps := Analyze([]byte(js))
		for _, ep := range eps {
			if ep.SourceKind == "api_endpoint" && strings.Contains(ep.URL, "/old-") {
				t.Errorf("try/catch/finally 后仍输出旧值确定接口: js=%s ep=%+v", js, ep)
			}
		}
	}
	// 未受影响静态常量正常保留（防止无差别清空全部常量）
	keep := `const keep = "/api/keep-const"; let u="/api/old-x"; try { u="/api/new-x"; } catch(e) {} fetch(keep);`
	findOne(t, Analyze([]byte(keep)), func(e Endpoint) bool { return e.SourceKind == "api_endpoint" && e.URL == "/api/keep-const" })

	// 解构赋值不得保留旧值（WB p02_dataflow.js 中的 [ds] = [...] 样本）
	destructAssign := "let ds = \"/api/d/ds-old\";\n[ds] = [\"/api/d/ds-new\"];\nfetch(ds);"
	for _, ep := range Analyze([]byte(destructAssign)) {
		if ep.SourceKind == "api_endpoint" && ep.URL == "/api/d/ds-old" {
			t.Errorf("解构赋值后仍输出旧值确定接口: %+v", ep)
		}
	}
}

func TestWBFinalBoolNullPlus(t *testing.T) {
	cases := []struct {
		expr   string
		want   string
		static bool
	}{
		{"true + 2", "3", true},
		{"false + 1", "1", true},
		{"null + 2", "2", true},
		{`true + "2"`, "true2", true},
		{`null + "2"`, "null2", true},
		{`"2" + true`, "2true", true},
		{"true + true", "2", true},
		{"false + null", "0", true},
		{`(true + 2) + "px"`, "3px", true},
		{"`b${true + 2}`", "b3", true},
		{"`b${null + 2}`", "b2", true},
		{"`b${false + 1}`", "b1", true},
		{"getBool() + 1", "EXPR1", false},
		{"undefined + 1", "EXPR1", false},
		{"true + 2 + u", "3EXPR", false},
	}
	for _, tc := range cases {
		got, st := evalExprDirect(t, tc.expr)
		t.Logf("FINAL_P01 expr=%s got=%q static=%v", tc.expr, got, st)
		if got != tc.want || st != tc.static {
			t.Errorf("evalString(%s) = (%q, %v)，期望 (%q, %v)", tc.expr, got, st, tc.want, tc.static)
		}
	}
	eps := Analyze([]byte("fetch(\"/api/b\" + (true + 2)); fetch(\"/api/b\" + (null + 2)); fetch(`/api/b${false + 1}`);"))
	findOne(t, eps, func(e Endpoint) bool { return e.SourceKind == "api_endpoint" && e.URL == "/api/b3" })
	findOne(t, eps, func(e Endpoint) bool { return e.SourceKind == "api_endpoint" && e.URL == "/api/b2" })
	findOne(t, eps, func(e Endpoint) bool { return e.SourceKind == "api_endpoint" && e.URL == "/api/b1" })
	for _, bad := range []string{"/api/btrue2", "/api/bnull2", "/api/bfalse1"} {
		if hasApiEndpointURL(eps, bad) {
			t.Errorf("boolean/null 错误拼接 URL 仍存在: %s", bad)
		}
	}
}

func TestWBFinalP1ConfigURL(t *testing.T) {
	// 1) 通用配置 baseURL 产生一次 configured_url，且不重复产生 bare_url_reference
	for _, tc := range []struct{ js, key, wantURL string }{
		{`const cfg = { baseURL: "/api", timeout: 3000 };`, "baseURL", "/api"},
		{`const cfg = { baseUrl: "/api/v2" };`, "baseUrl", "/api/v2"},
		{`const cfg = { baseURL: "/gw", timeout: 3000 };`, "baseURL", "/gw"},
	} {
		eps := Analyze([]byte(tc.js))
		var cfgCnt, bareCnt int
		for _, ep := range eps {
			if ep.URL != tc.wantURL {
				continue
			}
			switch ep.SourceKind {
			case "configured_url":
				cfgCnt++
			case "bare_url_reference":
				bareCnt++
			}
		}
		if cfgCnt != 1 || bareCnt != 0 {
			t.Errorf("baseURL 配置线索数量异常（应 configured_url=1, bare=0）: tc=%v cfg=%d bare=%d eps=%+v", tc, cfgCnt, bareCnt, eps)
		}
	}
	// 保留 loginUrl/apiUrl/searchApi/endpoint
	multi := `const cfg = { loginUrl: "/api/login", apiUrl: "/api/items", searchApi: "/search/fulltext/query", endpoint: "/api/ep" };`
	mEps := endpointsOfKind(Analyze([]byte(multi)), "configured_url")
	for _, u := range []string{"/api/login", "/api/items", "/search/fulltext/query", "/api/ep"} {
		found := false
		for _, e := range mEps {
			if e.URL == u {
				found = true
			}
		}
		if !found {
			t.Errorf("已有 URL 配置键识别退化，缺 %q", u)
		}
	}
	// axios.create / axios.defaults.baseURL 原有行为不退化且不重复生成 configured_url
	axCreate := `const api = axios.create({baseURL: "/gateway"}); api.get("/v1/items");`
	acEps := Analyze([]byte(axCreate))
	for _, e := range acEps {
		if e.SourceKind == "configured_url" && e.URL == "/gateway" {
			t.Errorf("axios.create 的 baseURL 被重复生成了 configured_url: %+v", e)
		}
	}
	findOne(t, acEps, func(e Endpoint) bool {
		return e.SourceKind == "api_endpoint" && e.URL == "/gateway/v1/items" && e.MatchType == "axios.get"
	})
	axDef := `axios.defaults.baseURL = "/gw2"; axios.get("/v2/items");`
	axDefEps := Analyze([]byte(axDef))
	for _, e := range axDefEps {
		if e.SourceKind == "configured_url" {
			t.Errorf("axios.defaults.baseURL 不应生成 configured_url: %+v", e)
		}
	}
	findOne(t, axDefEps, func(e Endpoint) bool { return e.SourceKind == "api_endpoint" && e.URL == "/gw2/v2/items" })

	// 2) 敏感键值为完整 HTTP URL 也不得产生 configured_url
	sensitive := []string{
		`{apiCredential: "https://auth.example.com/v1/token"}`,
		`{apiToken: "https://example.com/token"}`,
		`const cfg = { apiCredential: "https://api.example.com/v1/x" };`,
		`const cfg = { apiToken: "https://auth.example.com/v1/token" };`,
	}
	for _, js := range sensitive {
		for _, ep := range Analyze([]byte(js)) {
			if ep.SourceKind == "configured_url" || ep.MatchType == "configObject" {
				t.Errorf("敏感键完整 URL 值绕过排除规则生成了 configured_url: js=%s ep=%+v", js, ep)
			}
		}
	}
}
