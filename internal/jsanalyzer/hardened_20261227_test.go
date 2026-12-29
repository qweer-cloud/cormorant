package jsanalyzer

import (
	"strings"
	"testing"
)

func hardenedHasAPI(eps []Endpoint, url string) bool {
	for _, ep := range eps {
		if ep.SourceKind == "api_endpoint" && ep.URL == url {
			return true
		}
	}
	return false
}

func hardenedFindURL(eps []Endpoint, url string) *Endpoint {
	for i := range eps {
		if eps[i].URL == url {
			return &eps[i]
		}
	}
	return nil
}

// A-M22: window/globalThis/self fetch、括号访问、可选链、别名、import axios。
func TestHardenedJSCallRecognition(t *testing.T) {
	positives := []struct{ name, js, url string }{
		{"window_fetch", `window.fetch("/api/win-fetch")`, "/api/win-fetch"},
		{"globalthis_fetch", `globalThis.fetch("/api/gt-fetch")`, "/api/gt-fetch"},
		{"self_fetch", `self.fetch("/api/self-fetch")`, "/api/self-fetch"},
		{"axios_bracket", `axios["get"]("/api/bracket")`, "/api/bracket"},
		{"axios_optional_chain", `axios?.get("/api/opt-chain")`, "/api/opt-chain"},
		{"fetch_optional_chain", `fetch?.("/api/fetch-opt")`, "/api/fetch-opt"},
		{"fetch_alias", `const f = fetch; f("/api/alias-fetch")`, "/api/alias-fetch"},
		{"window_fetch_alias", `const f = window.fetch; f("/api/alias-win")`, "/api/alias-win"},
		{"axios_alias", `const http = axios; http.get("/api/alias-axios")`, "/api/alias-axios"},
		{"axios_get_destruct", `const { get } = axios; get("/api/destruct-get")`, "/api/destruct-get"},
		{"import_axios", "import axios from 'axios';\naxios.get(\"/api/import-axios\")", "/api/import-axios"},
		{"import_axios_alias", "import http from 'axios';\nhttp.post(\"/api/import-http\", {})", "/api/import-http"},
		{"require_axios", `const axios = require('axios'); axios.get("/api/require-axios")`, "/api/require-axios"},
		{"import_fetch_pkg", "import fetch from 'node-fetch';\nfetch(\"/api/import-fetch\")", "/api/import-fetch"},
		{"axios_create_no_base", `const api = axios.create({headers:{a:"1"}}); api.get("/api/no-base")`, "/api/no-base"},
		{"axios_create_var_cfg", `const cfg = {baseURL:"/gw"}; const api = axios.create(cfg); api.get("/items")`, "/gw/items"},
		{"axios_create_spread_cfg", `const base = {baseURL:"/gw2"}; const api = axios.create({...base}); api.get("/items")`, "/gw2/items"},
	}
	for _, tc := range positives {
		t.Run(tc.name, func(t *testing.T) {
			eps := Analyze([]byte(tc.js))
			if !hardenedHasAPI(eps, tc.url) {
				t.Errorf("应识别 api_endpoint %s，实际 %+v", tc.url, eps)
			}
		})
	}
	// import from local module still shadowed (not the axios package).
	eps := Analyze([]byte("import axios from './myaxios';\naxios.get(\"/api/local-axios\")"))
	if hardenedHasAPI(eps, "/api/local-axios") {
		t.Errorf("本地模块 axios 不应按全局 axios 识别: %+v", eps)
	}
	// fs.open(path, flags) 不是 XHR。
	eps = Analyze([]byte(`fs.open("/etc/passwd", "r")`))
	for _, ep := range eps {
		if ep.SourceKind == "api_endpoint" {
			t.Errorf("fs.open 不应产生 api_endpoint: %+v", ep)
		}
	}
	// 配置对象重复键取最后一个（JS 语义）。
	eps = Analyze([]byte(`axios({url:"/api/old", url:"/api/new", method:"GET", method:"POST"})`))
	ep := hardenedFindURL(eps, "/api/new")
	if ep == nil || ep.Method != "POST" {
		t.Errorf("重复键应取最后值 url=/api/new method=POST，实际 %+v", eps)
	}
	if hardenedFindURL(eps, "/api/old") != nil {
		t.Errorf("重复键旧 url 不应出现: %+v", eps)
	}
	// spread / 简写 / 计算键配置。
	eps = Analyze([]byte(`const url = "/api/shorthand"; axios({url, method:"POST"})`))
	if !hardenedHasAPI(eps, "/api/shorthand") {
		t.Errorf("简写属性 url 应识别: %+v", eps)
	}
	eps = Analyze([]byte(`axios({["url"]:"/api/computed", ["method"]:"PUT"})`))
	ep = hardenedFindURL(eps, "/api/computed")
	if ep == nil || ep.Method != "PUT" {
		t.Errorf("计算键配置应识别: %+v", eps)
	}
	eps = Analyze([]byte(`const cfg = {url:"/api/spread", method:"DELETE"}; axios({...cfg})`))
	ep = hardenedFindURL(eps, "/api/spread")
	if ep == nil || ep.Method != "DELETE" {
		t.Errorf("spread 配置应识别: %+v", eps)
	}
	// verb 调用 cfg baseURL 与实例 base 不双重拼接（cfg 覆盖实例）。
	eps = Analyze([]byte(`const api = axios.create({baseURL:"/inst"}); api.get("/items", {baseURL:"/cfg"})`))
	if !hardenedHasAPI(eps, "/cfg/items") {
		t.Errorf("cfg baseURL 应覆盖实例 base，实际 %+v", eps)
	}
}

// A-M23 低风险改进: 空字符串常量绑定、for 作用域不泄漏、XHR extras 不串扰。
func TestHardenedJSScopeImprovements(t *testing.T) {
	eps := Analyze([]byte(`const BASE = ""; fetch(BASE + "/api/empty-base")`))
	if !hardenedHasAPI(eps, "/api/empty-base") {
		t.Errorf("空字符串常量应绑定并拼接: %+v", eps)
	}
	// let 在 for 初始化声明不得泄漏到循环外遮蔽/绑定。
	eps = Analyze([]byte(`const u = "/api/outer"; for (let u = "/api/inner"; false;) {} fetch(u)`))
	if !hardenedHasAPI(eps, "/api/outer") {
		t.Errorf("for 内 let 不应泄漏覆盖外层常量: %+v", eps)
	}
	// 同 receiver 两次 open/send 的 headers/body 不串扰到第一次。
	js := `const xhr = new XMLHttpRequest();
xhr.open("POST", "/api/first"); xhr.setRequestHeader("X-First","1"); xhr.send(JSON.stringify({a:1}));
xhr.open("POST", "/api/second"); xhr.setRequestHeader("X-Second","2"); xhr.send(JSON.stringify({b:2}));`
	eps = Analyze([]byte(js))
	first := hardenedFindURL(eps, "/api/first")
	second := hardenedFindURL(eps, "/api/second")
	if first == nil || second == nil {
		t.Fatalf("两次 XHR 都应识别: %+v", eps)
	}
	if strings.Join(first.HeaderNames, ",") != "X-First" || strings.Join(first.BodyParams, ",") != "a" {
		t.Errorf("第一次 XHR extras 串扰: headers=%v body=%v", first.HeaderNames, first.BodyParams)
	}
	if strings.Join(second.HeaderNames, ",") != "X-Second" || strings.Join(second.BodyParams, ",") != "b" {
		t.Errorf("第二次 XHR extras 串扰: headers=%v body=%v", second.HeaderNames, second.BodyParams)
	}
}

// A-M24: JS 字符串解码（代理对、\0、行续接、非法 \x、超范围码点）。
func TestHardenedJSStringDecode(t *testing.T) {
	if got := Unescape(`\uD83D\uDE00`); got != "\U0001F600" {
		t.Errorf("代理对解码=%q want 😀", got)
	}
	if got := Unescape(`a\0b`); got != "a\x00b" {
		t.Errorf("\\0 解码=%q want NUL", got)
	}
	if got := Unescape("a\\\nb"); got != "ab" {
		t.Errorf("行续接解码=%q want ab", got)
	}
	if got := Unescape(`\u{1F600}`); got != "\U0001F600" {
		t.Errorf("码点转义=%q want 😀", got)
	}
	if got := Unescape(`\u{110000}`); strings.ContainsRune(got, rune(0x110000)) {
		t.Errorf("超范围码点不应产生非法 rune: %q", got)
	}
	// 端点 URL 中的代理对不损坏。
	eps := Analyze([]byte(`fetch("/api/\uD83D\uDE00")`))
	if hardenedFindURL(eps, "/api/\U0001F600") == nil {
		t.Errorf("URL 代理对端点应完整: %+v", eps)
	}
}

// A-M25: 请求调用不硬过滤静态扩展名/assets/node_modules；gateway 段、
// 相对端点裸字符串低置信保留。
func TestHardenedJSEndpointClassification(t *testing.T) {
	for _, tc := range []struct{ js, url string }{
		{`fetch("/api/export.pdf")`, "/api/export.pdf"},
		{`fetch("/assets/api/users")`, "/assets/api/users"},
		{`fetch("/node_modules/pkg/api")`, "/node_modules/pkg/api"},
		{`fetch("/gateway/users")`, "/gateway/users"},
	} {
		eps := Analyze([]byte(tc.js))
		ep := hardenedFindURL(eps, tc.url)
		if ep == nil || ep.SourceKind != "api_endpoint" {
			t.Errorf("请求调用 %s 不应被硬过滤: %+v", tc.url, eps)
		}
	}
	// 裸字符串 gateway / 相对端点低置信保留。
	eps := Analyze([]byte(`const a = "/gateway/users/list"; const b = "users/list";`))
	if ep := hardenedFindURL(eps, "/gateway/users/list"); ep == nil {
		t.Errorf("gateway 裸路径应低置信保留: %+v", eps)
	}
	if ep := hardenedFindURL(eps, "users/list"); ep == nil || ep.Confidence >= 70 {
		t.Errorf("相对端点裸字符串应低置信保留: %+v", eps)
	}
	// MIME 字符串不得当相对端点。
	eps = Analyze([]byte(`const m = "application/json"; const n = "text/html";`))
	if hardenedFindURL(eps, "application/json") != nil || hardenedFindURL(eps, "text/html") != nil {
		t.Errorf("MIME 字符串不应成为端点: %+v", eps)
	}
	// 配置相对 URL。
	eps = Analyze([]byte(`const cfg = {apiUrl: "api/users"};`))
	if hardenedFindURL(eps, "api/users") == nil {
		t.Errorf("配置相对 URL api/users 应保留: %+v", eps)
	}
}

// A-L7/L8: LooksLikeJavaScript 不被 .open( 日志触发；formatJSNumber JS 语义。
func TestHardenedJSMisc(t *testing.T) {
	if LooksLikeJavaScript("2026-12-27 INFO db.open(connection) ok") {
		t.Error("普通日志含 .open( 不应触发 JS 分析")
	}
	if !LooksLikeJavaScript(`fetch("/api/x")`) {
		t.Error("fetch 应触发 JS 分析")
	}
	if got := formatJSNumber(1e21); got != "1e+21" {
		t.Errorf("formatJSNumber(1e21)=%q want 1e+21", got)
	}
	if got := formatJSNumber(1e-7); got != "1e-7" {
		t.Errorf("formatJSNumber(1e-7)=%q want 1e-7", got)
	}
	if got := formatJSNumber(0.000001); got != "0.000001" {
		t.Errorf("formatJSNumber(1e-6)=%q want 0.000001", got)
	}
	// ExpressionPlaceholder 是 const（编译期保证，此处锚定值）。
	if ExpressionPlaceholder != "EXPR" {
		t.Errorf("ExpressionPlaceholder=%q", ExpressionPlaceholder)
	}
}
