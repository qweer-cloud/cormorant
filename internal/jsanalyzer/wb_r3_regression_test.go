package jsanalyzer

import (
	"strings"
	"testing"
)

func countApiEndpointsAt(eps []Endpoint, url string, startByte int) int {
	n := 0
	for _, ep := range eps {
		if ep.SourceKind == "api_endpoint" && ep.URL == url && (startByte < 0 || ep.Position.StartByte == startByte) {
			n++
		}
	}
	return n
}

func findCallByteOffset(t *testing.T, src string, anchor string, occurrence int) int {
	t.Helper()
	idx := -1
	cur := 0
	for i := 0; i < occurrence; i++ {
		p := strings.Index(src[cur:], anchor)
		if p < 0 {
			t.Fatalf("anchor 未找到: %q occ=%d", anchor, occurrence)
		}
		cur = cur + p
		idx = cur
		cur += len(anchor)
	}
	return idx
}

// TestR3MultiErrorGlobalRecoveryAndSiblingScope 验证多个错误函数密集排列时：
// 局部参数/函数遮蔽不外泄污染全局，错误函数之间与之后的 fetch/request/axios 全局调用全部恢复。
func TestR3MultiErrorGlobalRecoveryAndSiblingScope(t *testing.T) {
	// 子用例 1：无 import，三类全局调用 fetch / request / axios 交替穿插在不同参数名的错误函数之间
	js := `function alpha(pFetch) {
  fetch(pFetch);
  fetch("/r3/local-shadow-a-hidden");
  const bad1 = ;
}
fetch("/r3/global-between-1");
function beta(pReq) {
  request(pReq);
  const bad2 = ;
}
request({ url: "/r3/global-between-req", method: "POST" });
function gamma(pAx) {
  axios.get(pAx);
  let bad3 = ;
}
axios.get("/r3/global-between-axios");
function delta(fetch) {
  fetch("/r3/local-param-fetch-hidden");
  var bad4 = ;
}
function epsilon(request) {
  request("/r3/local-param-req-hidden");
  let bad5 = ;
}
axios.get("/r3/global-after-all-axios?ok=1");
fetch("/r3/global-after-all-fetch");
request({ url: "/r3/global-after-all-req", method: "PATCH" });
`
	src := []byte(js)
	eps := Analyze(src)
	// 正向：三类全局调用在错误函数之间和之后全部检出，位置精确
	wantPos := []struct {
		url, method, mt, callPrefix string
	}{
		{"/r3/global-between-1", "GET", "fetch", `fetch("/r3/global-between-1")`},
		{"/r3/global-between-req", "POST", "request", `request({ url: "/r3/global-between-req"`},
		{"/r3/global-between-axios", "GET", "axios.get", `axios.get("/r3/global-between-axios")`},
		{"/r3/global-after-all-axios?ok=1", "GET", "axios.get", `axios.get("/r3/global-after-all-axios`},
		{"/r3/global-after-all-fetch", "GET", "fetch", `fetch("/r3/global-after-all-fetch")`},
		{"/r3/global-after-all-req", "PATCH", "request", `request({ url: "/r3/global-after-all-req"`},
	}
	for _, w := range wantPos {
		ep := findOne(t, eps, func(e Endpoint) bool {
			return e.SourceKind == "api_endpoint" && e.URL == w.url && e.Method == w.method && e.MatchType == w.mt
		})
		assertPositionConsistent(t, src, ep)
		wantByte := findCallByteOffset(t, js, w.callPrefix, 1)
		if ep.Position.StartByte != wantByte {
			t.Errorf("%s 调用位置 StartByte 不符: got=%d want=%d (src=%q)", w.url, ep.Position.StartByte, wantByte, ep.Source)
		}
	}
	// 负向：局部参数名 pFetch/pReq 不是库名，真实局部参数名 fetch/request 的局部调用不得成为全局请求
	for _, bad := range []string{"/r3/local-param-fetch-hidden", "/r3/local-param-req-hidden"} {
		for _, ep := range eps {
			if ep.SourceKind == "api_endpoint" && ep.URL == bad {
				t.Errorf("局部参数遮蔽仍产生伪 api_endpoint: %+v", ep)
			}
		}
	}

	// 子用例 2：明确以库名为局部参数/局部函数的密集错误函数（混合本地/兄弟不同参数名不互相污染）
	js2 := `function m1(fetch) {
  fetch("/r3/l1-fetch-hidden");
  let e1 = ;
}
fetch("/r3/g-fetch-1");
function m2(request) {
  request("/r3/l2-request-hidden");
  let e2 = ;
}
request({ url: "/r3/g-request-1", method: "POST" });
function m3(axios) {
  axios.get("/r3/l3-axios-hidden");
  let e3 = ;
}
axios.get("/r3/g-axios-1");
function m4() {
  function request(x) { return x; }
  request("/r3/local-fn-request-hidden");
  const e4 = ;
}
fetch("/r3/g-fetch-2");
axios.post("/r3/g-axios-post-2", { a: 1 });
`
	eps2 := Analyze([]byte(js2))
	for _, bad := range []string{"/r3/l1-fetch-hidden", "/r3/l2-request-hidden", "/r3/l3-axios-hidden", "/r3/local-fn-request-hidden"} {
		for _, ep := range eps2 {
			if ep.SourceKind == "api_endpoint" && ep.URL == bad {
				t.Errorf("密集错误函数局部调用被误判为全局接口: %+v", ep)
			}
		}
	}
	findOne(t, eps2, func(e Endpoint) bool { return e.SourceKind == "api_endpoint" && e.URL == "/r3/g-fetch-1" })
	findOne(t, eps2, func(e Endpoint) bool {
		return e.SourceKind == "api_endpoint" && e.URL == "/r3/g-request-1" && e.Method == "POST"
	})
	findOne(t, eps2, func(e Endpoint) bool {
		return e.SourceKind == "api_endpoint" && e.URL == "/r3/g-axios-1" && e.Method == "GET"
	})
	findOne(t, eps2, func(e Endpoint) bool { return e.SourceKind == "api_endpoint" && e.URL == "/r3/g-fetch-2" })
	findOne(t, eps2, func(e Endpoint) bool {
		return e.SourceKind == "api_endpoint" && e.URL == "/r3/g-axios-post-2" && e.Method == "POST"
	})
}

// TestR3ShadowFormsInMultiErrorAndModuleImport 覆盖箭头参数、import、catch 在密集多错误环境中的遮蔽。
func TestR3ShadowFormsInMultiErrorAndModuleImport(t *testing.T) {
	// import request 模块级绑定：整个模块内 request 都不是全局库；fetch/axios 为真实全局库
	jsImport := `import { request } from "./r3-shim.mjs";
function e1(x) { let a = ; }
request("/r3/imp-local-request-hidden");
fetch("/r3/imp-global-fetch-mid");
function e2(fetchParam) { const b = ; }
axios.get("/r3/imp-global-axios-mid");
`
	eps := Analyze([]byte(jsImport))
	if hasApiEndpointURL(eps, "/r3/imp-local-request-hidden") {
		t.Error("模块 import request 在错误文件中被误判为全局 request")
	}
	findOne(t, eps, func(e Endpoint) bool { return e.SourceKind == "api_endpoint" && e.URL == "/r3/imp-global-fetch-mid" })
	findOne(t, eps, func(e Endpoint) bool { return e.SourceKind == "api_endpoint" && e.URL == "/r3/imp-global-axios-mid" })

	// 单参数箭头、catch、局部解构在含其他语法错误的文件内仍局部生效
	jsForms := `const arrowR = request => request("/r3/arrow-local-req-hidden");
function errBlock1() { let bad1 = ; }
try { work(); } catch (request) {
  request("/r3/catch-local-req-hidden");
  let bad2 = ;
}
fetch("/r3/global-fetch-after-forms");
{
  const { request } = localObj;
  request("/r3/destruct-local-req-hidden");
  const bad3 = ;
}
axios.get("/r3/global-axios-after-forms");
`
	eps2 := Analyze([]byte(jsForms))
	for _, bad := range []string{"/r3/arrow-local-req-hidden", "/r3/catch-local-req-hidden", "/r3/destruct-local-req-hidden"} {
		if hasApiEndpointURL(eps2, bad) {
			t.Errorf("密集错误文件中箭头/catch/解构局部绑定误报为全局: %s", bad)
		}
	}
	findOne(t, eps2, func(e Endpoint) bool {
		return e.SourceKind == "api_endpoint" && e.URL == "/r3/global-fetch-after-forms"
	})
	findOne(t, eps2, func(e Endpoint) bool {
		return e.SourceKind == "api_endpoint" && e.URL == "/r3/global-axios-after-forms"
	})
}

// TestR3FallbackConstantContextNoDegradedDuplicate 验证 P1：同一调用点主轮与 fallback 不产生降级重复。
func TestR3FallbackConstantContextNoDegradedDuplicate(t *testing.T) {
	// 主轮能由常量求出 5，fallback 分片丢失常量会把 calc 当 EXPR 形成 .../EXPR/EXPR
	js := `const calcStep = 2 + 3;
fetch("/r3/mix/combo/" + calcStep + "/" + dynPart);
function brokenMid() { let bad = ; }
fetch("/r3/mix/after-error-new-api?p=1");
`
	eps := Analyze([]byte(js))
	callAnchor := `fetch("/r3/mix/combo/"`
	callByte := findCallByteOffset(t, js, callAnchor, 1)
	nAt := countApiEndpointsAt(eps, "/r3/mix/combo/5/EXPR", callByte)
	if nAt != 1 {
		t.Errorf("主轮正确调用点应恰好有 1 条预期端点 /r3/mix/combo/5/EXPR，实际 %d", nAt)
	}
	for _, ep := range eps {
		if ep.URL == "/r3/mix/combo/EXPR/EXPR" {
			t.Errorf("出现降级重复 URL /r3/mix/combo/EXPR/EXPR: %+v", ep)
		}
		// 同一调用字节范围内最多只保留一条 Method+MatchType 相同的调用端点
		if ep.Position.StartByte == callByte && ep.SourceKind == "api_endpoint" {
			// 统计后面统一核对
		}
	}
	sameSite := 0
	for _, ep := range eps {
		if ep.SourceKind == "api_endpoint" && ep.Position.StartByte == callByte && ep.Method == "GET" && ep.MatchType == "fetch" {
			sameSite++
		}
	}
	if sameSite != 1 {
		t.Errorf("同一调用位置(Method/MatchType相同)端点数应为 1，实际 %d: %+v", sameSite, eps)
	}

	// fallback 独有的真实新接口仍恢复
	findOne(t, eps, func(e Endpoint) bool {
		return e.SourceKind == "api_endpoint" && e.URL == "/r3/mix/after-error-new-api?p=1" && e.Method == "GET"
	})

	// 不同源码位置出现相同 URL 的证据不得因去重被丢弃
	jsTwoPos := "function brokenPos() { let x = ; }\nfetch(\"/r3/same-url-twice\");\nfetch(\"/r3/same-url-twice\");\n"
	eps2 := Analyze([]byte(jsTwoPos))
	var starts []int
	for _, ep := range eps2 {
		if ep.SourceKind == "api_endpoint" && ep.URL == "/r3/same-url-twice" {
			starts = append(starts, ep.Position.StartByte)
		}
	}
	if len(starts) != 2 || starts[0] == starts[1] {
		t.Errorf("不同源码位置同 URL 的两个请求端点未全部保留: %+v", eps2)
	}

	// 指纹 Method 独立性验证
	n1 := NormalizedValue("GET", "/r3/fp")
	n2 := NormalizedValue("POST", "/r3/fp")
	n3 := NormalizedValue("UNKNOWN", "/r3/fp")
	if n1 == n2 || n1 == n3 || n2 == n3 {
		t.Errorf("GET/POST/UNKNOWN 规范化指纹输入不应相等: %q %q %q", n1, n2, n3)
	}
}
