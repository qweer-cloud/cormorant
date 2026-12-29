package jsanalyzer

import "testing"

func hasOapAPI(eps []Endpoint, url string) bool {
	for _, ep := range eps {
		if ep.SourceKind == "api_endpoint" && ep.URL == url {
			return true
		}
	}
	return false
}

func TestOAPAllEightScenarios(t *testing.T) {
	// 8 个场景分文件隔离局部块，逐一断言 A（局部不产生 api_endpoint）、B（外部全局保留）、C（兄弟/外层不污染）
	cases := []struct {
		id, js       string
		hiddenURLs   []string
		globalChecks []struct{ u, m, mt string }
	}{
		{
			id: "S1_class_method",
			js: `class A { m({ fetch = g }) { fetch("/oap/s1-local"); } sibling() { fetch("/oap/s1-sibling-global"); } }
fetch("/oap/s1-outside-global");`,
			hiddenURLs: []string{"/oap/s1-local"},
			globalChecks: []struct{ u, m, mt string }{
				{"/oap/s1-sibling-global", "GET", "fetch"}, {"/oap/s1-outside-global", "GET", "fetch"},
			},
		},
		{
			id: "S2_object_method",
			js: `const obj = { m({ request = g }) { request("/oap/s2-local"); }, sib() { request({url:"/oap/s2-sibling-req", method:"PUT"}); } };
request({url:"/oap/s2-outside-req", method:"POST"});`,
			hiddenURLs: []string{"/oap/s2-local"},
			globalChecks: []struct{ u, m, mt string }{
				{"/oap/s2-sibling-req", "PUT", "request"}, {"/oap/s2-outside-req", "POST", "request"},
			},
		},
		{
			id: "S3_normal_function",
			js: `function f({ axios = g }) { axios.get("/oap/s3-local"); }
function siblingF() { axios.get("/oap/s3-sibling-axios"); }
axios.get("/oap/s3-outside-axios");`,
			hiddenURLs: []string{"/oap/s3-local"},
			globalChecks: []struct{ u, m, mt string }{
				{"/oap/s3-sibling-axios", "GET", "axios.get"}, {"/oap/s3-outside-axios", "GET", "axios.get"},
			},
		},
		{
			id: "S4_arrow_function",
			js: `const f = ({ fetch = g }) => fetch("/oap/s4-local");
fetch("/oap/s4-outside-fetch");`,
			hiddenURLs:   []string{"/oap/s4-local"},
			globalChecks: []struct{ u, m, mt string }{{"/oap/s4-outside-fetch", "GET", "fetch"}},
		},
		{
			id: "S5_catch_param",
			js: `try { x(); } catch ({ fetch = g }) { fetch("/oap/s5-local"); }
fetch("/oap/s5-outside-fetch");`,
			hiddenURLs:   []string{"/oap/s5-local"},
			globalChecks: []struct{ u, m, mt string }{{"/oap/s5-outside-fetch", "GET", "fetch"}},
		},
		{
			id: "S6_var_destructure",
			js: `function blk() {
  const { fetch = g } = obj;
  fetch("/oap/s6-local");
}
fetch("/oap/s6-outside-fetch");`,
			hiddenURLs:   []string{"/oap/s6-local"},
			globalChecks: []struct{ u, m, mt string }{{"/oap/s6-outside-fetch", "GET", "fetch"}},
		},
		{
			id: "S7_nested_destructure",
			js: `function nest() {
  const { n: { request = g } } = obj;
  request("/oap/s7-local");
}
request({url:"/oap/s7-outside-req", method:"GET"});`,
			hiddenURLs:   []string{"/oap/s7-local"},
			globalChecks: []struct{ u, m, mt string }{{"/oap/s7-outside-req", "GET", "request"}},
		},
		{
			id: "S8_multilayer_defaults",
			js: `function deep({ a: { b: { fetch = g } } }) { fetch("/oap/s8-local"); }
fetch("/oap/s8-outside-fetch");`,
			hiddenURLs:   []string{"/oap/s8-local"},
			globalChecks: []struct{ u, m, mt string }{{"/oap/s8-outside-fetch", "GET", "fetch"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			eps := Analyze([]byte(tc.js))
			for _, u := range tc.hiddenURLs {
				if hasOapAPI(eps, u) {
					t.Errorf("A 违反：局部绑定调用被识别为 api_endpoint: %s", u)
				}
			}
			for _, gc := range tc.globalChecks {
				if !findGlobalAPI(eps, gc.u, gc.m, gc.mt) {
					t.Errorf("B/C 违反：全局或兄弟作用域请求漏检: %s %s %s", gc.u, gc.m, gc.mt)
				}
			}
		})
	}
}

// TestOAPDefaultExprRightNotBinding 验证 D：right 默认值表达式中的标识符绝不进入绑定集合。
func TestOAPDefaultExprRightNotBinding(t *testing.T) {
	js := `function outer({ fetch = request }) {
  fetch("/oap/d-left-fetch-local");
  request("/oap/d-right-request-still-global");
}
function outer2({ n: { axios = makeDefault(request) } }) {
  axios.get("/oap/d2-left-axios-local");
  request({url:"/oap/d2-right-req-in-call-global", method:"POST"});
}
fetch("/oap/d-outside-fetch");`
	eps := Analyze([]byte(js))
	for _, u := range []string{"/oap/d-left-fetch-local", "/oap/d2-left-axios-local"} {
		if hasOapAPI(eps, u) {
			t.Errorf("left 局部绑定未生效（误报为 api_endpoint）: %s", u)
		}
	}
	if !findGlobalAPI(eps, "/oap/d-right-request-still-global", "GET", "request") {
		t.Error("D 违反：right 默认值标识符 request 被错误收集为局部绑定，污染了真实全局 request")
	}
	if !findGlobalAPI(eps, "/oap/d2-right-req-in-call-global", "POST", "request") {
		t.Error("D 违反：right 调用表达式内的 request 标识符被错误收集为局部绑定")
	}
	if !findGlobalAPI(eps, "/oap/d-outside-fetch", "GET", "fetch") {
		t.Error("外部全局 fetch 被污染")
	}
}

// TestOAPErrorPositionsFallback 验证 E：文件前置错误、方法体内错误、文件尾部错误触发 fallback 时局部绑定仍有效。
func TestOAPErrorPositionsFallback(t *testing.T) {
	cases := []struct{ name, js string }{
		{
			"front_error",
			"const preErr = ;\nclass A { m({ fetch = g }) { fetch(\"/oap/fe-local\"); } }\nfetch(\"/oap/fe-global\");\n",
		},
		{
			"method_body_error",
			`class B {
  m({ fetch = g, request = g2 }) {
    fetch("/oap/me-local-f");
    request("/oap/me-local-r");
    const inBroken = ;
  }
}
fetch("/oap/me-after-global-f");
request({url:"/oap/me-after-global-r", method:"POST"});
`,
		},
		{
			"tail_error",
			"const obj = { m({ request = g }) { request(\"/oap/te-local-r\"); } };\nconst tailErr = ;\nfetch(\"/oap/te-global-f\");\n",
		},
	}
	for _, tc := range cases {
		eps := Analyze([]byte(tc.js))
		for _, ep := range eps {
			if ep.SourceKind != "api_endpoint" {
				continue
			}
			switch ep.URL {
			case "/oap/fe-local", "/oap/me-local-f", "/oap/me-local-r", "/oap/te-local-r":
				t.Errorf("[%s] E 违反：错误触发 fallback 后局部解构默认值绑定仍被误判为 API: %s", tc.name, ep.URL)
			}
		}
	}
	// 外部/后续全局调用保留（方法体内错误后外层全局仍恢复）
	epsTail := Analyze([]byte(cases[2].js))
	if !findGlobalAPI(epsTail, "/oap/te-global-f", "GET", "fetch") {
		t.Error("尾部错误后的全局 fetch 漏检")
	}
}
