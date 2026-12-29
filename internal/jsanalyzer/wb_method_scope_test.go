package jsanalyzer

import "testing"

func findGlobalAPI(eps []Endpoint, url, method, mt string) bool {
	for _, ep := range eps {
		if ep.SourceKind == "api_endpoint" && ep.URL == url && ep.Method == method && ep.MatchType == mt {
			return true
		}
	}
	return false
}

func TestMethodParamShadowClassAndObject(t *testing.T) {
	// 任务指定负向 + 正向基准（无语法错误）
	clsBase := `class Client {
  load(fetch) {
    fetch("/method/class-fetch");
  }

  request(request) {
    request("/method/class-request");
  }

  query(axios) {
    axios.get("/method/class-axios");
  }
}
`
	objBase := `const client = {
  load(fetch) {
    fetch("/method/object-fetch");
  },

  request(request) {
    request("/method/object-request");
  },

  query(axios) {
    axios.get("/method/object-axios");
  }
};
`
	globals := `
fetch("/method/global-fetch");

request({
  url: "/method/global-request",
  method: "POST"
});

axios.get("/method/global-axios");
`
	for _, js := range []string{clsBase + globals, objBase + globals} {
		eps := Analyze([]byte(js))
		for _, bad := range []string{"/method/class-fetch", "/method/class-request", "/method/class-axios", "/method/object-fetch", "/method/object-request", "/method/object-axios"} {
			if findGlobalAPI(eps, bad, "GET", "fetch") || findGlobalAPI(eps, bad, "GET", "axios.get") || findGlobalAPI(eps, bad, "GET", "request") || hasMethodBadAny(eps, bad) {
				t.Errorf("无语法错误时局部方法参数调用不应成为 api_endpoint: %s", bad)
			}
		}
		if !findGlobalAPI(eps, "/method/global-fetch", "GET", "fetch") ||
			!findGlobalAPI(eps, "/method/global-request", "POST", "request") ||
			!findGlobalAPI(eps, "/method/global-axios", "GET", "axios.get") {
			t.Errorf("全局调用基准未识别: %+v", eps)
		}
	}

	// 核心组合：class/object 代码完整，文件尾部无关语法错误触发 fallback（WorkBuddy 阻断复现场景）
	tailBroken := "\nconst broken = ;\n"
	for _, labelBase := range []struct{ name, js string }{{"class_tail_err", clsBase + globals + tailBroken}, {"object_tail_err", objBase + globals + tailBroken}} {
		eps, warns := AnalyzeDetailed([]byte(labelBase.js))
		if len(warns) == 0 {
			t.Logf("%s 未产生语法告警（检查是否仍含语法错误）", labelBase.name)
		}
		for _, bad := range []string{"/method/class-fetch", "/method/class-request", "/method/class-axios", "/method/object-fetch", "/method/object-request", "/method/object-axios"} {
			if hasApiEndpointURLLocal(eps, bad) {
				t.Errorf("[%s] 尾部语法错误触发 fallback 后局部方法参数调用被误判为 api_endpoint: %s", labelBase.name, bad)
			}
		}
		if !findGlobalAPI(eps, "/method/global-fetch", "GET", "fetch") ||
			!findGlobalAPI(eps, "/method/global-request", "POST", "request") ||
			!findGlobalAPI(eps, "/method/global-axios", "GET", "axios.get") {
			t.Errorf("[%s] 方法之外的全局调用被错误过滤: %+v", labelBase.name, eps)
		}
	}
}

func hasMethodBadAny(eps []Endpoint, url string) bool { return hasApiEndpointURLLocal(eps, url) }
func hasApiEndpointURLLocal(eps []Endpoint, url string) bool {
	for _, ep := range eps {
		if ep.SourceKind == "api_endpoint" && ep.URL == url {
			return true
		}
	}
	return false
}

func TestMethodParamErrorPositionsAndExtendedForms(t *testing.T) {
	// 语法错误分别在方法前方、文件尾部、方法内部的组合
	cases := []struct{ name, js string }{
		{
			"err_before_class",
			"const preBroken = ;\n" +
				`class FrontC {
  doF(fetch) { fetch("/m/err-pos/front-f-hidden"); }
  doR(request) { request("/m/err-pos/front-r-hidden"); }
  doA(axios) { axios.get("/m/err-pos/front-a-hidden"); }
}
fetch("/m/err-pos/global-1");
request({url: "/m/err-pos/global-r", method: "POST"});
axios.get("/m/err-pos/global-a");
`,
		},
		{
			"err_inside_method_and_tail",
			`class InnerC {
  run(fetch) {
    fetch("/m/err-pos/inner-f-hidden");
    const innerBad = ;
  }
  other(axios) {
    axios.get("/m/err-pos/inner-a-sibling-hidden");
  }
}
fetch("/m/err-pos/after-inner-global");
` + "const tailErr = ;\n",
		},
	}
	for _, tc := range cases {
		eps := Analyze([]byte(tc.js))
		for _, bad := range []string{"/m/err-pos/front-f-hidden", "/m/err-pos/front-r-hidden", "/m/err-pos/front-a-hidden", "/m/err-pos/inner-f-hidden", "/m/err-pos/inner-a-sibling-hidden"} {
			if hasApiEndpointURLLocal(eps, bad) {
				t.Errorf("[%s] 不同错误位置下方法局部调用被误判: %s", tc.name, bad)
			}
		}
		// 各样本的正向全局断言
		if tc.name == "err_before_class" {
			for _, u := range []string{"/m/err-pos/global-1", "/m/err-pos/global-a"} {
				if !hasApiEndpointURLLocal(eps, u) {
					t.Errorf("[%s] 方法外全局调用漏检: %s", tc.name, u)
				}
			}
			if !findGlobalAPI(eps, "/m/err-pos/global-r", "POST", "request") {
				t.Errorf("[%s] 全局 request POST 漏检", tc.name)
			}
		} else {
			if !hasApiEndpointURLLocal(eps, "/m/err-pos/after-inner-global") {
				t.Errorf("[%s] 错误方法之后的全局 fetch 漏检: %+v", tc.name, eps)
			}
		}
	}

	// 扩展形式：async 方法、解构参数、rest 参数、默认参数、方法名与参数名区分、兄弟方法参数互不污染、嵌套函数闭包
	jsExt := `class ExtClass {
  async aLoad(fetch) {
    fetch("/m/ext/async-cls-f-hidden");
  }
  mRest(...request) {
    request("/m/ext/rest-r-hidden");
  }
  mDefault(fetch = localDefault) {
    fetch("/m/ext/def-f-hidden");
  }
  fetch(data) {
    // 方法名本身叫 fetch 不是局部变量绑定：内部调用全局 fetch 应正常保留
    fetch("/m/ext/method-name-not-binding");
  }
  sibOne(fetch) {
    fetch("/m/ext/sib1-f-hidden");
  }
  sibTwo(request) {
    request("/m/ext/sib2-r-hidden");
  }
  closureM(fetch) {
    function inner() {
      return fetch("/m/ext/closure-inner-f-hidden");
    }
    return inner();
  }
}
const objExt = {
  async oQuery(axios) {
    axios.get("/m/ext/async-obj-a-hidden");
  },
  dRun({ fetch: localAlias, request }) {
    localAlias("/m/ext/destr-alias-not-lib");
    request("/m/ext/destr-r-hidden");
  }
};
fetch("/m/ext/global-f-mid");
request({ url: "/m/ext/global-r-between", method: "POST" });
axios.get("/m/ext/global-a-end");
` + "const extBroken = ;\n"
	epsExt := Analyze([]byte(jsExt))
	for _, bad := range []string{
		"/m/ext/async-cls-f-hidden", "/m/ext/rest-r-hidden", "/m/ext/def-f-hidden",
		"/m/ext/sib1-f-hidden", "/m/ext/sib2-r-hidden", "/m/ext/closure-inner-f-hidden",
		"/m/ext/async-obj-a-hidden", "/m/ext/destr-r-hidden",
	} {
		if hasApiEndpointURLLocal(epsExt, bad) {
			t.Errorf("扩展方法参数遮蔽用例误报为 api_endpoint: %s", bad)
		}
	}
	// 方法名 fetch 不得当作参数遮蔽全局 fetch
	if !findGlobalAPI(epsExt, "/m/ext/method-name-not-binding", "GET", "fetch") {
		t.Error("方法名为 fetch 时方法体内全局 fetch 被错误遮蔽")
	}
	for _, u := range []string{"/m/ext/global-f-mid", "/m/ext/global-a-end"} {
		if !hasApiEndpointURLLocal(epsExt, u) {
			t.Errorf("兄弟方法之间的真实全局 fetch/axios 被污染: %s", u)
		}
	}
	if !findGlobalAPI(epsExt, "/m/ext/global-r-between", "POST", "request") {
		t.Error("方法之间的全局 request POST 被污染")
	}
}
