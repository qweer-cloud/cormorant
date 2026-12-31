package engine

import "testing"

func strictByURL(cands []jsCandidate) map[string]jsCandidate {
	out := map[string]jsCandidate{}
	for _, c := range cands {
		out[c.ep.URL] = c
	}
	return out
}

// 真调用按 JS 请求调用同档：基础 88，业务后缀强特征 +4，非 GET +2。
func TestStrictCallContextBoost(t *testing.T) {
	text := "import requests, httpx\n" +
		"requests.post(\"/api/user/login.do\", data={\"u\": 1})\n" +
		"httpx.get(\"/api/httpx/call\")\n" +
		"session.request(\"PUT\", \"/api/user/update\")\n" +
		"requests.get(\"https://example.edu.cn/jwgl/queryScore.do?xh=1\")\n"
	got := strictByURL(strictLiteralEndpoints(text, "py"))

	login, ok := got["/api/user/login.do"]
	if !ok || login.ep.Method != "POST" || login.ep.Confidence != 95 ||
		login.ep.SourceKind != "api_endpoint" || login.ep.Tentative {
		t.Errorf("requests.post=%+v all=%v", login.ep, got)
	}
	// 无业务后缀的真调用进接口类：88 + api 强特征 4 = 92。
	call, ok := got["/api/httpx/call"]
	if !ok || call.ep.Method != "GET" || call.ep.Confidence != 92 ||
		call.ep.SourceKind != "api_endpoint" {
		t.Errorf("httpx.get=%+v all=%v", call.ep, got)
	}
	upd, ok := got["/api/user/update"]
	if !ok || upd.ep.Method != "PUT" || upd.ep.Confidence != 94 {
		t.Errorf("session.request=%+v all=%v", upd.ep, got)
	}
	// 完整 URL 提取为一条，不再额外产出内部路径段。
	full, ok := got["https://example.edu.cn/jwgl/queryScore.do?xh=1"]
	if !ok || full.ep.Method != "GET" || full.ep.Confidence != 93 {
		t.Errorf("full url=%+v all=%v", full.ep, got)
	}
	if _, dup := got["/jwgl/queryScore.do?xh=1"]; dup {
		t.Errorf("full url inner path duplicated: %v", got)
	}
}

// 注释里的假调用不提分；配置 dict/裸赋值维持字面量档 66。
func TestStrictCallContextNoBoostInCommentOrConfig(t *testing.T) {
	text := "# requests.post(\"/old/commented.do\")\n" +
		"cfg = {\"login\": \"/api/user/login.do\"}\n" +
		"url = \"/jwgl/comm/findUser.do\"\n" +
		"doc = \"requests.post('/api/in/string.do')\"\n"
	got := strictByURL(strictLiteralEndpoints(text, "py"))
	for _, u := range []string{"/old/commented.do", "/api/user/login.do", "/jwgl/comm/findUser.do", "/api/in/string.do"} {
		c, ok := got[u]
		if !ok {
			t.Errorf("missing %s in %v", u, got)
			continue
		}
		if c.ep.Confidence != 66 || c.ep.Method != "UNKNOWN" || !c.ep.Tentative {
			t.Errorf("%s should stay literal tier: %+v", u, c.ep)
		}
	}
}

// 裸完整 URL 按路径分档；f-string 插值碎片不新增噪声。
func TestStrictFullURLBareAndFStringFragments(t *testing.T) {
	text := "BASE = \"https://example.edu.cn/jwgl/queryScore.do?xh=1\"\n" +
		"u = f\"/api/user/{uid}/detail.do\"\n" +
		"v = f\"/jwgl/{term}/findUser.do\"\n"
	got := strictByURL(strictLiteralEndpoints(text, "py"))
	full, ok := got["https://example.edu.cn/jwgl/queryScore.do?xh=1"]
	if !ok || full.ep.Confidence != 66 || full.ep.SourceKind != "api_endpoint" {
		t.Errorf("bare full url=%+v all=%v", full.ep, got)
	}
	for u := range got {
		if u == "/detail.do" || u == "/findUser.do" {
			t.Errorf("f-string fragment leaked: %s in %v", u, got)
		}
	}
}

// Java/Go 常见形态：restTemplate、webClient 链、http.NewRequest。
func TestStrictCallContextJavaGo(t *testing.T) {
	java := "restTemplate.postForObject(\"/api/order/create\", req, String.class);\n" +
		"webClient.post().uri(\"/api/order/pay\").retrieve();\n" +
		"// restTemplate.getForObject(\"/old/dead.do\", String.class);\n"
	got := strictByURL(strictLiteralEndpoints(java, "java"))
	if c := got["/api/order/create"]; c.ep.Method != "POST" || c.ep.Confidence != 94 {
		t.Errorf("restTemplate=%+v all=%v", c.ep, got)
	}
	if c := got["/api/order/pay"]; c.ep.Method != "POST" || c.ep.Confidence != 94 {
		t.Errorf("webClient=%+v all=%v", c.ep, got)
	}
	if c := got["/old/dead.do"]; c.ep.Confidence != 66 || c.ep.Method != "UNKNOWN" {
		t.Errorf("java comment call boosted: %+v", c.ep)
	}

	gotext := "resp, _ := http.Post(\"/api/sync/push\", \"application/json\", body)\n" +
		"req, _ := http.NewRequest(\"DELETE\", \"/api/sync/item\", nil)\n"
	got = strictByURL(strictLiteralEndpoints(gotext, "go"))
	if c := got["/api/sync/push"]; c.ep.Method != "POST" || c.ep.Confidence != 94 {
		t.Errorf("http.Post=%+v all=%v", c.ep, got)
	}
	if c := got["/api/sync/item"]; c.ep.Method != "DELETE" || c.ep.Confidence != 94 {
		t.Errorf("http.NewRequest=%+v all=%v", c.ep, got)
	}
}

// 同值先裸后调用时升级为调用档；dict.get 不是请求调用。
func TestStrictCallUpgradeAndDictGet(t *testing.T) {
	text := "url = \"/api/user/login.do\"\n" +
		"requests.post(\"/api/user/login.do\")\n" +
		"x = cache.get(\"/api/cache/key\")\n"
	got := strictByURL(strictLiteralEndpoints(text, "py"))
	if c := got["/api/user/login.do"]; c.ep.Method != "POST" || c.ep.Confidence != 94 {
		t.Errorf("upgrade=%+v all=%v", c.ep, got)
	}
	if c, ok := got["/api/cache/key"]; ok && c.ep.Confidence > 52 {
		t.Errorf("cache.get boosted: %+v", c.ep)
	}
}
