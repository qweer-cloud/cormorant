package jsanalyzer

import (
	"strings"
	"testing"
)

func findEP(t *testing.T, src, url string) Endpoint {
	t.Helper()
	eps := Analyze([]byte(src))
	for _, ep := range eps {
		if ep.URL == url {
			return ep
		}
	}
	t.Fatalf("未提取到 %s，实际: %+v", url, eps)
	return Endpoint{}
}

func TestLegacyJQueryDynamicURL(t *testing.T) {
	cases := []struct {
		src, url, method string
		body, query      []string
	}{
		{`$.post(ctx + "/comm/save.do", {color: c, isxg: 1});`, "EXPR/comm/save.do", "POST", []string{"color", "isxg"}, nil},
		{`$.get(ctx + "/comm/list.do", {page: 1});`, "EXPR/comm/list.do", "GET", nil, []string{"page"}},
		{`jQuery.post(ctx + "/comm/a.do", {x: 1});`, "EXPR/comm/a.do", "POST", []string{"x"}, nil},
		{`$.getJSON(ctx + "/comm/b.do?id=" + id, {q: 1});`, "EXPR/comm/b.do?id=EXPR", "GET", nil, []string{"id", "q"}},
		{`$.ajax(ctx + "/c/ajax.do", {type: "POST", data: {name: n}, headers: {"X-Token": t}});`, "EXPR/c/ajax.do", "POST", []string{"name"}, nil},
		{"$.ajax({url: ctx + `/comm/tpl.do`, method: 'PUT', data: {v: 1}});", "EXPR/comm/tpl.do", "PUT", []string{"v"}, nil},
		{`$.post((ctx) + "/comm/paren.do", {});`, "EXPR/comm/paren.do", "POST", nil, nil},
		{`$.post(cfg.ctx + "/comm/member.do", {a: 1});`, "EXPR/comm/member.do", "POST", []string{"a"}, nil},
		{`$.get(getCtx() + "/comm/call.do");`, "EXPR/comm/call.do", "GET", nil, nil},
		{`$.post("/comm/static.do", {a: 1});`, "/comm/static.do", "POST", []string{"a"}, nil},
	}
	for _, c := range cases {
		ep := findEP(t, c.src, c.url)
		if ep.Method != c.method || ep.SourceKind != "api_endpoint" {
			t.Errorf("%s: method=%s kind=%s", c.src, ep.Method, ep.SourceKind)
		}
		if strings.Join(ep.BodyParams, ",") != strings.Join(c.body, ",") {
			t.Errorf("%s: body=%v want %v", c.src, ep.BodyParams, c.body)
		}
		if strings.Join(ep.QueryParams, ",") != strings.Join(c.query, ",") {
			t.Errorf("%s: query=%v want %v", c.src, ep.QueryParams, c.query)
		}
	}
	ep := findEP(t, `$.ajax(ctx + "/c/ajax.do", {type: "POST", headers: {"X-Token": t}});`, "EXPR/c/ajax.do")
	if len(ep.HeaderNames) != 1 || ep.HeaderNames[0] != "X-Token" {
		t.Errorf("headers=%v", ep.HeaderNames)
	}
}

func TestJQueryLoadAndFormAction(t *testing.T) {
	ep := findEP(t, `$("#box").load(ctx + "/a/load.do", {id: 1});`, "EXPR/a/load.do")
	if ep.Method != "POST" || len(ep.BodyParams) != 1 || ep.BodyParams[0] != "id" || ep.MatchType != "$.load" {
		t.Errorf("load POST: %+v", ep)
	}
	ep = findEP(t, `jQuery("#box").load("/a/frag.do");`, "/a/frag.do")
	if ep.Method != "GET" || ep.MatchType != "jQuery.load" {
		t.Errorf("load GET: %+v", ep)
	}
	ep = findEP(t, `$("#box").load("/a/frag.do #part", "id=1&tab=x");`, "/a/frag.do")
	if ep.Method != "GET" || strings.Join(ep.QueryParams, ",") != "id,tab" {
		t.Errorf("load string data: %+v", ep)
	}
	// 普通对象 .load 不误报为请求端点
	for _, e := range Analyze([]byte(`obj.load("/a/notjq.do", {id: 1});`)) {
		if e.MatchType == "$.load" || e.SourceKind == "api_endpoint" {
			t.Errorf("普通对象 load 误报: %+v", e)
		}
	}
	// 局部 $ 遮蔽不按 jQuery 处理
	for _, e := range Analyze([]byte(`function f($){ $("#x").load("/a/shadow.do", {id:1}); $.post(ctx+"/a/s.do",{}); }`)) {
		if e.SourceKind == "api_endpoint" {
			t.Errorf("遮蔽 $ 误报: %+v", e)
		}
	}

	formCases := []string{
		`form.action = ctx + "/comm/submit.do";`,
		`loginForm.action = "/comm/submit.do";`,
		`document.forms[0].action = "/comm/submit.do";`,
		`document.forms["login"].action = "/comm/submit.do";`,
		`document.forms.login.action = "/comm/submit.do";`,
		`document.getElementById("f").action = "/comm/submit.do";`,
		`$("#f").attr("action", ctx + "/comm/submit.do");`,
		`$("#f").prop("action", "/comm/submit.do");`,
		`form.setAttribute("action", "/comm/submit.do");`,
	}
	for _, src := range formCases {
		want := "/comm/submit.do"
		if strings.Contains(src, "ctx +") {
			want = "EXPR/comm/submit.do"
		}
		ep := findEP(t, src, want)
		if ep.Method != "UNKNOWN" || ep.SourceKind != "location_reference" || ep.MatchType != "formAction" {
			t.Errorf("%s: %+v", src, ep)
		}
	}
}

func TestDynamicPrefixMeta(t *testing.T) {
	cases := []struct{ src, url, source, suffix string }{
		{`$.ajax({url: $("#PageContext").val() + "/comm/findUsercolor", type: "POST", data: {color: c, isxg: 1}});`,
			"EXPR/comm/findUsercolor", "PageContext", "/comm/findUsercolor"},
		{`var ctx = $("#contextPath").val(); $.post(ctx + "/comm/save.do", {});`,
			"EXPR/comm/save.do", "contextPath", "/comm/save.do"},
		{`let ctx = document.getElementById("PageContext").value; fetch(ctx + "/common/queryxsxx.jsp?id=" + id);`,
			"EXPR/common/queryxsxx.jsp?id=EXPR", "PageContext", "/common/queryxsxx.jsp"},
		{`const ctx = document.querySelector("#basePath").value; $.get(ctx + "/a/list.do");`,
			"EXPR/a/list.do", "basePath", "/a/list.do"},
		{`ctx = $("#PageContext").val(); var u = ctx + "/comm/derived.do"; $.post(u, {a: 1});`,
			"EXPR/comm/derived.do", "PageContext", "/comm/derived.do"},
		{`$.post(unknownCtx + "/comm/unknown.do", {});`,
			"EXPR/comm/unknown.do", "expression", "/comm/unknown.do"},
		{"$.post(`${$(\"#PageContext\").val()}/comm/tpl.do`, {});",
			"EXPR/comm/tpl.do", "PageContext", "/comm/tpl.do"},
	}
	for _, c := range cases {
		ep := findEP(t, c.src, c.url)
		if !ep.PrefixUnresolved || ep.PrefixSource != c.source || ep.PathSuffix != c.suffix {
			t.Errorf("%s: prefix=%q suffix=%q unresolved=%v", c.src, ep.PrefixSource, ep.PathSuffix, ep.PrefixUnresolved)
		}
		if strings.Contains(ep.URL, "jsxsd") {
			t.Errorf("臆造前缀: %s", ep.URL)
		}
	}
	// 静态 URL 无动态前缀元数据
	ep := findEP(t, `$.post("/comm/static.do", {});`, "/comm/static.do")
	if ep.PrefixUnresolved || ep.PrefixSource != "" {
		t.Errorf("静态 URL 不应有前缀元数据: %+v", ep)
	}
}
