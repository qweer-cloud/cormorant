package engine_test

import (
	"strings"
	"testing"

	"cormorant/internal/engine"
	"cormorant/internal/input"
	"cormorant/internal/rule"
)

const mockHAR = `{"log":{"version":"1.2","entries":[
{"request":{"method":"POST","url":"https://jw.example.edu.cn/jsxsd/xskb/xskb_list.do?xnxq01id=2026-2027-1&zc=3",
"headers":[{"name":"token","value":"my-secret-token-998877"},{"name":"Content-Type","value":"application/x-www-form-urlencoded"},{"name":"X-Requested-With","value":"XMLHttpRequest"}],
"postData":{"mimeType":"application/x-www-form-urlencoded","text":"xh=123&password=Sup3rSecret%21"}},
"response":{"status":200,"content":{"mimeType":"text/html","text":"<html><script>$.ajax({url:'/jsxsd/comm/customExport.do?method=exportStu',type:'POST',data:{xh:123}});</script></html>"}}},
{"request":{"method":"GET","url":"https://jw.example.edu.cn/jsxsd/assets/app.js","headers":[]},
"response":{"status":200,"content":{"mimeType":"application/javascript","text":"var a=1;"}}},
{"request":{"method":"POST","url":"https://jw.example.edu.cn/jsxsd/xskb/xskb_list.do?xnxq01id=2026-2027-1&zc=3","headers":[],
"postData":{"mimeType":"application/json","text":"{\"xh\":\"123\"}"}},
"response":{"status":200,"content":{"mimeType":"application/json","text":"{\"pwd\":\"JsonPass123\"}"}}}
]}}`

func scanHAR(t *testing.T, har string) []*engine.Finding {
	t.Helper()
	chunks, err := input.ParseHAR("mock_test.har", []byte(har))
	if err != nil {
		t.Fatalf("ParseHAR: %v", err)
	}
	var rules []*rule.Rule
	for _, r := range rule.All() {
		switch r.ID {
		case "js_api_endpoint", "hardcoded_cred", "authorization":
			rules = append(rules, r)
		}
	}
	opt := withFP(engine.Options{})
	eng := engine.New(rules, opt)
	col := engine.NewCollector(opt)
	for _, ch := range chunks {
		m := engine.ChunkMeta{ByteBase: ch.ByteBase, OriginPath: ch.OriginPath}
		if ch.HTTP != nil {
			m.Part = ch.HTTP.Part
			idx := ch.HTTP.EntryIndex
			m.EntryIndex = &idx
			m.ReqMethod = ch.HTTP.ReqMethod
			m.ReqURL = ch.HTTP.ReqURL
			m.RespStatus = ch.HTTP.RespStatus
			m.MimeType = ch.HTTP.MimeType
			m.ReqHeaderNames = ch.HTTP.ReqHeaderNames
			m.ReqBodyParams = ch.HTTP.ReqBodyParams
		}
		eng.ScanChunkMeta(col, "mock_test.har", ch.Path, ch.Text, m)
	}
	if col.Err() != nil {
		t.Fatalf("scan: %v", col.Err())
	}
	return col.Findings()
}

func TestHAREndpointExtraction(t *testing.T) {
	fs := scanHAR(t, mockHAR)
	var eps []*engine.Finding
	for _, f := range fs {
		if f.RuleID == "js_api_endpoint" {
			eps = append(eps, f)
		}
		if f.RuleID == "hardcoded_cred" && strings.Contains(f.Value, "my-secret-token") {
			t.Errorf("header token 不应报 hardcoded_cred: %+v", f)
		}
	}
	byVal := map[string]*engine.Finding{}
	for _, f := range eps {
		byVal[f.Value] = f
	}
	req := byVal["/jsxsd/xskb/xskb_list.do?xnxq01id=2026-2027-1&zc=3"]
	if req == nil {
		t.Fatalf("HAR request.url 端点缺失, endpoints=%v", byVal)
	}
	if req.Meta["method"] != "POST" || req.Meta["match_type"] != "harRequest" {
		t.Errorf("request 端点 meta 错误: %v", req.Meta)
	}
	if req.Meta["query_params"] != "xnxq01id,zc" {
		t.Errorf("query_params=%q", req.Meta["query_params"])
	}
	if !strings.Contains(req.Meta["body_params"], "password") || !strings.Contains(req.Meta["body_params"], "xh") {
		t.Errorf("body_params=%q", req.Meta["body_params"])
	}
	if !strings.Contains(req.Meta["header_names"], "token") || !strings.Contains(req.Meta["header_names"], "X-Requested-With") {
		t.Errorf("header_names=%q", req.Meta["header_names"])
	}
	if req.Meta["host"] != "jw.example.edu.cn" {
		t.Errorf("host=%q", req.Meta["host"])
	}
	if req.Count != 2 || len(req.Locations) != 2 {
		t.Errorf("同端点两 entry 应合并 evidence: count=%d locs=%d", req.Count, len(req.Locations))
	}
	for _, loc := range req.Locations {
		if loc.Part != "req.url" || loc.EntryIndex == nil || loc.ReqMethod != "POST" || loc.RespStatus != 200 {
			t.Errorf("request 端点证据错误: %+v", loc)
		}
	}
	inner := byVal["/jsxsd/comm/customExport.do?method=exportStu"]
	if inner == nil {
		t.Fatalf("HTML 内嵌 script 端点缺失, endpoints=%v", byVal)
	}
	if inner.Meta["method"] != "POST" || inner.Meta["body_params"] != "xh" {
		t.Errorf("内嵌 script 端点 meta 错误: %v", inner.Meta)
	}
	if len(inner.Locations) == 0 || inner.Locations[0].Part != "script" {
		t.Errorf("内嵌 script 证据 part 应为 script: %+v", inner.Locations)
	}
	static := byVal["/jsxsd/assets/app.js"]
	if static == nil || !static.Tentative || static.Confidence >= 60 {
		t.Errorf("静态资源应低置信 tentative 产出: %+v", static)
	}
	// form body percent-decode 后评估
	found := false
	for _, f := range fs {
		if f.RuleID == "hardcoded_cred" && f.Value == "Sup3rSecret!" {
			found = true
		}
		if strings.Contains(f.Value, "%21") {
			t.Errorf("form 值未解码: %q", f.Value)
		}
	}
	if !found {
		t.Errorf("解码后 password 未命中: %+v", fs)
	}
}

func TestNonJSStrictLiteralEndpoints(t *testing.T) {
	py := strings.Join([]string{
		`import re`,
		`kb = re.sub(r'<table[^>]*id="kbtable"[^>]*>(.*?)</table>', '', html)`,
		`clean = re.sub(r'<script.*?</script>', '', html)`,
		`br = re.sub(r'<br\s*/?>', '', html)`,
		`pat = r'(d[d,-]*(?:(全部))?)$'`,
		`url1 = base + "/jlsgl/jlxm_find.do"`,
		`url2 = "/syjx/toXskb.do?xnxq01id=2026"`,
		`TIMETABLE_PATH = "xskb/xskb_list.do"`,
		`resp = requests.get(url1)`,
	}, "\n")
	opt := withFP(engine.Options{})
	eng := engine.New(rule.All(), opt)
	col := engine.NewCollector(opt)
	eng.ScanChunkMeta(col, "client.py", "", py, engine.ChunkMeta{OriginPath: "client.py"})
	if col.Err() != nil {
		t.Fatal(col.Err())
	}
	var vals []string
	for _, f := range col.Findings() {
		if f.RuleID != "js_api_endpoint" {
			continue
		}
		vals = append(vals, f.Value)
		if strings.ContainsAny(f.Value, "<>*?[]\\") && !strings.Contains(f.Value, "?xnxq01id=") {
			t.Errorf("正则片段误报为端点: %q", f.Value)
		}
		if f.Meta["source_file_type"] != "py" {
			t.Errorf("meta 应标来源文件类型: %v", f.Meta)
		}
	}
	joined := strings.Join(vals, " ")
	for _, want := range []string{"/jlsgl/jlxm_find.do", "/syjx/toXskb.do?xnxq01id=2026", "xskb/xskb_list.do"} {
		if !strings.Contains(joined, want) {
			t.Errorf("真路径漏报 %s, got %v", want, vals)
		}
	}
}

func TestEndpointBareMergedIntoAjax(t *testing.T) {
	js := strings.Join([]string{
		`var strUrl = "/Logon.do?method=logon&flag=sess";`,
		`$.ajax({url: strUrl, type: "POST", data: {u: 1}});`,
		`var u2 = "/Logon.do?method=logonByDxfz&userAccount=";`,
		`$.ajax({url: "/Logon.do?method=logonByDxfz&userAccount=" + acct, type: "POST"});`,
	}, "\n")
	fs, _ := scanJSMeta(t, js, engine.ChunkMeta{MimeType: "application/javascript", OriginPath: "inline_2.js"}, engine.Options{}, nil)
	var eps []*engine.Finding
	for _, f := range fs {
		if f.RuleID == "js_api_endpoint" {
			eps = append(eps, f)
		}
	}
	if len(eps) != 2 {
		t.Fatalf("同端点 bare+ajax 应合并为 2 条, got %d: %+v", len(eps), eps)
	}
	for _, f := range eps {
		if f.Meta["method"] != "POST" {
			t.Errorf("合并后 method 应取 POST: %q %v", f.Value, f.Meta)
		}
		if f.Count < 2 || len(f.Locations) < 2 {
			t.Errorf("bare 证据应合并保留: %q count=%d locs=%d", f.Value, f.Count, len(f.Locations))
		}
	}
}
