package engine_test

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/rule"
)

func scanJSMeta(t *testing.T, js string, meta engine.ChunkMeta, opt engine.Options, rules []*rule.Rule) ([]*engine.Finding, *engine.Collector) {
	t.Helper()
	if opt.Fingerprint == nil {
		opt = withFP(opt)
	}
	if rules == nil {
		rules = rule.All()
	}
	eng := engine.New(rules, opt)
	col := engine.NewCollector(opt)
	eng.ScanChunkMeta(col, "test.js", "", js, meta)
	if col.Err() != nil {
		t.Fatalf("ScanJS 失败: %v", col.Err())
	}
	return col.Findings(), col
}

func TestJSHistoricalElevenSamplesAndRouteConfusion(t *testing.T) {
	js := strings.Join([]string{
		`(function(){`,
		`var BASE="/gateway";`,
		`function loadUsers(){return fetch("/api/v2/users?page=1&size=20",{method:"GET",headers:{"X-Trace":"t1"}})}`,
		`function delItem(id){var x=new XMLHttpRequest();x.open("DELETE","/api/v2/items/"+id,!0);x.send()}`,
		`var http=axios.create({baseURL:BASE});`,
		`http.get("/v1/orders",{params:{status:"PAID",pageNo:1}});`,
		`http.post(BASE+"/v1/export",{format:"csv",columns:["id","name"]});`,
		"fetch(`/api/v3/tenants/${tenantId}/devices`,{method:'PUT',body:JSON.stringify({active:true})});",
		`request({url:"/api/v4/report/summary",method:"POST",data:{startDate:"2026-01-01",endDate:"2026-12-31"}});`,
		`$.ajax({url:"/legacy/admin/reset",type:"POST",data:{force:1}});`,
		`$.get("/ajax/profile/detail",function(d){console.log(d)});`,
		`var ENDPOINTS={loginUrl:"/auth/oauth/token",searchApi:"/search/fulltext/query",health:"https://api.example-corp.cn/v1/health"};`,
		`var ROUTES=[{path:"/login",component:L},{path:"/app/admin/login",component:A},{path:"/data/dashboard/overview",component:D}];`,
		`var ASSETS=["/static/js/logo.9f2c.js","/assets/img/banner.png","/styles/main.css","https://cdn.example-cdn.com/lib/react.js"];`,
		`var DOC_LINK="https://github.com/org/repo/pull/123";`,
		`// sourceMappingURL=app.9f2c.bundle.js.map`,
		`})();`,
	}, "\n")
	zero := int64(0)
	meta := engine.ChunkMeta{MimeType: "application/javascript", ByteBase: &zero, OriginPath: "static/app.min.js"}
	// 历史探针第一处 Source 为 app.min.js 时同样检测。
	fs, _ := scanJSMeta(t, js, meta, engine.Options{}, nil)
	targets := []struct {
		name      string
		url, meth string
		match     string
		qp, bp    string
	}{
		{"fetch_GET_users", "/api/v2/users?page=1&size=20", "GET", "fetch", "page,size", ""},
		{"xhr_DELETE_item", "/api/v2/items/EXPR", "DELETE", "XMLHttpRequest.open", "", ""},
		{"axios_get_orders", "/gateway/v1/orders", "GET", "axios.get", "pageNo,status", ""},
		{"axios_post_export_concat", "/gateway/v1/export", "POST", "axios.post", "", "columns,format"},
		{"template_tenants_devices", "/api/v3/tenants/EXPR/devices", "PUT", "fetch", "", "active"},
		{"request_obj_report", "/api/v4/report/summary", "POST", "request", "", "endDate,startDate"},
		{"jquery_ajax_reset", "/legacy/admin/reset", "POST", "$.ajax", "", "force"},
		{"jquery_get_profile", "/ajax/profile/detail", "GET", "$.get", "", ""},
		{"obj_login_url", "/auth/oauth/token", "UNKNOWN", "configObject", "", ""},
		{"obj_search_api", "/search/fulltext/query", "UNKNOWN", "configObject", "", ""},
		{"obj_health_fullurl", "https://api.example-corp.cn/v1/health", "UNKNOWN", "configObject", "", ""},
	}
	captured := 0
	for _, want := range targets {
		found := false
		for _, f := range fs {
			if f.RuleID != "js_api_endpoint" || f.Value != want.url {
				continue
			}
			if f.Meta["method"] != want.meth || f.Meta["match_type"] != want.match {
				t.Errorf("%s Method/MatchType 不符: method=%q match=%q", want.name, f.Meta["method"], f.Meta["match_type"])
			}
			if f.Meta["query_params"] != want.qp || f.Meta["body_params"] != want.bp {
				t.Errorf("%s 参数不符: qp=%q bp=%q", want.name, f.Meta["query_params"], f.Meta["body_params"])
			}
			if f.Confidence <= 0 || f.Meta["start_byte"] == "" || f.Meta["end_byte"] == "" {
				t.Errorf("%s 置信度/位置缺失: %+v", want.name, f)
			}
			sb, _ := strconv.Atoi(f.Meta["start_byte"])
			eb, _ := strconv.Atoi(f.Meta["end_byte"])
			if sb < 0 || eb > len(js) || f.Locations[0].Context == "" || string(js[sb:eb]) != f.Locations[0].Context {
				t.Errorf("%s AST 位置/原文无法切出: sb=%d eb=%d", want.name, sb, eb)
			}
			if f.Locations[0].ByteOffset == nil || int(*f.Locations[0].ByteOffset) != sb {
				t.Errorf("%s ByteOffset 不准确: %+v sb=%d", want.name, f.Locations[0].ByteOffset, sb)
			}
			if f.Locations[0].MimeType != "application/javascript" {
				t.Errorf("MIME 未保留: %q", f.Locations[0].MimeType)
			}
			found = true
			break
		}
		if !found {
			t.Errorf("历史 API 样本未捕获: %s url=%q", want.name, want.url)
		} else {
			captured++
		}
	}
	t.Logf("HISTORICAL_API_SAMPLES captured=%d/%d recall=%.2f%%", captured, len(targets), float64(captured)/float64(len(targets))*100)
	if captured != len(targets) {
		t.Fatalf("历史样本召回不足: %d/%d", captured, len(targets))
	}
	for _, f := range fs {
		if f.RuleID == "server_path" {
			t.Errorf("前端路由被误判为服务器文件路径: raw=%q", f.Value)
		}
		if strings.Contains(f.Value, "/login") || strings.Contains(f.Value, "logo.9f2c.js") ||
			strings.Contains(f.Value, "banner.png") || strings.Contains(f.Value, "react.js") ||
			strings.Contains(f.Value, "github.com") {
			t.Errorf("路由/静态资源/文档噪声被误报为端点: rule=%s raw=%q", f.RuleID, f.Value)
		}
	}
	// 独立 4 路由混淆样本也不产生 server_path。
	routeJS := `var r=["/app/admin/login","/data/dashboard/overview","/opt/settings/profile","/workspace/project/settings"];`
	routeFs, _ := scanJSMeta(t, routeJS, engine.ChunkMeta{OriginPath: "routes.js"}, engine.Options{}, nil)
	for _, f := range routeFs {
		if f.RuleID == "server_path" || f.RuleID == "js_api_endpoint" {
			t.Errorf("路由负样本误报: rule=%s raw=%q", f.RuleID, f.Value)
		}
	}
}

func TestJSEndpointDedupeFingerprintAndRawValue(t *testing.T) {
	const (
		hdrSecret  = "HdrSecretToken456"
		urlSecret  = "TokSecret123"
		bodySecret = "BodyPassSecret789"
	)
	js := `fetch("/api/v1/shared?token=` + urlSecret + `",{headers:{Authorization:"Bearer ` + hdrSecret + `","Content-Type":"application/json"}});` + "\n" +
		`fetch("/api/v1/shared?token=` + urlSecret + `",{headers:{Authorization:"Bearer ` + hdrSecret + `","Content-Type":"application/json"}});` + "\n" +
		`fetch("/api/v1/shared?token=` + urlSecret + `",{method:"POST",body:JSON.stringify({password:"` + bodySecret + `"})});`
	zero := int64(0)
	fs, _ := scanJSMeta(t, js, engine.ChunkMeta{MimeType: "text/javascript", ByteBase: &zero}, engine.Options{}, nil)
	var getF, postF *engine.Finding
	jsCount := 0
	for _, f := range fs {
		if f.RuleID == "js_api_endpoint" {
			jsCount++
			switch f.Meta["method"] {
			case "GET":
				getF = f
			case "POST":
				postF = f
			}
		}
	}
	if getF == nil || postF == nil || jsCount != 2 {
		t.Fatalf("应得到 GET 与 POST 两条不同端点 Finding，实际 js=%d fs=%+v", jsCount, fs)
	}
	if getF.Fingerprint == postF.Fingerprint {
		t.Error("GET/POST 同一路径不应合并为同一 Fingerprint")
	}
	if getF.Count != 2 || len(getF.Locations) != 2 {
		t.Errorf("同接口两处引用应聚合 Count=2 Locations=2: count=%d locs=%d", getF.Count, len(getF.Locations))
	}
	wantURL := "/api/v1/shared?token=" + urlSecret
	if getF.Value != wantURL || postF.Value != wantURL {
		t.Errorf("Raw-First JS 端点 URL 应完整保留敏感查询参数: get=%q post=%q want=%q", getF.Value, postF.Value, wantURL)
	}
	for _, f := range []*engine.Finding{getF, postF} {
		// Meta 只记录参数名/Header 名列表，不塞 Header 原始值（结构化元数据契约保留）。
		if strings.Contains(fmt.Sprint(f.Meta), "Bearer") || strings.Contains(fmt.Sprint(f.Meta), hdrSecret) {
			t.Errorf("Meta 不应含 Header 原始值: %v", f.Meta)
		}
		for _, loc := range f.Locations {
			if loc.ByteOffset == nil {
				t.Errorf("普通 JS ByteBase=0 应有 ByteOffset")
			}
			if strings.Contains(f.Meta["header_names"], "Bearer") {
				t.Errorf("header_names 混入 Header 值: %q", f.Meta["header_names"])
			}
		}
	}
	// Raw-First：Context 直接保存原始 Source（含 URL token、Authorization 值或 body 密码）。
	if len(getF.Locations) == 0 || !strings.Contains(getF.Locations[0].Context, hdrSecret) || !strings.Contains(getF.Locations[0].Context, urlSecret) {
		t.Errorf("GET Location.Context 应保存完整原始 Source: %+v", getF.Locations)
	}
	if len(postF.Locations) == 0 || !strings.Contains(postF.Locations[0].Context, bodySecret) || !strings.Contains(postF.Locations[0].Context, urlSecret) {
		t.Errorf("POST Location.Context 应保存完整原始 Source: %+v", postF.Locations)
	}

	// HAR 解码后的片段：ByteBase=nil 时不得伪造 HAR 文件 ByteOffset，但保留行/列/Part/Entry/MIME。
	idx := 2
	opt := withFP(engine.Options{})
	eng := engine.New(rule.All(), opt)
	harCol := engine.NewCollector(opt)
	eng.ScanChunkMeta(harCol, "cap.har", "entries[2].response.body", "// 注释\nfetch(\"/api/v1/har\");", engine.ChunkMeta{
		Part: string(domain.PartRespBody), MimeType: "application/javascript",
		EntryIndex: &idx, ReqURL: "https://example.cn/app.js", OriginPath: "cap.har",
	})
	var harF *engine.Finding
	for _, f := range harCol.Findings() {
		if f.RuleID == "js_api_endpoint" {
			harF = f
		}
	}
	if harF == nil || len(harF.Locations) == 0 {
		t.Fatal("HAR JS 响应端点未识别")
	}
	loc := harF.Locations[0]
	if loc.ByteOffset != nil {
		t.Errorf("HAR 解码后 JS 不应伪造原始 HAR ByteOffset: %v", *loc.ByteOffset)
	}
	if loc.Part != string(domain.PartRespBody) || loc.Path != "entries[2].response.body" || loc.MimeType != "application/javascript" || loc.EntryIndex == nil || *loc.EntryIndex != 2 {
		t.Errorf("HAR 证据元数据不完整: %+v", loc)
	}
	if loc.Line != 2 || loc.Column != 1 {
		t.Errorf("HAR 解码 JS 行列应以解码后响应体为基准: line=%d col=%d", loc.Line, loc.Column)
	}

	// 现有敏感信息规则继续独立识别密码，JS Analyzer 自身不重复生成 Secrets 类型。
	secretRuleFound := false
	for _, f := range fs {
		if f.RuleID != "js_api_endpoint" && f.Value == bodySecret {
			secretRuleFound = true
		}
	}
	if !secretRuleFound {
		t.Error("现有硬编码凭据规则仍应识别 JS body 中的密码秘密")
	}
}
