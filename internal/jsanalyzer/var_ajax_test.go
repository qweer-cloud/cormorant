package jsanalyzer

import (
	"strings"
	"testing"
)

// 实机反馈 2026-12-29：var url/data 变量关联与低质裸字符串。
func TestVarURLAndDataObjectAjax(t *testing.T) {
	src := `function loadDropLists(comboBoxName, paramValue, isYXB, isCDDW, isSXJD, isXQ) {
  var url = _webRootPath + "frame/droplist/getDropLists.action";
  var data = {comboBoxName, paramValue, isYXB, isCDDW, isSXJD, isXQ};
  jQuery.ajax({type: "POST", url: url, data: data});
}`
	ep := findEP(t, src, "EXPRframe/droplist/getDropLists.action")
	if ep.Method != "POST" || ep.SourceKind != "api_endpoint" {
		t.Fatalf("method=%s kind=%s", ep.Method, ep.SourceKind)
	}
	want := "comboBoxName,isCDDW,isSXJD,isXQ,isYXB,paramValue"
	if strings.Join(ep.BodyParams, ",") != want {
		t.Errorf("body=%v want %s", ep.BodyParams, want)
	}

	src2 := `function f(year, month) {
  var u = "public/getXLInfos.action?year=" + year + "&month=" + month;
  $.get(u, function(r){});
}`
	ep = findEP(t, src2, "public/getXLInfos.action?year=EXPR&month=EXPR")
	if ep.Method != "GET" || strings.Join(ep.QueryParams, ",") != "month,year" {
		t.Errorf("getXL: method=%s query=%v", ep.Method, ep.QueryParams)
	}

	// data 变量直接作 $.post 第二参数、spread 展开。
	ep = findEP(t, `var d = {id: 1, name: n}; $.post("api/save.action", d);`, "api/save.action")
	if strings.Join(ep.BodyParams, ",") != "id,name" {
		t.Errorf("post data var body=%v", ep.BodyParams)
	}
	ep = findEP(t, `var d = {id: 1}; $.ajax({url: "api/x.action", type: "POST", data: {...d, extra: 2}});`, "api/x.action")
	if strings.Join(ep.BodyParams, ",") != "extra,id" {
		t.Errorf("spread data body=%v", ep.BodyParams)
	}
}

func TestLowQualityBareStrings(t *testing.T) {
	src := `var x = "N/A"; var y = "?random=" + Math.random(); var z = "/custom/i18n/";
window.open("http://jw.example.edu.cn/jwmis/");`
	eps := Analyze([]byte(src))
	byURL := map[string]Endpoint{}
	for _, ep := range eps {
		byURL[ep.URL] = ep
	}
	if _, ok := byURL["N/A"]; ok {
		t.Errorf("N/A 不应出端点: %+v", eps)
	}
	if _, ok := byURL["?random="]; ok {
		t.Errorf("?random= 不应出端点: %+v", eps)
	}
	if ep, ok := byURL["/custom/i18n/"]; !ok || ep.Confidence >= 52 || ep.SourceKind != "bare_url_reference" {
		t.Errorf("/custom/i18n/ 应降置信保留: %+v ok=%v", ep, ok)
	}
	if ep, ok := byURL["http://jw.example.edu.cn/jwmis/"]; !ok || ep.Confidence >= 52 || ep.SourceKind != "location_reference" {
		t.Errorf("window.open 应降置信标 location_reference: %+v ok=%v", ep, ok)
	}
}

// GBK 字节的 JS（老教务页面）不应崩、端点照常提取。
func TestGBKSource(t *testing.T) {
	// "// 教务接口\n" 的 GBK 字节 + ASCII 代码
	src := append([]byte{0x2f, 0x2f, 0x20, 0xbd, 0xcc, 0xce, 0xf1, 0xbd, 0xd3, 0xbf, 0xda, 0x0a},
		[]byte(`var url = _webRootPath + "frame/droplist/getDropLists.action";
var data = {comboBoxName, paramValue};
jQuery.ajax({type: "POST", url: url, data: data});`)...)
	ep := findEP(t, string(src), "EXPRframe/droplist/getDropLists.action")
	if ep.Method != "POST" || len(ep.BodyParams) != 2 {
		t.Errorf("GBK 提取异常: %+v", ep)
	}
}
