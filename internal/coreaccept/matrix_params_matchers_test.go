package coreaccept_test

import (
	"strings"
	"testing"

	"cormorant/internal/app"
	"cormorant/internal/domain"
)

// TestAccept_ParameterHeaderMetaBoundary 手写独立预期验证参数与请求头元数据提取及秘密隔离：
// query_params / body_params / header_names 只含名称集合；请求头秘密值绝不出现在
// js_api_endpoint 的 value 或 meta 任何值中；同时覆盖四种输入形态的正常/组合/边界预期。
func TestAccept_ParameterHeaderMetaBoundary(t *testing.T) {
	const hdrSecret = "HdrValNeverInMeta999x"
	lines := []string{
		`fetch("https://p.example.invalid/v1/search?q=cat&page=1&q=dog", {method: "GET", headers: {"X-Auth": "` + hdrSecret + `", "Accept": "application/json"}});`,
		`axios.post("/api/orders/body", {itemId: 42, coupon: "NONE"}, {headers: {"X-Trace": "` + hdrSecret + `"}});`,
		`const xh = new XMLHttpRequest(); xh.open("PUT", "/api/xhr/meta"); xh.setRequestHeader("X-Req-Id", "` + hdrSecret + `"); xh.setRequestHeader("Content-Type", "application/json"); xh.send(JSON.stringify({amount: 10, currency: "CNY"}));`,
		`$.ajax({url: "/api/jq/meta", type: "POST", data: {foo: "a", bar: "b"}, headers: {"X-Jq": "` + hdrSecret + `"}});`,
	}
	p := writeTextFile(t, t.TempDir()+`\meta_matrix.js`, strings.Join(lines, "\n")+"\n")
	rt := openRT(t, t.TempDir()+`\meta.db`, nil)
	_, detail, fs, _, _ := runRuntimeScan(t, rt, app.ScanRequest{Name: "param-meta-matrix", InputPaths: []string{p}})
	if detail.Status != domain.TaskStatusCompleted {
		t.Fatalf("任务未完成: status=%s fail=%s", detail.Status, detail.FailReason)
	}

	// 手写独立预期（值按实际子串定位，行号精确匹配 1..4）。
	type wantMeta struct {
		line    int
		valHas  string
		method  string
		qs      []string
		bs      []string
		hdrName string
	}
	wants := []wantMeta{
		{line: 1, valHas: "/v1/search", method: "GET", qs: []string{"q", "page"}, hdrName: "X-Auth"},
		{line: 2, valHas: "/api/orders/body", method: "POST", bs: []string{"itemId", "coupon"}, hdrName: "X-Trace"},
		{line: 3, valHas: "/api/xhr/meta", method: "PUT", bs: []string{"amount", "currency"}, hdrName: "X-Req-Id"},
		{line: 4, valHas: "/api/jq/meta", method: "POST", bs: []string{"foo", "bar"}, hdrName: "X-Jq"},
	}
	allEvs := evidenceForFindingMust(rt.Service(), t.Context(), detail.ID)
	for _, w := range wants {
		found := false
		for _, f := range fs {
			if f.RuleID != "js_api_endpoint" || !strings.Contains(f.Value, w.valHas) || f.Meta["method"] != w.method {
				continue
			}
			// 用证据行号精确定位到该源码行。
			for _, ev := range allEvs {
				if ev.FindingID == f.ID && ev.Line == w.line {
					found = true
					break
				}
			}
			if !found {
				continue
			}
			if w.qs != nil && !strSlicesEqualSet(splitSet(f.Meta["query_params"]), w.qs) {
				t.Errorf("line %d query_params=%q 期望集合 %v", w.line, f.Meta["query_params"], w.qs)
			}
			if w.bs != nil && !strSlicesEqualSet(splitSet(f.Meta["body_params"]), w.bs) {
				t.Errorf("line %d body_params=%q 期望集合 %v", w.line, f.Meta["body_params"], w.bs)
			}
			if !splitSet(f.Meta["header_names"])[w.hdrName] {
				t.Errorf("line %d header_names=%q 未包含 %q", w.line, f.Meta["header_names"], w.hdrName)
			}
			// 请求头秘密值不得进入 js_api_endpoint 的 value 或 meta。
			if strings.Contains(f.Value, hdrSecret) {
				t.Errorf("line %d 端点 value 泄露了 Header 值: %s", w.line, f.Value)
			}
			for mk, mv := range f.Meta {
				if strings.Contains(mv, hdrSecret) {
					t.Errorf("line %d 端点 meta[%s] 泄露了 Header 值: %q", w.line, mk, mv)
				}
			}
			break
		}
		if !found {
			t.Errorf("第 %d 行未找到符合预期的 js_api_endpoint（%s）", w.line, w.valHas)
		}
	}
}
