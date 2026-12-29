package engine_test

import (
	"strings"
	"testing"

	"cormorant/internal/engine"
)

// TestWBP0MethodUnknownFingerprintSeparation 验证同一 URL 下 GET、POST 与动态 Method(UNKNOWN)
// 各自独立成 Finding/Fingerprint，绝不合并，且 UNKNOWN 的置信度低于确定的 GET/POST。
func TestWBP0MethodUnknownFingerprintSeparation(t *testing.T) {
	js := `fetch("/api/fp/method");
fetch("/api/fp/method", {method: "POST"});
const dyn = pickMethod();
fetch("/api/fp/method", {method: dyn});`
	zero := int64(0)
	fs, _ := scanJSMeta(t, js, engine.ChunkMeta{MimeType: "application/javascript", ByteBase: &zero, OriginPath: "m.js"}, engine.Options{}, nil)
	byMethod := map[string]*engine.Finding{}
	fpSet := map[string]bool{}
	for _, f := range fs {
		if f.RuleID != "js_api_endpoint" || f.Value != "/api/fp/method" {
			continue
		}
		m := f.Meta["method"]
		if byMethod[m] != nil {
			t.Errorf("同一 Method+URL 出现重复未聚合 Finding: method=%s", m)
		}
		byMethod[m] = f
		fpSet[f.Fingerprint] = true
	}
	for _, m := range []string{"GET", "POST", "UNKNOWN"} {
		if byMethod[m] == nil {
			t.Fatalf("缺少 Method=%s 的端点 Finding: %+v", m, fs)
		}
	}
	if len(fpSet) != 3 {
		t.Errorf("GET/POST/UNKNOWN 应产生 3 个不同 Fingerprint，实际 %d", len(fpSet))
	}
	if byMethod["UNKNOWN"].Confidence >= byMethod["GET"].Confidence {
		t.Errorf("UNKNOWN 置信度未低于 GET: unknown=%d get=%d", byMethod["UNKNOWN"].Confidence, byMethod["GET"].Confidence)
	}
}

// TestWBP0EngineEndToEndNoHighConfErrors 在 Engine 层确认 D2 高置信错误不再复现且正常请求不退化。
func TestWBP0EngineEndToEndNoHighConfErrors(t *testing.T) {
	js := `let api = "/api/v1/old";
api = "/api/v2/new";
fetch(api);
function request(x) { return x; }
request("/api/v1/not-real-request-call");
const tpl = "/api/v" + (1 + 2) + "/tpl";
axios.get(tpl);`
	zero := int64(0)
	fs, _ := scanJSMeta(t, js, engine.ChunkMeta{MimeType: "text/javascript", ByteBase: &zero, OriginPath: "app.js"}, engine.Options{}, nil)
	got := map[string]bool{}
	for _, f := range fs {
		if f.RuleID != "js_api_endpoint" {
			continue
		}
		if f.Meta["source_kind"] != "api_endpoint" {
			continue // 声明处低置信裸字符串线索不算确定接口结果（其 Tentative=true、conf 52）
		}
		got[f.Value] = true
		if strings.Contains(f.Value, "/old") || strings.Contains(f.Value, "not-real-request-call") {
			t.Errorf("Engine 层仍输出旧值或局部遮蔽伪请求接口: raw=%q kind=%s conf=%d", f.Value, f.Meta["source_kind"], f.Confidence)
		}
	}
	for _, want := range []string{"/api/v2/new", "/api/v3/tpl"} {
		if !got[want] {
			t.Errorf("Engine 层漏检期望端点 %q: got=%v", want, got)
		}
	}
}
