package engine_test

import (
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/rule"
)

func TestHTMLInlineScriptPart(t *testing.T) {
	eng := newTestEngine(rule.All(), engine.Options{})
	col := newTestCollector(engine.Options{})
	text := "<html><body>password = \"OutsidePass123\"<script>var password = \"InsidePass123\";</script></body></html>"
	eng.ScanChunkMeta(col, "page.html", "", text, engine.ChunkMeta{OriginPath: "page.html"})
	parts := map[string]string{}
	for _, f := range col.Findings() {
		if f.RuleID == "hardcoded_cred" && len(f.Locations) > 0 {
			parts[f.Value] = f.Locations[0].Part
		}
	}
	if parts["InsidePass123"] != string(domain.PartScript) {
		t.Errorf("内联 script part=%q，期望 script（全部 %v）", parts["InsidePass123"], parts)
	}
	if parts["OutsidePass123"] != string(domain.PartText) {
		t.Errorf("script 外 part=%q，期望 text（全部 %v）", parts["OutsidePass123"], parts)
	}
}
