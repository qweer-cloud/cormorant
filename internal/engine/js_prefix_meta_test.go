package engine_test

import (
	"strings"
	"testing"

	"cormorant/internal/engine"
)

// 同一端点先以未知动态前缀、后以 PageContext 出现：去重合并后
// prefix_source 应升级为已知来源，prefix_sources 保留两者。
func TestJSDynamicPrefixMetaMerge(t *testing.T) {
	js := strings.Join([]string{
		`$.post(unknownCtx + "/comm/findUsercolor", {color: c});`,
		`$.ajax({url: $("#PageContext").val() + "/comm/findUsercolor", type: "POST", data: {isxg: 1}});`,
		`$("#box").load(ctx + "/a/load.do", {id: 1});`,
		`form.action = ctx + "/comm/submit.do";`,
	}, "\n")
	fs, _ := scanJSMeta(t, js, engine.ChunkMeta{MimeType: "application/javascript"}, engine.Options{}, nil)
	byURL := map[string]map[string]string{}
	for _, f := range fs {
		if f.RuleID == "js_api_endpoint" {
			byURL[f.Value] = f.Meta
		}
	}
	m := byURL["EXPR/comm/findUsercolor"]
	if m == nil {
		t.Fatalf("未提取 findUsercolor: %v", byURL)
	}
	if m["prefix_source"] != "PageContext" || m["path_suffix"] != "/comm/findUsercolor" ||
		m["prefix_unresolved"] != "true" || !strings.Contains(m["prefix_sources"], "PageContext") ||
		!strings.Contains(m["prefix_sources"], "expression") {
		t.Errorf("前缀 meta 合并错误: %v", m)
	}
	if m["body_params"] != "color,isxg" {
		t.Errorf("body_params 合并错误: %v", m)
	}
	if byURL["EXPR/a/load.do"]["match_type"] != "$.load" {
		t.Errorf("load meta: %v", byURL["EXPR/a/load.do"])
	}
	if fm := byURL["EXPR/comm/submit.do"]; fm["method"] != "UNKNOWN" || fm["source_kind"] != "location_reference" {
		t.Errorf("form meta: %v", fm)
	}
}
