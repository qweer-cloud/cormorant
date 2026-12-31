package engine

import "testing"

func TestStrictLiteralTierAndNoiseFilter(t *testing.T) {
	text := "import com.example.Logger;\n" +
		"#include \"/usr/include/stdio.h\"\n" +
		"String a = \"/common/Logger\";\n" +
		"String b = \"/host/port/path\";\n" +
		"String c = \"/jwgl/comm/findUser.do\";\n" +
		"String d = \"login.action\";\n" +
		"String e = \"/api/users/list\";\n"
	got := map[string]struct {
		conf int
		kind string
	}{}
	for _, c := range strictLiteralEndpoints(text, "java") {
		got[c.ep.URL] = struct {
			conf int
			kind string
		}{c.ep.Confidence, c.ep.SourceKind}
	}
	if _, ok := got["/common/Logger"]; ok {
		t.Errorf("package-like noise kept: %v", got)
	}
	if _, ok := got["/host/port/path"]; ok {
		t.Errorf("placeholder noise kept: %v", got)
	}
	if v := got["/jwgl/comm/findUser.do"]; v.conf != 66 || v.kind != "api_endpoint" {
		t.Errorf("biz multi=%+v all=%v", v, got)
	}
	if v := got["login.action"]; v.conf != 62 || v.kind != "api_endpoint" {
		t.Errorf("biz single=%+v all=%v", v, got)
	}
	if v := got["/api/users/list"]; v.conf != 52 || v.kind != "bare_url_reference" {
		t.Errorf("ordinary=%+v all=%v", v, got)
	}
}
