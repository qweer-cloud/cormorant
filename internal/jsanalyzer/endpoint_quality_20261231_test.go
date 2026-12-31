package jsanalyzer

import "testing"

func TestMemberCallPartialEvalNoMethodNameEndpoint(t *testing.T) {
	srcs := []string{
		`var x=new XMLHttpRequest(); x.open("GET", url.replace("a","b"));`,
		`fetch(url.trim());`,
		`fetch(base.concat("/api/users"));`,
		`fetch("/api/replace");`,
		`const u="/api/items/list"; fetch(u.replace("items","orders"));`,
	}
	for _, src := range srcs {
		for _, ep := range Analyze([]byte(src)) {
			if ep.URL == "replace" || ep.URL == "trim" || ep.URL == "concat" {
				t.Fatalf("%s produced method-name endpoint %+v", src, ep)
			}
		}
	}
	if ep := findEP(t, srcs[3], "/api/replace"); ep.SourceKind != "api_endpoint" {
		t.Fatalf("true literal kind=%s", ep.SourceKind)
	}
	if ep := findEP(t, srcs[4], "/api/orders/list"); ep.SourceKind != "api_endpoint" {
		t.Fatalf("static replace kind=%s url=%s", ep.SourceKind, ep.URL)
	}
	// 动态前缀置信低于完整调用，且后缀干净。
	ep := findEP(t, `$.post(ctx + "/comm/save.do", {a:1});`, "EXPR/comm/save.do")
	if ep.Confidence > 80 || ep.PathSuffix != "/comm/save.do" || !ep.PrefixUnresolved {
		t.Fatalf("prefix ep=%+v", ep)
	}
}
