package jsanalyzer

import "testing"

func r3TestEP(start, urlStart int, method, mt, u string, conf int) Endpoint {
	return Endpoint{
		URL: u, Method: method, MatchType: mt, SourceKind: "api_endpoint",
		Source: "fetch(...)", Confidence: conf,
		Position:    Position{StartByte: start, EndByte: start + 40, StartLine: 1, EndLine: 1},
		URLPosition: Position{StartByte: urlStart, EndByte: urlStart + 12, StartLine: 1, EndLine: 1},
	}
}

func TestR3MergeFallbackCallSitesDirect(t *testing.T) {
	// 1) 主轮常量求值 /fallback/.../5/EXPR 与分片降级 .../EXPR/EXPR 合并为主轮一条
	base := []Endpoint{r3TestEP(24, 30, "GET", "fetch", "/m/combo/5/EXPR", 88)}
	rec := []Endpoint{r3TestEP(24, 30, "GET", "fetch", "/m/combo/EXPR/EXPR", 88)}
	out := mergeFallbackCallSites(base, rec)
	if len(out) != 1 || out[0].URL != "/m/combo/5/EXPR" {
		t.Fatalf("主轮常量结果应优先且去降级重复: %+v", out)
	}

	// 1b) 主轮与分片相同 URL 重复识别也只保留 1 条
	outSame := mergeFallbackCallSites(base, []Endpoint{r3TestEP(24, 30, "GET", "fetch", "/m/combo/5/EXPR", 88)})
	if len(outSame) != 1 {
		t.Fatalf("同调用点相同 URL 重复未消除: %+v", outSame)
	}

	// 2) 同位置不同 Method 不合并（POST 与 GET、UNKNOWN 独立保留）
	baseM := []Endpoint{r3TestEP(50, 56, "POST", "fetch", "/m/method", 94)}
	recM := []Endpoint{
		r3TestEP(50, 56, "GET", "fetch", "/m/method", 92),
		r3TestEP(50, 56, "UNKNOWN", "fetch", "/m/method", 64),
	}
	outM := mergeFallbackCallSites(baseM, recM)
	if len(outM) != 3 {
		t.Fatalf("同位置不同 Method 被错误合并: %+v", outM)
	}

	// 3) 不同位置同 URL 保留两条独立证据
	basePos := []Endpoint{r3TestEP(10, 16, "GET", "fetch", "/m/same", 92)}
	recPos := []Endpoint{r3TestEP(120, 126, "GET", "fetch", "/m/same", 92)}
	outPos := mergeFallbackCallSites(basePos, recPos)
	if len(outPos) != 2 || outPos[0].Position.StartByte == outPos[1].Position.StartByte {
		t.Fatalf("不同位置同 URL 被错误合并: %+v", outPos)
	}

	// 4) fallback 独有的真实新接口保留；多个分片重复时选占位更少的
	outNew := mergeFallbackCallSites(nil, []Endpoint{
		r3TestEP(200, 206, "GET", "fetch", "/m/rec-only/EXPR/EXPR", 88),
		r3TestEP(200, 206, "GET", "fetch", "/m/rec-only/ok/EXPR", 92),
	})
	if len(outNew) != 1 || outNew[0].URL != "/m/rec-only/ok/EXPR" {
		t.Fatalf("fallback 独有结果选择异常: %+v", outNew)
	}
}
