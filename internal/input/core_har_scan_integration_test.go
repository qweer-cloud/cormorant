package input_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/input"
	"cormorant/internal/rule"
)

func coreScanHAR(t *testing.T, har string) []*engine.Finding {
	t.Helper()
	chunks, warns, err := input.ParseHARReaderWarn("core.har", strings.NewReader(har))
	if err != nil {
		t.Fatalf("ParseHARReaderWarn: %v warns=%v", err, warns)
	}
	opt := engine.Options{ContextWidth: 110}
	opt.Fingerprint = func(ruleID, norm string) (domain.FingerprintValue, error) {
		sum := sha256.Sum256([]byte(ruleID + "\x00" + norm))
		return domain.FingerprintValue(hex.EncodeToString(sum[:16])), nil
	}
	eng := engine.New(rule.All(), opt)
	col := engine.NewCollector(opt)
	for _, ch := range chunks {
		cm := engine.ChunkMeta{ByteBase: ch.ByteBase}
		if h := ch.HTTP; h != nil {
			idx := h.EntryIndex
			cm.Part = h.Part
			cm.EntryIndex = &idx
			cm.ReqMethod = h.ReqMethod
			cm.ReqURL = h.ReqURL
			cm.RespStatus = h.RespStatus
			cm.MimeType = h.MimeType
		}
		eng.ScanChunkMeta(col, ch.Source, ch.Path, ch.Text, cm)
	}
	if err := col.Err(); err != nil {
		t.Fatalf("ScanChunkMeta: %v", err)
	}
	return col.Findings()
}

func findCoreFinding(fs []*engine.Finding, value string) *engine.Finding {
	for _, f := range fs {
		if f.Value == value {
			return f
		}
	}
	return nil
}

// TestCoreA1HARFieldsEndToEndFindings 黑盒视角：HAR 数组字段、base64 请求体经完整规则引擎
// 产出正确 RuleID/Value/Part/EntryIndex 证据，且镜像字段不造成 Count/Locations 翻倍。
func TestCoreA1HARFieldsEndToEndFindings(t *testing.T) {
	const postPlain = `{"dbPassword":"DbPassInB64Kx9mP2!"}`
	har := `{"log":{"entries":[{
"request":{"method":"POST","url":"https://h.test/noquery",
 "cookies":[{"name":"sessionid","value":"CkArrSession123-XyZ9"}],
 "queryString":[{"name":"password","value":"QsPassOnlyKx9mP2vL"},{"name":"apiKey","value":"QsApiKeyKx9mP2vL8"}],
 "postData":{"mimeType":"application/json","encoding":"base64","text":"` + base64.StdEncoding.EncodeToString([]byte(postPlain)) + `"}},
"response":{"status":200,
 "cookies":[{"name":"PHPSESSID","value":"RespCookieVal98765432"}],
 "content":{"text":"ok"}}
}]}}`
	fs := coreScanHAR(t, har)
	checks := []struct{ val, ruleID, part string }{
		{"CkArrSession123-XyZ9", "session_cookie", "req.headers"},
		{"RespCookieVal98765432", "session_cookie", "resp.headers"},
		{"QsPassOnlyKx9mP2vL", "hardcoded_cred", "req.url"},
		{"QsApiKeyKx9mP2vL8", "hardcoded_cred", "req.url"},
		{"DbPassInB64Kx9mP2!", "hardcoded_cred", "req.body"},
	}
	for _, tc := range checks {
		f := findCoreFinding(fs, tc.val)
		if f == nil {
			t.Errorf("端到端 Finding 缺失 value=%q: %+v", tc.val, fs)
			continue
		}
		if f.RuleID != tc.ruleID {
			t.Errorf("RuleID=%s 期望 %s (val=%q)", f.RuleID, tc.ruleID, tc.val)
		}
		if len(f.Locations) != 1 || f.Count != 1 {
			t.Errorf("镜像去重失败 Count/Locations 异常: val=%q count=%d locs=%d", tc.val, f.Count, len(f.Locations))
		}
		loc := f.Locations[0]
		if loc.Part != tc.part {
			t.Errorf("Location.Part=%q 期望 %q (val=%q)", loc.Part, tc.part, tc.val)
		}
		if loc.EntryIndex == nil || *loc.EntryIndex != 0 {
			t.Errorf("EntryIndex 应为 0: %+v", loc.EntryIndex)
		}
		if loc.ByteOffset != nil {
			t.Errorf("HAR 字段 ByteOffset 应保持 nil: %+v", *loc.ByteOffset)
		}
	}

	// 镜像场景：Cookie 头/Set-Cookie 头与 cookies 数组镜像、URL query 与 queryString 镜像
	mirrorHAR := `{"log":{"entries":[{
"request":{"method":"GET","url":"https://h.test/p?password=UrlMirrorPassKx9m",
 "headers":[{"name":"Cookie","value":"PHPSESSID=MirrorCkVal12345678"}],
 "cookies":[{"name":"PHPSESSID","value":"MirrorCkVal12345678"}],
 "queryString":[{"name":"password","value":"UrlMirrorPassKx9m"}]},
"response":{"status":200,
 "headers":[{"name":"Set-Cookie","value":"JSESSIONID=MirrorRespCk1234567; Path=/"}],
 "cookies":[{"name":"JSESSIONID","value":"MirrorRespCk1234567"}],
 "content":{"text":"ok"}}
}]}}`
	mfs := coreScanHAR(t, mirrorHAR)
	for _, val := range []string{"UrlMirrorPassKx9m", "MirrorCkVal12345678", "MirrorRespCk1234567"} {
		f := findCoreFinding(mfs, val)
		if f == nil {
			t.Errorf("镜像场景 Finding 缺失 %q", val)
			continue
		}
		if f.Count != 1 || len(f.Locations) != 1 {
			t.Errorf("URL/Cookie/Set-Cookie 镜像导致 Finding 重复计数: val=%q count=%d locs=%d", val, f.Count, len(f.Locations))
		}
	}
}
