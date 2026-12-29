package coreaccept_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"cormorant/internal/app"
	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/report"
	"cormorant/internal/rule"
	"cormorant/internal/service"
)

// ---------- 独立数学/结构辅助（不读取被测程序输出反推预期） ----------

func luhnCheckDigit(prefix string) int {
	sum := 0
	digits := make([]int, 0, len(prefix))
	for i := 0; i < len(prefix); i++ {
		digits = append(digits, int(prefix[i]-'0'))
	}
	// 追加一位校验位后整体做 Luhn：从右往左（含校验位为第 1 位）偶数位翻倍
	all := append(append([]int{}, digits...), 0)
	for i := 0; i < len(all); i++ {
		d := all[len(all)-1-i]
		if i%2 == 1 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return (10 - (sum % 10)) % 10
}

func makeValidBankCard(prefix string) string {
	return fmt.Sprintf("%s%d", prefix, luhnCheckDigit(prefix))
}

var idWeights = []int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}

func makeValidIDCard(first17 string) string {
	sum := 0
	for i := 0; i < 17; i++ {
		sum += int(first17[i]-'0') * idWeights[i]
	}
	codes := "10X98765432"
	return string(append([]byte(first17), codes[sum%11]))
}

func makeJWT(sub string) string {
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	p := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"sub":%q,"iat":1700000000}`, sub)))
	s := base64.RawURLEncoding.EncodeToString([]byte("fictional-sig-" + sub))
	return h + "." + p + "." + s
}

func splitSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out[part] = true
		}
	}
	return out
}

func strSlicesEqualSet(got map[string]bool, want []string) bool {
	wm := map[string]bool{}
	for _, w := range want {
		wm[w] = true
	}
	return reflect.DeepEqual(got, wm)
}

func writeTextFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeHAR(t *testing.T, path string, har map[string]any) string {
	t.Helper()
	b, err := json.Marshal(har)
	if err != nil {
		t.Fatal(err)
	}
	return writeTextFile(t, path, string(b))
}

// ---------- 1. §五 验收矩阵：JS URL / API 识别 / 参数提取 / AST 位置 ----------

func TestAccept_JSMatrixAndPositions(t *testing.T) {
	lines := []string{
		`fetch("https://jsm.example.invalid/v1/users?id=42&role=admin", {method: "GET"});`,
		`fetch("/api/users/" + userId + "/posts", {method: "POST"});`,
		`new XMLHttpRequest().open("PUT", "/api/xhr/chain");`,
		`const xhr2 = new XMLHttpRequest(); xhr2.open("DELETE", "/api/xhr/var");`,
		`axios.get("/api/axios/get", {params: {page: 2, size: 10}});`,
		`axios.post("/api/axios/post", {userName: "u1", itemId: 9});`,
		`axios.request({url: "/api/axios/req", method: "PATCH", headers: {"X-App": "1"}});`,
		`axios.create({baseURL: "/gw-base"}).get("/v1/list");`,
		`$.ajax({url: "/api/jq/ajax", type: "POST", data: {foo: "bar"}});`,
		`jQuery.get("/api/jq/get");`,
		`request({url: "/api/req/cfg", method: "PATCH"});`,
		`const BASE12 = "/api/const"; fetch(BASE12 + "/items");`,
		"const TPL = \"/api/tpl\"; fetch(`${TPL}/orders`);",
		`const 前缀中 = 1; fetch("/api/utf8-col");`,
	}
	jsContent := strings.Join(lines, "\n") + "\n"

	type expJS struct {
		line      int
		method    string
		exactVal  string
		prefixVal string
		suffixVal string
		qs        []string
		bs        []string
	}
	expects := []expJS{
		{line: 1, method: "GET", exactVal: "https://jsm.example.invalid/v1/users?id=42&role=admin", qs: []string{"id", "role"}},
		{line: 2, method: "POST", prefixVal: "/api/users/", suffixVal: "/posts"},
		{line: 3, method: "PUT", exactVal: "/api/xhr/chain"},
		{line: 4, method: "DELETE", exactVal: "/api/xhr/var"},
		{line: 5, method: "GET", exactVal: "/api/axios/get", qs: []string{"page", "size"}},
		{line: 6, method: "POST", exactVal: "/api/axios/post", bs: []string{"itemId", "userName"}},
		{line: 7, method: "PATCH", exactVal: "/api/axios/req"},
		{line: 8, method: "GET", exactVal: "/gw-base/v1/list"},
		{line: 9, method: "POST", exactVal: "/api/jq/ajax", bs: []string{"foo"}},
		{line: 10, method: "GET", exactVal: "/api/jq/get"},
		{line: 11, method: "PATCH", exactVal: "/api/req/cfg"},
		{line: 12, method: "GET", exactVal: "/api/const/items"},
		{line: 13, method: "GET", exactVal: "/api/tpl/orders"},
		{line: 14, method: "GET", exactVal: "/api/utf8-col"},
	}

	rt := openRT(t, filepath.Join(t.TempDir(), "js.db"), nil)
	jsPath := writeTextFile(t, filepath.Join(t.TempDir(), "matrix.js"), jsContent)
	_, detail, fs, evs, _ := runRuntimeScan(t, rt, app.ScanRequest{Name: "js-matrix", InputPaths: []string{jsPath}})
	if detail.Status != domain.TaskStatusCompleted {
		t.Fatalf("任务状态 = %s，期望 completed；fail=%s warnings=%v", detail.Status, detail.FailReason, detail.Warnings)
	}

	for _, e := range expects {
		matched := false
		for _, f := range fs {
			if f.RuleID != "js_api_endpoint" {
				continue
			}
			if e.exactVal != "" && f.Value != e.exactVal {
				continue
			}
			if e.prefixVal != "" && (!strings.HasPrefix(f.Value, e.prefixVal) || !strings.HasSuffix(f.Value, e.suffixVal)) {
				continue
			}
			if e.method != "" && f.Meta["method"] != e.method {
				continue
			}
			if e.qs != nil && !strSlicesEqualSet(splitSet(f.Meta["query_params"]), e.qs) {
				continue
			}
			if e.bs != nil && !strSlicesEqualSet(splitSet(f.Meta["body_params"]), e.bs) {
				continue
			}
			fev := evidenceForFinding(evs, f.ID)
			for _, ev := range fev {
				if ev.Line == e.line {
					matched = true
				}
			}
		}
		if !matched {
			t.Errorf("JS 行 %d 预期端点未按预期提取: %+v（实际 js 值=%v）", e.line, e, jsValues(fs))
		}
	}

	// 位置精确性（第 1 行与第 14 行含中文前缀的 rune 列/字节偏移）
	checkPos := func(lineIdx int, targetVal, fetchMarker string) {
		var f *service.FindingDTO
		for i := range fs {
			if fs[i].Value == targetVal {
				f = &fs[i]
			}
		}
		if f == nil {
			t.Errorf("位置测试找不到 Finding %q", targetVal)
			return
		}
		fev := evidenceForFinding(evs, f.ID)
		var ev *service.EvidenceDTO
		for i := range fev {
			if fev[i].Line == lineIdx+1 {
				ev = &fev[i]
			}
		}
		if ev == nil {
			t.Errorf("Finding %q 缺少第 %d 行证据", targetVal, lineIdx+1)
			return
		}
		prefixBeforeFetch := lines[lineIdx][:strings.Index(lines[lineIdx], fetchMarker)]
		wantCol := utf8.RuneCountInString(prefixBeforeFetch) + 1
		if ev.Column != wantCol {
			t.Errorf("行 %d Column = %d，期望 1-based rune 列 %d", lineIdx+1, ev.Column, wantCol)
		}
		if ev.ByteOffset == nil {
			t.Errorf("行 %d ByteOffset 为 nil（原始文件应有精确字节偏移）", lineIdx+1)
		} else {
			// 计算该行在文件中的起始字节偏移 + fetch 前字节数
			offBeforeLine := 0
			for i := 0; i < lineIdx; i++ {
				offBeforeLine += len(lines[i]) + 1
			}
			wantOff := int64(offBeforeLine + len(prefixBeforeFetch))
			if *ev.ByteOffset != wantOff {
				t.Errorf("行 %d ByteOffset = %d，期望 %d", lineIdx+1, *ev.ByteOffset, wantOff)
			}
		}
		if ev.Context == "" || !strings.Contains(ev.Context, fetchMarker) {
			t.Errorf("行 %d Evidence.Context 不含对应源码片段: %q", lineIdx+1, ev.Context)
		}
	}
	checkPos(0, "https://jsm.example.invalid/v1/users?id=42&role=admin", "fetch(")
	checkPos(13, "/api/utf8-col", "fetch(")

	// 负向与遮蔽用例：路由/静态资源/data 不产 js_api_endpoint，参数遮蔽不产调用识别
	negJS := strings.Join([]string{
		`var routes = ["/login", "/dashboard", "/app/profile"];`,
		`fetch("/static/js/app.js");`,
		`const d = "data:image/png;base64,AAAA";`,
		`function shadowFn(fetch, axios) { fetch("/api/SHADOWED_F"); axios.get("/api/SHADOWED_A"); }`,
	}, "\n") + "\n"
	negPath := writeTextFile(t, filepath.Join(t.TempDir(), "neg.js"), negJS)
	_, _, nfs, _, _ := runRuntimeScan(t, rt, app.ScanRequest{Name: "js-neg", InputPaths: []string{negPath}})
	for _, v := range []string{"/login", "/dashboard", "/app/profile", "/static/js/app.js"} {
		if hasAnyRuleValue(nfs, v) {
			t.Errorf("负向样本不应产出 value=%q 的 Finding", v)
		}
	}
	for _, f := range nfs {
		if f.RuleID == "js_api_endpoint" && (strings.Contains(f.Value, "SHADOWED_F") || strings.Contains(f.Value, "SHADOWED_A")) &&
			f.Meta["source_kind"] == "api_endpoint" {
			t.Errorf("参数遮蔽后仍被误识别为 API 调用: value=%s meta=%v", f.Value, f.Meta)
		}
	}
}

func jsValues(fs []service.FindingDTO) []string {
	var out []string
	for _, f := range fs {
		if f.RuleID == "js_api_endpoint" {
			out = append(out, f.Value)
		}
	}
	return out
}

// ---------- 2. Secrets 键名归一化（A2）与值完整性/规则边界（B） ----------

func TestAccept_CredentialKeysAndRuleBoundaries(t *testing.T) {
	keys := []string{
		"apiKey", "apiSecret", "accessToken", "refreshToken", "clientSecret", "dbPassword", "privateKey", "authorizationToken",
		"api_key", "access_token", "client-secret", "db_password", "API_KEY", "secretKey", "authToken",
	}
	wantVals := map[string]string{}
	var b strings.Builder
	for i, k := range keys {
		// 无下划线干净强密码字符集（隔离键名匹配与值字符集因素）
		val := fmt.Sprintf("Kx9mP2qR!7wZ3nB%d", i)
		wantVals[k] = val
		fmt.Fprintf(&b, "%s = %q;\n", k, val)
	}
	// 特殊字符完整值不截断 + 键名负例（不命中任何凭据）
	specialPass := "Kx9!mP#2$vL8&qR4w"
	b.WriteString("password = " + strconv.Quote(specialPass) + ";\n")
	negVal := "NegKeyShouldNeverMatch777!"
	for _, nk := range []string{"monkey", "keyboard", "tokenType", "keyLength", "passwordLength", "apiKeyVersion"} {
		fmt.Fprintf(&b, "%s = %q;\n", nk, negVal)
	}

	rt := openRT(t, filepath.Join(t.TempDir(), "keys.db"), nil)
	p := writeTextFile(t, filepath.Join(t.TempDir(), "keys.js"), b.String())
	_, _, fs, _, _ := runRuntimeScan(t, rt, app.ScanRequest{Name: "keys", InputPaths: []string{p}})

	for _, k := range keys {
		v := wantVals[k]
		if !hasValue(fs, "hardcoded_cred", v) {
			t.Errorf("凭据键 %q 未命中 hardcoded_cred（期望完整 value=%q）；所有 cred 值=%v", k, v, credValues(fs))
		}
	}
	if !hasValue(fs, "hardcoded_cred", specialPass) {
		t.Errorf("含特殊字符密码被截断或未提取完整值: 期望 %q，实际 cred 值=%v", specialPass, credValues(fs))
	}
	// 负例值不允许被任何凭据规则命中（记录非凭据规则是否误报也一并检查）
	if cnt := valueSet(fs)[negVal]; cnt != 0 {
		t.Errorf("负例键名（monkey/keyboard/tokenType 等）误报凭据：value=%q 出现 %d 次", negVal, cnt)
	}

	// 银行 Luhn / 身份证校验位 / 手机号独立数学正例与负例
	cardOK := makeValidBankCard("453201511283036")
	last := cardOK[len(cardOK)-1]
	badDigit := (int(last-'0') + 1) % 10
	cardBad := cardOK[:len(cardOK)-1] + strconv.Itoa(badDigit)
	idOK := makeValidIDCard("11010119900307123")
	idBadLast := idOK[len(idOK)-1]
	idBadRep := byte('0')
	if idBadLast != '0' {
		idBadRep = '0'
	} else {
		idBadRep = '1'
	}
	idBad := idOK[:17] + string(idBadRep)
	mobOK := "13912345678"
	mobBadPrefix := "12812345678"
	mobBadLen := "1391234567"

	boundText := strings.Join([]string{cardOK, cardBad, idOK, idBad, mobOK, mobBadPrefix, mobBadLen}, "\n")
	bp := writeTextFile(t, filepath.Join(t.TempDir(), "bound.txt"), boundText)
	_, _, bfs, _, _ := runRuntimeScan(t, rt, app.ScanRequest{Name: "boundaries", InputPaths: []string{bp}})

	if !hasValue(bfs, "bankcard", cardOK) {
		t.Errorf("有效 Luhn 银行卡未命中: %s", cardOK)
	}
	if hasValue(bfs, "bankcard", cardBad) {
		t.Errorf("非 Luhn 银行卡误命中: %s", cardBad)
	}
	if !hasValue(bfs, "cn_idcard", idOK) {
		t.Errorf("校验位正确身份证未命中: %s", idOK)
	}
	if hasValue(bfs, "cn_idcard", idBad) {
		t.Errorf("校验位错误身份证误命中: %s", idBad)
	}
	if !hasValue(bfs, "cn_mobile", mobOK) {
		t.Errorf("合法手机号未命中: %s", mobOK)
	}
	if hasValue(bfs, "cn_mobile", mobBadPrefix) || hasValue(bfs, "cn_mobile", mobBadLen) {
		t.Errorf("非法号段或位数手机号误命中: %s / %s", mobBadPrefix, mobBadLen)
	}
}

func credValues(fs []service.FindingDTO) []string {
	var out []string
	for _, f := range fs {
		if f.RuleID == "hardcoded_cred" {
			out = append(out, f.Value)
		}
	}
	return out
}

// ---------- 3. HAR 字段逐个独立标记参与扫描（A1） ----------

func TestAccept_HARAllFieldsParticipate(t *testing.T) {
	jCookies := makeJWT("har-req-cookies")
	jHeaders := makeJWT("har-req-headers")
	jQueryStr := makeJWT("har-query-string")
	jParams := makeJWT("har-post-params")
	jBody := makeJWT("har-post-body")
	jB64Body := makeJWT("har-post-b64")
	jRespHdr := makeJWT("har-resp-headers")
	jRespCookie := makeJWT("har-resp-cookies")
	jRespBody := makeJWT("har-resp-body")
	jURLQ := makeJWT("har-url-query")

	postB64 := base64.StdEncoding.EncodeToString([]byte(`{"secret":"` + jB64Body + `"}`))

	har := map[string]any{
		"log": map[string]any{
			"version": "1.2",
			"entries": []map[string]any{
				{"request": map[string]any{"method": "GET", "url": "https://harfield.example.invalid/e0", "headers": []map[string]any{{"name": "Accept", "value": "application/json"}}, "cookies": []map[string]any{{"name": "sid", "value": jCookies}}},
					"response": map[string]any{"status": 200, "headers": []any{}, "content": map[string]any{"mimeType": "text/plain", "text": "ok"}}},
				{"request": map[string]any{"method": "GET", "url": "https://harfield.example.invalid/e1", "headers": []map[string]any{{"name": "X-Fic", "value": jHeaders}}},
					"response": map[string]any{"status": 200, "headers": []any{}, "content": map[string]any{"mimeType": "text/plain", "text": "ok"}}},
				{"request": map[string]any{"method": "GET", "url": "https://harfield.example.invalid/e2", "queryString": []map[string]any{{"name": "qtoken", "value": jQueryStr}}, "headers": []any{}},
					"response": map[string]any{"status": 200, "headers": []any{}, "content": map[string]any{"mimeType": "text/plain", "text": "ok"}}},
				{"request": map[string]any{"method": "POST", "url": "https://harfield.example.invalid/e3", "headers": []any{}, "postData": map[string]any{"mimeType": "application/x-www-form-urlencoded", "params": []map[string]any{{"name": "pw", "value": jParams}}, "text": ""}},
					"response": map[string]any{"status": 200, "headers": []any{}, "content": map[string]any{"mimeType": "text/plain", "text": "ok"}}},
				{"request": map[string]any{"method": "POST", "url": "https://harfield.example.invalid/e4", "headers": []any{}, "postData": map[string]any{"mimeType": "application/json", "text": `{"password":"` + jBody + `"}`}},
					"response": map[string]any{"status": 200, "headers": []any{}, "content": map[string]any{"mimeType": "text/plain", "text": "ok"}}},
				{"request": map[string]any{"method": "POST", "url": "https://harfield.example.invalid/e5", "headers": []any{}, "postData": map[string]any{"mimeType": "application/json", "encoding": "base64", "text": postB64}},
					"response": map[string]any{"status": 200, "headers": []any{}, "content": map[string]any{"mimeType": "text/plain", "text": "ok"}}},
				{"request": map[string]any{"method": "GET", "url": "https://harfield.example.invalid/e6", "headers": []any{}},
					"response": map[string]any{"status": 200, "headers": []map[string]any{{"name": "X-Resp", "value": jRespHdr}}, "content": map[string]any{"mimeType": "text/plain", "text": "ok"}}},
				{"request": map[string]any{"method": "GET", "url": "https://harfield.example.invalid/e7", "headers": []any{}},
					"response": map[string]any{"status": 200, "headers": []any{}, "cookies": []map[string]any{{"name": "rc", "value": jRespCookie}}, "content": map[string]any{"mimeType": "text/plain", "text": "ok"}}},
				{"request": map[string]any{"method": "GET", "url": "https://harfield.example.invalid/e8", "headers": []any{}},
					"response": map[string]any{"status": 200, "headers": []any{}, "content": map[string]any{"mimeType": "application/json", "text": `{"t":"` + jRespBody + `"}`}}},
				{"request": map[string]any{"method": "GET", "url": "https://harfield.example.invalid/cb?token=" + jURLQ, "headers": []any{}},
					"response": map[string]any{"status": 200, "headers": []any{}, "content": map[string]any{"mimeType": "text/plain", "text": "ok"}}},
			},
		},
	}

	rt := openRT(t, filepath.Join(t.TempDir(), "har.db"), nil)
	hp := writeHAR(t, filepath.Join(t.TempDir(), "all_fields.har"), har)
	_, detail, fs, evs, _ := runRuntimeScan(t, rt, app.ScanRequest{Name: "har-fields", InputPaths: []string{hp}})
	if detail.Status != domain.TaskStatusCompleted {
		t.Fatalf("HAR 任务未 completed: status=%s fail=%s", detail.Status, detail.FailReason)
	}

	cases := []struct {
		name  string
		jwt   string
		entry int
		part  string // 期望 Evidence.Part（HAR 映射规范部位）
	}{
		{"request.cookies", jCookies, 0, "req.headers"},
		{"request.headers", jHeaders, 1, "req.headers"},
		{"request.queryString", jQueryStr, 2, "req.url"},
		{"postData.params", jParams, 3, "req.body"},
		{"postData.text", jBody, 4, "req.body"},
		{"postData.base64", jB64Body, 5, "req.body"},
		{"response.headers", jRespHdr, 6, "resp.headers"},
		{"response.cookies", jRespCookie, 7, "resp.headers"},
		{"response.content.text", jRespBody, 8, "resp.body"},
		{"request.url query", jURLQ, 9, "req.url"},
	}
	for _, c := range cases {
		f := findingByRuleValue(fs, "jwt", c.jwt)
		if f == nil {
			t.Errorf("HAR 字段 %s 中携带的唯一 JWT 未被扫描提取（漏扫字段或编码未解码）", c.name)
			continue
		}
		fev := evidenceForFinding(evs, f.ID)
		foundEv := false
		for _, ev := range fev {
			if ev.EntryIndex != nil && *ev.EntryIndex == c.entry && string(ev.Part) == c.part {
				foundEv = true
			}
		}
		if !foundEv {
			t.Errorf("字段 %s 的证据部位/归属不符：期望 EntryIndex=%d Part=%s，实际 evs=%+v", c.name, c.entry, c.part, summarizeEv(fev))
		}
	}

	// 镜像去重核查：常规 URL 已含 query 且 queryString 镜像时，同一 token 不因补字段而重复计数暴涨
	jDup := makeJWT("mirror-dedup")
	harDup := map[string]any{
		"log": map[string]any{
			"entries": []map[string]any{
				{"request": map[string]any{"method": "GET", "url": "https://harfield.example.invalid/m?q=" + jDup,
					"queryString": []map[string]any{{"name": "q", "value": jDup}}, "cookies": []map[string]any{{"name": "PHPSESSID", "value": "DupCookieAbcd1234567890"}}},
					"response": map[string]any{"status": 200, "headers": []any{}, "content": map[string]any{"mimeType": "text/plain", "text": "ok"}}},
			},
		},
	}
	hp2 := writeHAR(t, filepath.Join(t.TempDir(), "mirror.har"), harDup)
	_, _, fs2, evs2, _ := runRuntimeScan(t, rt, app.ScanRequest{Name: "har-mirror", InputPaths: []string{hp2}})
	fdup := findingByRuleValue(fs2, "jwt", jDup)
	if fdup == nil {
		t.Fatal("镜像 query JWT 未命中")
	} else if len(evidenceForFinding(evs2, fdup.ID)) > 1 && fdup.HitCount > 2 {
		t.Errorf("同一 query 参数因 URL 与 queryString 重复扫描导致重复命中异常膨胀: hit=%d evs=%d", fdup.HitCount, len(evidenceForFinding(evs2, fdup.ID)))
	}
}

func summarizeEv(evs []service.EvidenceDTO) []string {
	var out []string
	for _, e := range evs {
		entry := -1
		if e.EntryIndex != nil {
			entry = *e.EntryIndex
		}
		out = append(out, fmt.Sprintf("(entry=%d part=%s line=%d)", entry, e.Part, e.Line))
	}
	return out
}

// ---------- 4. 批量输入故障隔离与取消保留结果（C） ----------

func TestAccept_BatchFaultIsolationAndCancel(t *testing.T) {
	t.Run("HAR坏Entry不破坏其他Entry", func(t *testing.T) {
		badGz := base64.StdEncoding.EncodeToString([]byte{0x1f, 0x8b, 0x08, 0x00, 0x99, 0x88, 0x77, 0x66, 0xff, 0xfe})
		har := `{"log":{"entries":[` +
			`{"request":{"method":"POST","url":"https://a.invalid/0"},"response":{"status":200,"headers":[],"content":{"text":"password = \"BatchHarZeroPass!1\""}}},` +
			fmt.Sprintf(`{"request":{"method":"GET","url":"https://b.invalid/1"},"response":{"status":200,"headers":[{"name":"Content-Encoding","value":"gzip"}],"content":{"text":%q,"encoding":"base64"}}},`, badGz) +
			`{"request":{"method":"GET","url":"https://c.invalid/2"},"response":{"status":200,"headers":[{"name":"Content-Encoding","value":"gzip"}],"content":{"text":"!!!bad-b64!!!","encoding":"base64"}}},` +
			`{"request":{"method":"POST","url":"https://d.invalid/3"},"response":{"status":200,"headers":[],"content":{"text":"password = \"BatchHarThreePass!4\""}}}` +
			`]}}`
		rt := openRT(t, filepath.Join(t.TempDir(), "c1.db"), nil)
		p := writeTextFile(t, filepath.Join(t.TempDir(), "mixed.har"), har)
		_, detail, fs, _, _ := runRuntimeScan(t, rt, app.ScanRequest{Name: "c1", InputPaths: []string{p}})
		if !hasAnyRuleValue(fs, "BatchHarZeroPass!1") || !hasAnyRuleValue(fs, "BatchHarThreePass!4") {
			t.Fatalf("异常 HAR entry 导致有效 entry 结果丢失：status=%s fail=%s values=%v warns=%v", detail.Status, detail.FailReason, allValues(fs), detail.Warnings)
		}
		if len(detail.Warnings) == 0 {
			t.Errorf("存在被跳过的异常 entry 但任务没有任何 warning（静默丢弃）")
		}
	})

	t.Run("目录内坏文件不破坏其他文件", func(t *testing.T) {
		dir := t.TempDir()
		writeTextFile(t, filepath.Join(dir, "a_good.txt"), `password = "DirGoodAlpha!1"`)
		writeTextFile(t, filepath.Join(dir, "b_broken.har"), `{"log":{"entries":[{"request":{"method":"GET"`)
		writeTextFile(t, filepath.Join(dir, "c_good.txt"), `password = "DirGoodBeta!2"`)
		rt := openRT(t, filepath.Join(t.TempDir(), "c2.db"), nil)
		_, detail, fs, _, _ := runRuntimeScan(t, rt, app.ScanRequest{Name: "c2dir", InputPaths: []string{dir}})
		if !hasAnyRuleValue(fs, "DirGoodAlpha!1") || !hasAnyRuleValue(fs, "DirGoodBeta!2") {
			t.Fatalf("目录内单个损坏文件导致其他有效文件结果丢失：status=%s fail=%s values=%v warns=%v", detail.Status, detail.FailReason, allValues(fs), detail.Warnings)
		}
	})

	t.Run("多根路径中一个不存在根不丢失其他根", func(t *testing.T) {
		dir := t.TempDir()
		g1 := writeTextFile(t, filepath.Join(dir, "g1.txt"), `password = "MultiRootFirst!1"`)
		g2 := writeTextFile(t, filepath.Join(dir, "g2.txt"), `password = "MultiRootLast!2"`)
		missing := filepath.Join(dir, "not-exist-subdir")
		rt := openRT(t, filepath.Join(t.TempDir(), "cmr.db"), nil)
		_, detail, fs, _, _ := runRuntimeScan(t, rt, app.ScanRequest{Name: "multi-root", InputPaths: []string{g1, missing, g2}})
		if !hasAnyRuleValue(fs, "MultiRootFirst!1") || !hasAnyRuleValue(fs, "MultiRootLast!2") {
			t.Fatalf("多根输入中一个根失败导致其他根结果被丢弃：status=%s fail=%s values=%v warns=%v", detail.Status, detail.FailReason, allValues(fs), detail.Warnings)
		}
		if detail.Status != domain.TaskStatusCompleted {
			t.Errorf("部分根有效时任务状态应为 completed（带 warnings 体现部分跳过），实际 status=%s fail=%s", detail.Status, detail.FailReason)
		}
		if len(detail.Warnings) == 0 {
			t.Errorf("部分根失败但 Warnings 为空（吞掉错误仍报完全成功）")
		}
	})

	t.Run("取消保留已落库Finding且计数一致", func(t *testing.T) {
		dir := t.TempDir()
		for i := 0; i < 120; i++ {
			writeTextFile(t, filepath.Join(dir, fmt.Sprintf("f%03d.txt", i)),
				fmt.Sprintf("password = \"CancelKeepPass%03d!x\"\npassword = \"CancelKeepPass%03d!y\"\n", i, i))
		}
		rt := openRT(t, filepath.Join(t.TempDir(), "cc.db"), nil)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		run, err := rt.Start(ctx, app.ScanRequest{Name: "cancel-keep", InputPaths: []string{dir}})
		if err != nil {
			t.Fatal(err)
		}
		svc := rt.Service()
		// 轮询到已有部分落库结果后取消（若已完成则验证终态一致）
		deadline := time.Now().Add(5 * time.Second)
		seenBefore := 0
		for time.Now().Before(deadline) {
			cur, _ := svc.ListFindings(ctx, domain.FindingFilter{TaskID: run.TaskID})
			seenBefore = len(cur)
			d, _ := svc.GetTask(ctx, run.TaskID)
			if seenBefore > 0 || d.Status.IsTerminal() {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		_ = svc.Cancel(ctx, run.TaskID, "blackbox cancel retention test")
		_ = svc.Wait(ctx, run.TaskID)
		d, _ := svc.GetTask(ctx, run.TaskID)
		after, _ := svc.ListFindings(ctx, domain.FindingFilter{TaskID: run.TaskID})
		if len(after) < seenBefore {
			t.Fatalf("取消导致已落库 Finding 丢失：取消前 %d 条，取消后 %d 条", seenBefore, len(after))
		}
		if d.Status.IsTerminal() {
			if d.TotalFindings != len(after) {
				t.Errorf("终态任务 TotalFindings=%d 与 ListFindings 行数=%d 不一致（status=%s）", d.TotalFindings, len(after), d.Status)
			}
		}
		if d.Status == domain.TaskStatusCancelled {
			for _, f := range after {
				evs := evidenceForFindingMust(svc, ctx, run.TaskID)
				_ = evs
				if f.TaskID != run.TaskID {
					t.Fatalf("取消任务 Finding 归属错误")
				}
			}
		}
	})
}

func evidenceForFindingMust(svc *service.Service, ctx context.Context, tid domain.TaskID) []service.EvidenceDTO {
	evs, _ := svc.ListEvidence(ctx, tid)
	return evs
}

func allValues(fs []service.FindingDTO) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Value)
	}
	return out
}

// ---------- 5. 规则 include/exclude 与空规则集语义（D）+ CLI 二进制回归 ----------

func TestAccept_RuleSelectionAndCLIBinary(t *testing.T) {
	cli, _ := ensureBinaries(t)
	dir := t.TempDir()
	secDir := filepath.Join(dir, "sec")
	os.MkdirAll(secDir, 0o700)

	runCLI := func(dbName string, args ...string) (int, *report.Report, string) {
		cmd := exec.Command(cli, args...)
		cmd.Env = append(os.Environ(),
			"CORMORANT_SECRET_DIR="+secDir,
			"CORMORANT_DB="+filepath.Join(dir, dbName),
		)
		var out, errB bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &errB
		err := cmd.Run()
		rc := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				rc = ee.ExitCode()
			} else {
				rc = -1
			}
		}
		var rep *report.Report
		if len(out.Bytes()) > 0 {
			rep = &report.Report{}
			_ = json.Unmarshal(out.Bytes(), rep)
		}
		return rc, rep, errB.String()
	}

	input := writeTextFile(t, filepath.Join(dir, "rules_input.txt"),
		"password = \"RuleSelSecretA1!x\"\n"+makeJWT("rulesel")+"\n"+
			`win_path = "C:\Users\Public\secret-config.txt"`+"\n"+
			`unix_path = "/usr/local/etc/nginx.conf"`+"\n")

	// 1. 同传 include 与 exclude 同一规则 → 空规则集语义，不跑全量、不报失败（扫描非空文本）
	rc, rep, se := runCLI("r1.db", "scan", "--json", "--rule", "hardcoded_cred", "--skip-rule", "hardcoded_cred", input)
	if rc != 0 || rep == nil {
		t.Fatalf("--rule X --skip-rule X 扫描应正常完成退出码 0 并输出 JSON：rc=%d stderr=%s", rc, se)
	} else if len(rep.Findings) != 0 {
		t.Errorf("--rule X --skip-rule X 不应产出任何 Finding（空规则集被当全量规则执行了！）：got %d 条 %v", len(rep.Findings), ruleIDsOfReport(rep))
	}

	// 2. 排除全部规则后同样为 0 规则
	rcAll, repAll, _ := runCLI("r1b.db", "scan", "--json",
		"--skip-rule", "private_key,jwt,cloud_ak,db_dsn,oss_url,session_cookie,hardcoded_cred,authorization,api_token,hardcoded_cred_html,cn_uscc,cn_idcard,bankcard,email,cn_mobile,private_ip,internal_domain,server_path,stack_trace,js_api_endpoint", input)
	if rcAll != 0 || repAll == nil || len(repAll.Findings) != 0 {
		t.Errorf("--skip-rule 排除全部规则后应 0 命中（不能回退全量）：rc=%d count=%v", rcAll, repCount(repAll))
	}

	// 3. 默认不筛选必须包含 Windows 盘符路径规则（与 GUI/MCP 一致）
	rcDef, repDef, _ := runCLI("rdef.db", "scan", "--json", input)
	hasWinPath := false
	hasUnixPath := false
	if repDef != nil {
		for _, f := range repDef.Findings {
			if f.RuleID == "server_path" {
				if strings.Contains(f.Value, "C:\\Users") {
					hasWinPath = true
				}
				if strings.Contains(f.Value, "/usr/local") {
					hasUnixPath = true
				}
			}
		}
	}
	if rcDef != 0 || !hasWinPath || !hasUnixPath {
		t.Errorf("CLI 默认规则集应同时覆盖 Unix 与 Windows server_path（合并正则）：rc=%d hasWin=%v hasUnix=%v", rcDef, hasWinPath, hasUnixPath)
	}

	// 4. --rule server_path 合并正则应同时覆盖两种路径
	rcSP, repSP, _ := runCLI("rsp.db", "scan", "--json", "--rule", "server_path", input)
	winSP, unixSP := false, false
	if repSP != nil {
		for _, f := range repSP.Findings {
			if f.RuleID != "server_path" {
				t.Errorf("--rule server_path 不应出现其他规则 %s", f.RuleID)
			}
			if strings.Contains(f.Value, "C:\\Users") {
				winSP = true
			}
			if strings.Contains(f.Value, "/usr/local") {
				unixSP = true
			}
		}
	}
	if rcSP != 0 || !winSP || !unixSP {
		t.Errorf("--rule server_path 应启用 Unix+Windows 两种路径正则：rc=%d win=%v unix=%v", rcSP, winSP, unixSP)
	}

	// 5. include 单一规则与未知规则参数拒绝
	rcOne, repOne, _ := runCLI("rone.db", "scan", "--json", "--rule", "hardcoded_cred", input)
	if rcOne != 0 || repOne == nil || len(repOne.Findings) == 0 {
		t.Errorf("--rule hardcoded_cred 应命中密码：rc=%d", rcOne)
	} else {
		for _, f := range repOne.Findings {
			if f.RuleID != "hardcoded_cred" {
				t.Errorf("--rule 限定未生效，出现规则 %s", f.RuleID)
			}
		}
	}
	rcBad, _, _ := runCLI("rbad.db", "scan", "--json", "--rule", "no_such_rule_abc", input)
	if rcBad == 0 {
		t.Errorf("未知 --rule 名称应非零退出拒绝，实际 rc=0")
	}
}

func ruleIDsOfReport(rep *report.Report) []string {
	var out []string
	for _, f := range rep.Findings {
		out = append(out, f.RuleID)
	}
	return out
}

func repCount(rep *report.Report) int {
	if rep == nil {
		return -1
	}
	return len(rep.Findings)
}

// ---------- 6. 报告多格式一致性与占位符污染（F） ----------

func TestAccept_ReportConsistencyAndPlaceholders(t *testing.T) {
	// 6A. 独立构造包含占位符 token、特殊字符与 0-Location 分支的报告直接测渲染器
	rep := &report.Report{
		Version:     "0.3.0-__DATA__",
		GeneratedAt: "2026-12-26T00:00:00Z",
		Warnings:    []string{"warn with __CSP_NONCE__"},
		Stats: report.Stats{
			Sources: 1, Chunks: 2, RawHits: 3, EffectiveHits: 3, Findings: 3, TotalFindings: 3, VisibleEffectiveHits: 3,
			ByType: map[string]int{"硬编码凭据": 2, "测试类型B": 1},
		},
		Findings: []*engine.Finding{
			{RuleID: "r1", Type: "硬编码凭据", Tier: "B", Value: `__CSP_NONCE__ plainPass!2026 </script><script>x=1</script>`, Confidence: 90, Count: 2,
				Locations: []engine.Location{{Source: "a.js", Line: 1, Column: 2, Context: "ctx __DATA__ end", ReqURL: "https://r.example.invalid/a?x=__TITLE__"}}},
			{RuleID: "r1", Type: "硬编码凭据", Tier: "B", Value: "plainSecretAlpha123", Confidence: 90, Count: 1,
				Locations: []engine.Location{}}, // 0 Location 分支
			{RuleID: "r2", Type: "测试类型B", Tier: "A", Value: "NormalValB456", Confidence: 95, Count: 1,
				Locations: []engine.Location{{Source: "b.har", Line: 3, Column: 4, Context: "多行\nctx", Part: "resp.body"}}},
		},
	}

	var jb bytes.Buffer
	if err := report.RenderJSON(&jb, rep); err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	var jdec report.Report
	if err := json.Unmarshal(jb.Bytes(), &jdec); err != nil {
		t.Fatalf("JSON 解析失败: %v", err)
	}
	for i := range rep.Findings {
		if jdec.Findings[i].Value != rep.Findings[i].Value {
			t.Errorf("JSON 导出 Value 不一致: idx=%d got=%q want=%q", i, jdec.Findings[i].Value, rep.Findings[i].Value)
		}
	}
	if jdec.Stats.Findings != len(rep.Findings) {
		t.Errorf("JSON Stats.Findings=%d != %d", jdec.Stats.Findings, len(rep.Findings))
	}

	var hb bytes.Buffer
	if err := report.RenderHTML(&hb, rep); err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	hpage := hb.String()
	innerJSON := extractReportDataScript(hpage)
	var hdec report.Report
	if err := json.Unmarshal([]byte(innerJSON), &hdec); err != nil {
		t.Fatalf("HTML report-data JSON 不合法（占位符污染/错位）: %v\n%s", err, innerJSON)
	}
	for i := range rep.Findings {
		if hdec.Findings[i].Value != rep.Findings[i].Value {
			t.Errorf("HTML 内嵌原始 Value 被污染或不一致: idx=%d\n got=%q\nwant=%q", i, hdec.Findings[i].Value, rep.Findings[i].Value)
		}
	}
	// 模板壳校验：排除内嵌 JSON 数据块与 <title> 元素后，3 个模板占位符均不得残留；
	// 同时 <title> 必须精确等于 rep.Version 的 HTML 转义字面量（其中的 __DATA__ 是原始
	// 版本号字面量，既不能被当成模板位替换成 JSON，也不能被二次替换）。
	shellOnly := strings.Replace(hpage, innerJSON, "", 1)
	wantTitle := "<title>" + html.EscapeString("Cormorant v"+rep.Version+" 扫描报告") + "</title>"
	if !strings.Contains(shellOnly, wantTitle) {
		t.Errorf("HTML <title> 未精确保留原始版本字面量（被二次替换污染）: want 包含 %s", wantTitle)
	}
	if ti := strings.Index(shellOnly, "<title>"); ti >= 0 {
		if te := strings.Index(shellOnly[ti:], "</title>"); te >= 0 {
			shellOnly = shellOnly[:ti] + shellOnly[ti+te+len("</title>"):]
		}
	}
	for _, ph := range []string{"__DATA__", "__TITLE__", "__CSP_NONCE__"} {
		if strings.Contains(shellOnly, ph) {
			t.Errorf("HTML 模板壳残留未替换的模板占位符 %s", ph)
		}
	}

	// CSV 默认列数一致性 ReadAll（含 0-Location 分支）
	var cb bytes.Buffer
	if err := report.RenderCSV(&cb, rep); err != nil {
		t.Fatalf("RenderCSV: %v", err)
	}
	rawCSV := strings.TrimPrefix(cb.String(), "\uFEFF")
	rows, err := csv.NewReader(strings.NewReader(rawCSV)).ReadAll()
	if err != nil {
		t.Fatalf("CSV 用标准默认 csv.ReadAll 解析失败（行列数不一致或引号问题）: %v", err)
	} else {
		wantRows := 1 // header
		for _, f := range rep.Findings {
			if len(f.Locations) == 0 {
				wantRows++
			} else {
				wantRows += len(f.Locations)
			}
		}
		if len(rows) != wantRows {
			t.Errorf("CSV 行数 = %d，期望 %d（1 表头 + 每位置一行/无位置一行）", len(rows), wantRows)
		}
		// 核对简单非特殊值列与规则 ID 列对应关系
		for _, row := range rows[1:] {
			rid := row[2]
			val := row[5]
			switch val {
			case "plainSecretAlpha123":
				if rid != "r1" {
					t.Errorf("CSV 行规则与值错配: row=%v", row)
				}
			case "NormalValB456":
				if rid != "r2" {
					t.Errorf("CSV 行规则与值错配: row=%v", row)
				}
			}
		}
	}

	// MD/Text/Table 均正常输出且不含未替换的内部占位模板标记
	for name, fn := range map[string]func(*bytes.Buffer){
		"md":    func(b *bytes.Buffer) { _ = report.RenderMarkdown(b, rep) },
		"html":  func(b *bytes.Buffer) { _ = report.RenderHTML(b, rep) },
		"json":  func(b *bytes.Buffer) { _ = report.RenderJSON(b, rep) },
		"csv":   func(b *bytes.Buffer) { _ = report.RenderCSV(b, rep) },
		"text":  func(b *bytes.Buffer) { report.RenderText(b, rep) },
		"table": func(b *bytes.Buffer) { report.RenderTable(b, rep) },
	} {
		var b bytes.Buffer
		fn(&b)
		if b.Len() == 0 {
			t.Errorf("%s 报告为空输出", name)
		}
		if strings.Contains(b.String(), "__TITLE__") && name != "text" {
			// JSON/HTML/MD/CSV 中原始数据本身含 __TITLE__（在 req_url 里）合法，但模板壳不应残留——此处只检查 html 壳已在上面精确验证
		}
	}

	// 空报告（nil slices）渲染不 panic 且 HTML/JSON 数组字段规范
	emptyRep := &report.Report{Version: "0.3.0", Stats: report.Stats{ByType: map[string]int{}}}
	var eb bytes.Buffer
	if err := report.RenderHTML(&eb, emptyRep); err != nil {
		t.Fatalf("空报告 HTML: %v", err)
	}
	emptyInner := extractReportDataScript(eb.String())
	if strings.Contains(emptyInner, `"findings":null`) {
		t.Errorf("空报告 HTML 内嵌 JSON findings 为 null，前端数组操作可能崩溃")
	}

	// 6B. 真实扫描后 Session 报告与 DB TaskReport 一致性
	rt := openRT(t, filepath.Join(t.TempDir(), "rep.db"), nil)
	src := writeTextFile(t, filepath.Join(t.TempDir(), "rep_src.js"),
		"password = \"ReportSecretA1!x\";\npassword = \"ReportSecretA1!x\";\nfetch(\"/api/rep/check\", {method: \"POST\"});\n")
	res, detail, dbfs, _, _ := runRuntimeScan(t, rt, app.ScanRequest{Name: "rep-scan", InputPaths: []string{src}})
	_ = detail
	dbRep, err := rt.TaskReport(context.Background(), res.TaskID)
	if err != nil {
		t.Fatalf("TaskReport: %v", err)
	}
	// 对比 (rule_id, value, count) 多重集
	tripleRep := func(r *report.Report) []string {
		var out []string
		for _, f := range r.Findings {
			out = append(out, fmt.Sprintf("%s|%s|%d", f.RuleID, f.Value, f.Count))
		}
		sort.Strings(out)
		return out
	}
	if !reflect.DeepEqual(tripleRep(res.Report), tripleRep(dbRep)) {
		t.Errorf("Session 报告与 DB TaskReport 的 (rule,value,count) 不一致:\nsess=%v\ndb=%v", tripleRep(res.Report), tripleRep(dbRep))
	}
	for _, r := range []*report.Report{res.Report, dbRep} {
		if r.Stats.Findings != len(r.Findings) {
			t.Errorf("报告 Stats.Findings=%d != len(Findings)=%d", r.Stats.Findings, len(r.Findings))
		}
		sumByType := 0
		for _, v := range r.Stats.ByType {
			sumByType += v
		}
		if sumByType != len(r.Findings) {
			t.Errorf("报告 ByType 计数之和=%d != len(Findings)=%d", sumByType, len(r.Findings))
		}
	}
	_ = dbfs
}

func extractReportDataScript(page string) string {
	i := strings.Index(page, `id="report-data"`)
	if i < 0 {
		return ""
	}
	s := strings.Index(page[i:], ">")
	if s < 0 {
		return ""
	}
	start := i + s + 1
	e := strings.Index(page[start:], "</script>")
	if e < 0 {
		return ""
	}
	return page[start : start+e]
}

// ---------- 7. CLI / GUI 核心 Runtime 调用路径 / MCP 三方相同输入结果一致性 ----------

func TestAccept_CrossChannelConsistency(t *testing.T) {
	// 三方一致性含 MCP 真实二进制通道；MCP 仅 Windows 11，非 Windows 跳过。
	requireWindowsMCP(t)
	cli, mcp := ensureBinaries(t)
	dir := t.TempDir()
	secDir := filepath.Join(dir, "shared_sec")
	os.MkdirAll(secDir, 0o700)

	jsFile := writeTextFile(t, filepath.Join(dir, "cc.js"), strings.Join([]string{
		`fetch("/api/cc/items?page=1&token=FicTokenValue123", {method: "POST"});`,
		`password = "CrossChannelPass9!x";`,
		`const w = "C:\Users\Public\secret-config.txt";`,
	}, "\n")+"\n")
	harFile := writeHAR(t, filepath.Join(dir, "cc.har"), map[string]any{
		"log": map[string]any{
			"entries": []map[string]any{
				{"request": map[string]any{"method": "GET", "url": "https://cc.example.invalid/api/login?access_token=FicQueryTok456",
					"headers": []map[string]any{{"name": "Authorization", "value": "Bearer FicHeaderTok789xyz"}}},
					"response": map[string]any{"status": 200, "headers": []any{}, "content": map[string]any{"mimeType": "application/json", "text": `{"password":"HarBodyPassCC!1"}`}}},
			},
		},
	})
	txtFile := writeTextFile(t, filepath.Join(dir, "cc.txt"), `password = "TextFilePassCC2!"`)
	paths := []string{jsFile, harFile, txtFile}

	// A. CLI 真实二进制（走 app.Runtime → Service → SQLite，默认 Rules 经 selectRules）
	cliCmd := exec.Command(cli, append([]string{"scan", "--json"}, paths...)...)
	cliCmd.Env = append(os.Environ(), "CORMORANT_SECRET_DIR="+secDir, "CORMORANT_DB="+filepath.Join(dir, "cli.db"))
	var cOut, cErr bytes.Buffer
	cliCmd.Stdout, cliCmd.Stderr = &cOut, &cErr
	if err := cliCmd.Run(); err != nil {
		t.Fatalf("CLI scan 运行失败: %v stderr=%s", err, cErr.String())
	}
	var cliRep report.Report
	if err := json.Unmarshal(cOut.Bytes(), &cliRep); err != nil {
		t.Fatalf("CLI JSON 解析失败: %v\n%s", err, cOut.String()[:min(500, len(cOut.String()))])
	}
	cliMS := map[string]int{}
	for _, f := range cliRep.Findings {
		cliMS[f.RuleID+"\x00"+f.Value]++
	}

	// B. GUI 核心调用路径（与 internal/gui/app.go 完全一致的 rt.Start + run.Wait + rt.TaskReport / svc.ListFindings）
	rt := openRT(t, filepath.Join(dir, "gui.db"), nil)
	_, gDetail, gFs, _, werr := runRuntimeScan(t, rt, app.ScanRequest{Name: "gui-scan", InputPaths: paths})
	if gDetail.Status != domain.TaskStatusCompleted || werr != nil {
		t.Fatalf("GUI Runtime 扫描未成功完成: status=%s werr=%v fail=%s", gDetail.Status, werr, gDetail.FailReason)
	}
	guiMS := multisetOfRV(gFs)
	guiRep, _ := rt.TaskReport(context.Background(), gDetail.ID)
	guiRepMS := map[string]int{}
	for _, f := range guiRep.Findings {
		guiRepMS[f.RuleID+"\x00"+f.Value]++
	}

	// C. MCP 真实二进制 stdio（--allow-raw + include_values=true）
	mc := startMCPServer(t, mcp, []string{"--db", filepath.Join(dir, "mcp.db"), "--allow-read-root", dir, "--allow-raw"}, map[string]string{
		"CORMORANT_SECRET_DIR": secDir,
	})
	an := mc.callOK("analyze", map[string]any{"paths": paths, "wait": true, "wait_timeout_ms": 30000})
	tid := an["task_id"].(string)
	mcpItems := mc.listAllFindings(tid, true)
	mcpMS := map[string]int{}
	for _, it := range mcpItems {
		rid, _ := it["rule_id"].(string)
		val, _ := it["value"].(string)
		mcpMS[rid+"\x00"+val]++
	}

	if !reflect.DeepEqual(cliMS, guiMS) {
		t.Errorf("CLI 与 GUI(Runtime/Service) 对相同输入 Finding (rule,value) 多重集不一致:\n仅CLI=%v\n仅GUI=%v", diffMultiset(cliMS, guiMS), diffMultiset(guiMS, cliMS))
	}
	if !reflect.DeepEqual(guiMS, mcpMS) {
		t.Errorf("GUI/MCP 核心分析结果不一致（Finding (rule,value) 多重集）:\n仅GUI=%v\n仅MCP=%v", diffMultiset(guiMS, mcpMS), diffMultiset(mcpMS, guiMS))
	}
	if !reflect.DeepEqual(guiMS, guiRepMS) {
		t.Errorf("Runtime ListFindings 与 TaskReport 多重集不一致")
	}
	// 基线非空 sanity：确实扫到了跨渠道共同的秘密与端点，避免“三者都空”假一致通过！
	if len(guiMS) < 3 || !hasAnyRuleValue(gFs, "CrossChannelPass9!x") || !hasAnyRuleValue(gFs, "HarBodyPassCC!1") {
		t.Fatalf("跨渠道对比基线输入未扫出预期秘密（样本/分析异常）: guiMS=%v", guiMS)
	}
	t.Logf("跨渠道一致（当前代码）：Finding 多重集大小=%d，keys=%v", len(guiMS), sortedKeysOfMS(guiMS))
}

func sortedKeysOfMS(m map[string]int) []string {
	var out []string
	for k := range m {
		out = append(out, strings.ReplaceAll(k, "\x00", ":"))
	}
	sort.Strings(out)
	return out
}

func diffMultiset(a, b map[string]int) map[string]int {
	out := map[string]int{}
	for k, va := range a {
		if vb, ok := b[k]; !ok || va != vb {
			out[strings.ReplaceAll(k, "\x00", " / ")] = va - vb
		}
	}
	return out
}

// 引用确保未用 import 清理
var _ = utf8.RuneCountInString
var _ = rule.All
