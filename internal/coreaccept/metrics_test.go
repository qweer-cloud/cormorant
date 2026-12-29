package coreaccept_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"cormorant/internal/app"
	"cormorant/internal/domain"
	"cormorant/internal/service"
)

type expItem struct {
	RuleID string
	Value  string
}

type metricCase struct {
	Name          string
	InputKind     string // js / har / text
	GroupLabel    string // 用于按规则组细分统计的标签
	FileExt       string // .js / .har / .txt
	Content       string
	TrackedRules  map[string]bool // 纳入 TP/FP/FN 统计的规则集合（其他规则不计入以免跨规则干扰）
	OnlyJSApiKind bool            // js_api_endpoint 仅统计 source_kind=="api_endpoint"（调用上下文）
	Expected      []expItem       // 手写独立预期（同一 rule_id+value 唯一）
	// AllowedLowConfPlaceholders 显式声明“若出现，只允许以 Placeholder=true 且 Confidence<70
	// 的低置信占位提示形式出现”的值（如 changeme）；出现其他形态即计 FP，未列出的任何额外值仍计 FP。
	AllowedLowConfPlaceholders []expItem
	ExpectedStatus             string // 预期任务状态（默认 completed；用于全坏输入等特定用例）
}

type metricBucket struct {
	Cases                  int `json:"cases"`
	ExpectedTotal          int `json:"expected_total"`
	TP                     int `json:"tp"`
	FP                     int `json:"fp"`
	FN                     int `json:"fn_total"`
	Truncation             int `json:"truncation_subset_of_fn"`
	FPure                  int `json:"fn_pure_excl_truncation"`
	DuplicateExtra         int `json:"unexpected_duplicate_extra"`
	InputFailures          int `json:"unexpected_input_task_failures"`
	LostResults            int `json:"unexpected_report_lost_findings"`
	LowConfPlaceholderHits int `json:"low_conf_placeholder_hints_not_counted_as_tp_or_fp"`
}

func mergeBucket(dst *metricBucket, src metricBucket) {
	dst.Cases += src.Cases
	dst.ExpectedTotal += src.ExpectedTotal
	dst.TP += src.TP
	dst.FP += src.FP
	dst.FN += src.FN
	dst.Truncation += src.Truncation
	dst.FPure += src.FPure
	dst.DuplicateExtra += src.DuplicateExtra
	dst.InputFailures += src.InputFailures
	dst.LostResults += src.LostResults
	dst.LowConfPlaceholderHits += src.LowConfPlaceholderHits
}

func TestAccept_AccuracyMetricsByRuleAndInputType(t *testing.T) {
	goodCard := makeValidBankCard("622202123456789")
	badCard := goodCard[:len(goodCard)-1] + func() string {
		if goodCard[len(goodCard)-1] == '0' {
			return "1"
		}
		return "0"
	}()
	goodID := makeValidIDCard("11010519910203456")
	jwt1 := makeJWT("metric-jwt-1")
	jwt2 := makeJWT("metric-jwt-2")
	ghp := "ghp_A1b2C3d4E5A1b2C3d4E5A1b2C3d4E5F6g7H8i9J0"
	ghp2 := "ghp_Z9y8X7w6V5u4T3s2R1q9P8o7N6m5L4k3J2h1G0"
	dsn1 := "mysql://root:DsnPass99!x@10.20.30.40:3306/appdb"

	cases := []metricCase{
		// ---- hardcoded_cred 键名与截断（按 js / text / har 输入类型分别建样本） ----
		{
			Name: "cred_camel8_js", InputKind: "js", GroupLabel: "hardcoded_cred", FileExt: ".js",
			TrackedRules: map[string]bool{"hardcoded_cred": true},
			Content: `apiKey = "CredK001AbcdEfgh"` + "\n" +
				`apiSecret = "CredK002AbcdEfgh"` + "\n" +
				`accessToken = "CredK003AbcdEfgh"` + "\n" +
				`refreshToken = "CredK004AbcdEfgh"` + "\n" +
				`clientSecret = "CredK005AbcdEfgh"` + "\n" +
				`dbPassword = "CredK006AbcdEfgh"` + "\n" +
				`privateKey = "CredK007AbcdEfgh"` + "\n" +
				`authorizationToken = "CredK008AbcdEfgh"`,
			Expected: []expItem{
				{"hardcoded_cred", "CredK001AbcdEfgh"}, {"hardcoded_cred", "CredK002AbcdEfgh"},
				{"hardcoded_cred", "CredK003AbcdEfgh"}, {"hardcoded_cred", "CredK004AbcdEfgh"},
				{"hardcoded_cred", "CredK005AbcdEfgh"}, {"hardcoded_cred", "CredK006AbcdEfgh"},
				{"hardcoded_cred", "CredK007AbcdEfgh"}, {"hardcoded_cred", "CredK008AbcdEfgh"},
			},
		},
		{
			Name: "cred_separators_and_case_text", InputKind: "text", GroupLabel: "hardcoded_cred", FileExt: ".txt",
			TrackedRules: map[string]bool{"hardcoded_cred": true},
			Content: `api_key = "CredSep001AbcdEf"` + "\n" +
				`access_token = "CredSep002AbcdEf"` + "\n" +
				`api-key = "CredSep003AbcdEf"` + "\n" +
				`API_KEY = "CredSep004AbcdEf"` + "\n" +
				`ApiSecret = "CredSep005AbcdEf"` + "\n" +
				`secret_key = "CredSep006AbcdEf"`,
			Expected: []expItem{
				{"hardcoded_cred", "CredSep001AbcdEf"}, {"hardcoded_cred", "CredSep002AbcdEf"},
				{"hardcoded_cred", "CredSep003AbcdEf"}, {"hardcoded_cred", "CredSep004AbcdEf"},
				{"hardcoded_cred", "CredSep005AbcdEf"}, {"hardcoded_cred", "CredSep006AbcdEf"},
			},
		},
		{
			Name: "cred_special_chars_full_value", InputKind: "text", GroupLabel: "hardcoded_cred", FileExt: ".txt",
			TrackedRules: map[string]bool{"hardcoded_cred": true},
			Content:      `password = "Fic!Special#Pass$99&More*x"` + "\n" + `token = "AbCd1234!token$With#Chars"`,
			Expected: []expItem{
				{"hardcoded_cred", "Fic!Special#Pass$99&More*x"},
				{"hardcoded_cred", "AbCd1234!token$With#Chars"},
			},
		},
		{
			Name: "cred_cookie_handoff_special", InputKind: "text", GroupLabel: "session_cookie", FileExt: ".txt",
			TrackedRules: map[string]bool{"session_cookie": true},
			Content:      `Cookie: PHPSESSID="FicSessAbc123xyz789"; theme=dark`,
			Expected:     []expItem{{"session_cookie", "FicSessAbc123xyz789"}},
		},
		{
			Name: "cred_negatives_keys", InputKind: "text", GroupLabel: "hardcoded_cred_neg", FileExt: ".txt",
			TrackedRules: map[string]bool{"hardcoded_cred": true},
			Content: `monkey = "NoSecretVal001Abc"` + "\n" +
				`keyboard = "NoSecretVal002Abc"` + "\n" +
				`tokenType = "Bearer"` + "\n" +
				`keyLength = "2048"` + "\n" +
				`passwordLength = "32"`,
			Expected: nil, // 键名负例：任何置信度、任何标记下都必须 0 条 hardcoded_cred Finding
		},
		{
			Name: "cred_template_placeholders", InputKind: "text", GroupLabel: "hardcoded_cred_placeholder", FileExt: ".txt",
			TrackedRules: map[string]bool{"hardcoded_cred": true},
			Content: `password = "changeme"` + "\n" +
				`secret = "<your-secret>"` + "\n" +
				`token: "${TOKEN}"`,
			Expected: nil,
			AllowedLowConfPlaceholders: []expItem{
				{"hardcoded_cred", "changeme"},
			}, // <your-secret> 与 ${TOKEN} 必须 0 命中（计入 FP）；changeme 仅允许显式低置信占位提示
		},
		// ---- DSN / JWT / Token / 结构规则 ----
		{
			Name: "dsn_complete_extraction", InputKind: "text", GroupLabel: "db_dsn", FileExt: ".txt",
			TrackedRules: map[string]bool{"db_dsn": true},
			Content:      `DB_URL = "` + dsn1 + `"`,
			Expected:     []expItem{{"db_dsn", dsn1}},
		},
		{
			Name: "jwt_in_js_and_negative", InputKind: "js", GroupLabel: "jwt", FileExt: ".js",
			TrackedRules: map[string]bool{"jwt": true},
			Content:      `const t = "` + jwt1 + `";` + "\n" + `const bad = "eyJhbGciOiJIUzI1NiJ9.invalid";`,
			Expected:     []expItem{{"jwt", jwt1}},
		},
		{
			Name: "api_token_prefix_pos_neg", InputKind: "text", GroupLabel: "api_token", FileExt: ".txt",
			TrackedRules: map[string]bool{"api_token": true},
			Content:      "token1 = " + ghp + "\n" + "token2 = " + ghp2 + "\n" + "not_token = ghp_short",
			Expected:     []expItem{{"api_token", ghp}, {"api_token", ghp2}},
		},
		{
			Name: "struct_rules_card_id_mobile", InputKind: "text", GroupLabel: "struct_id", FileExt: ".txt",
			TrackedRules: map[string]bool{"bankcard": true, "cn_idcard": true, "cn_mobile": true},
			Content:      strings.Join([]string{goodCard, badCard, goodID, "13812345678", "12812345678", "订单号 202312150001234567890"}, "\n"),
			Expected: []expItem{
				{"bankcard", goodCard}, {"cn_idcard", goodID}, {"cn_mobile", "13812345678"},
			},
		},
		// ---- JS 请求识别矩阵（仅统计 api_endpoint 调用类；裸字符串引用属独立分类另测） ----
		{
			Name: "js_calls_matrix", InputKind: "js", GroupLabel: "js_api_endpoint", FileExt: ".js",
			TrackedRules: map[string]bool{"js_api_endpoint": true}, OnlyJSApiKind: true,
			Content: strings.Join([]string{
				`fetch("/api/m/fetch1");`,
				`fetch("/api/m/post", {method: "POST"});`,
				`var x = new XMLHttpRequest(); x.open("GET", "/api/m/xhr");`,
				`axios.get("/api/m/ag");`,
				`axios.post("/api/m/ap");`,
				`axios({url: "/api/m/axcfg", method: "DELETE"});`,
				`const c = axios.create({baseURL: "/mb"}); c.get("/v2");`,
				`$.ajax({url: "/api/m/jq", type: "PUT"});`,
				`$.get("/api/m/jget");`,
				`request({url: "/api/m/req", method: "PATCH"});`,
				`const P = "/api/m"; fetch(P + "/concat");`,
				"const Q = \"/api/m/t\"; fetch(`${Q}/sub`);",
			}, "\n"),
			Expected: []expItem{
				{"js_api_endpoint", "/api/m/fetch1"}, {"js_api_endpoint", "/api/m/post"},
				{"js_api_endpoint", "/api/m/xhr"}, {"js_api_endpoint", "/api/m/ag"},
				{"js_api_endpoint", "/api/m/ap"}, {"js_api_endpoint", "/api/m/axcfg"},
				{"js_api_endpoint", "/mb/v2"}, {"js_api_endpoint", "/api/m/jq"},
				{"js_api_endpoint", "/api/m/jget"}, {"js_api_endpoint", "/api/m/req"},
				{"js_api_endpoint", "/api/m/concat"}, {"js_api_endpoint", "/api/m/t/sub"},
			},
		},
		{
			Name: "js_negative_strings", InputKind: "js", GroupLabel: "js_api_neg", FileExt: ".js",
			TrackedRules: map[string]bool{"js_api_endpoint": true}, OnlyJSApiKind: true,
			Content: strings.Join([]string{
				`var r = ["/login", "/dashboard"];`,
				`fetch("/static/app.js");`,
				`const s = "hello world";`,
				`window.open("/login");`,
			}, "\n"),
			Expected: nil,
		},
		// ---- HAR 字段参与扫描（jwt 自包含标记） ----
		{
			Name: "har_fields_jwt_markers", InputKind: "har", GroupLabel: "har_fields", FileExt: ".har",
			TrackedRules: map[string]bool{"jwt": true},
			Content: mustHARString(t, map[string]any{
				"log": map[string]any{
					"entries": []map[string]any{
						{"request": map[string]any{"method": "GET", "url": "https://hm.invalid/1", "cookies": []map[string]any{{"name": "c", "value": jwt1}}, "headers": []map[string]any{{"name": "Authorization", "value": "Custom " + jwt2}}},
							"response": map[string]any{"status": 200, "headers": []any{}, "content": map[string]any{"text": "ok"}}},
						{"request": map[string]any{"method": "GET", "url": "https://hm.invalid/2", "headers": []any{}, "queryString": []map[string]any{{"name": "t", "value": makeJWT("hm-qs")}}},
							"response": map[string]any{"status": 200, "headers": []any{}, "cookies": []map[string]any{{"name": "sc", "value": makeJWT("hm-rc")}}}},
					},
				},
			}),
			Expected: []expItem{
				{"jwt", jwt1}, {"jwt", jwt2},
				{"jwt", makeJWT("hm-qs")}, {"jwt", makeJWT("hm-rc")},
			},
		},
		// ---- 坏 entry 隔离与有效预期 ----
		{
			Name: "har_bad_entry_isolation", InputKind: "har", GroupLabel: "har_isolation", FileExt: ".har",
			TrackedRules: map[string]bool{"jwt": true},
			Content: `{"log":{"entries":[` +
				`{"request":{"method":"GET","url":"https://ok.invalid/1"},"response":{"status":200,"content":{"text":"` + jwt1 + `"}}},` +
				`{"request":{"method":"GET","url":"https://bad.invalid/2"},"response":{"status":200,"headers":[{"name":"Content-Encoding","value":"gzip,gzip"}],"content":{"text":"broken"}}},` +
				`{"request":{"method":"GET","url":"https://ok.invalid/3"},"response":{"status":200,"content":{"text":"` + jwt2 + `"}}}` +
				`]}}`,
			Expected: []expItem{{"jwt", jwt1}, {"jwt", jwt2}},
		},
	}

	rt := openRT(t, filepath.Join(t.TempDir(), "metrics.db"), nil)
	byRule := map[string]*metricBucket{}
	byInput := map[string]*metricBucket{}
	overall := metricBucket{}
	var failureNotes []string

	for i, mc := range cases {
		ext := mc.FileExt
		p := writeTextFile(t, filepath.Join(t.TempDir(), fmt.Sprintf("case_%02d%s", i, ext)), mc.Content)
		run, err := rt.Start(t.Context(), app.ScanRequest{Name: "m-" + mc.Name, InputPaths: []string{p}})
		if err != nil {
			t.Fatalf("Start(%s): %v", mc.Name, err)
		}
		_ = run.Wait(t.Context())
		svc := rt.Service()
		d, gerr := svc.GetTask(t.Context(), run.TaskID)
		if gerr != nil {
			t.Fatal(gerr)
		}
		fs, _ := svc.ListFindings(t.Context(), domain.FindingFilter{TaskID: run.TaskID})
		rep, repErr := rt.TaskReport(t.Context(), run.TaskID)

		wantStatus := mc.ExpectedStatus
		if wantStatus == "" {
			wantStatus = string(domain.TaskStatusCompleted)
		}

		b := metricBucket{Cases: 1, ExpectedTotal: len(mc.Expected)}
		expKey := func(ruleID, val string) string { return ruleID + "\x00" + val }
		wantVals := map[string]bool{}
		gotMatched := map[string]bool{}
		// 统计 tracked 范围内实际候选（按 OnlyJSApiKind 过滤）
		var cand []service.FindingDTO
		for _, f := range fs {
			if !mc.TrackedRules[f.RuleID] {
				continue
			}
			if mc.OnlyJSApiKind && f.RuleID == "js_api_endpoint" && f.Meta["source_kind"] != "api_endpoint" {
				continue
			}
			cand = append(cand, f)
		}
		for _, e := range mc.Expected {
			wantVals[expKey(e.RuleID, e.Value)] = true
			hit := false
			for _, f := range cand {
				if f.RuleID == e.RuleID && f.Value == e.Value {
					hit = true
					gotMatched[expKey(e.RuleID, e.Value)] = true
					break
				}
			}
			if hit {
				b.TP++
			} else {
				b.FN++
				// 截断检测：存在同规则 value 是期望值的非平凡真子串（长度 >=4 且至少短 20%）
				for _, f := range cand {
					if f.RuleID == e.RuleID && len(f.Value) >= 4 && len(f.Value) < len(e.Value) && strings.Contains(e.Value, f.Value) {
						b.Truncation++
						break
					}
				}
			}
		}
		b.FPure = b.FN - b.Truncation

		// FP：tracked 范围内出现不在预期集合中的 (rule_id, value)；同一 (rule,value) 超 1 条 Finding 或多余位置记重复
		wantLowPH := map[string]bool{}
		for _, e := range mc.AllowedLowConfPlaceholders {
			wantLowPH[expKey(e.RuleID, e.Value)] = true
		}
		seenFindingKey := map[string]int{}
		for _, f := range cand {
			k := expKey(f.RuleID, f.Value)
			seenFindingKey[k]++
			if !wantVals[k] {
				if wantLowPH[k] && f.Placeholder && f.MatchConfidence < 70 && f.Meta["placeholder"] == "1" {
					b.LowConfPlaceholderHits++
				} else {
					b.FP++
				}
			}
			if seenFindingKey[k] > 1 {
				b.DuplicateExtra++
			}
			// 位置级重复核查：同一 Finding 内完全相同的 (line, column, input_id) 多次出现
			evs := evidenceForFindingMust(svc, t.Context(), run.TaskID)
			posSeen := map[string]bool{}
			for _, ev := range evs {
				if ev.FindingID != f.ID {
					continue
				}
				pk := fmt.Sprintf("%d:%d:%s", ev.Line, ev.Column, ev.InputID)
				if posSeen[pk] {
					b.DuplicateExtra++
				}
				posSeen[pk] = true
			}
		}

		if string(d.Status) != wantStatus {
			if mc.Expected == nil && string(d.Status) == "failed" {
				// 全负例文本本身非空输入仍应正常完成扫描（0 命中是结果不是输入失败）
			}
			if wantStatus == "completed" {
				b.InputFailures++
			}
		}
		if repErr == nil && rep != nil {
			if len(rep.Findings) != len(fs) {
				b.LostResults += len(fs) - len(rep.Findings)
			}
			if d.Status.IsTerminal() && d.TotalFindings != len(fs) {
				// TotalFindings 字段与持久化行数一致性记入 LostResults（仅当 TotalFindings 偏小丢计数时）
				if d.TotalFindings < len(fs) {
					b.LostResults++
				}
			}
		}

		mergeBucket(&overall, b)
		if byRule[mc.GroupLabel] == nil {
			byRule[mc.GroupLabel] = &metricBucket{}
		}
		mergeBucket(byRule[mc.GroupLabel], b)
		if byInput[mc.InputKind] == nil {
			byInput[mc.InputKind] = &metricBucket{}
		}
		mergeBucket(byInput[mc.InputKind], b)

		if b.FP > 0 || b.FN > 0 || b.Truncation > 0 || b.InputFailures > 0 || b.LostResults > 0 {
			failureNotes = append(failureNotes, fmt.Sprintf("%s: TP=%d FP=%d FN=%d(截断%d) 输入失败=%d 丢失=%d", mc.Name, b.TP, b.FP, b.FN, b.Truncation, b.InputFailures, b.LostResults))
		}
	}

	tag := os.Getenv("CORMORANT_METRICS_TAG")
	if tag == "" {
		tag = "run"
	}
	outPath := filepath.Join(os.TempDir(), "core_blackbox_metrics_"+tag+".json")
	payload := map[string]any{
		"definitions":     "TP: 预期(rule_id,value)精确出现；FP: tracked 范围内不在手写预期集合（且非显式声明的低置信占位提示形态）的额外 value 条数；FN: 未精确命中预期项数；Truncation: FN 中实际出现了其真子串片段的数量；DuplicateExtra: 同 (rule,value) 多 Finding 行或重复位置行数；InputFailures: 预期 completed 的样本实际 status 非 completed；LostResults: TaskReport 比 DB ListFindings 少的条数等；LowConfPlaceholderHits 单列展示，不计入 TP 或 FP。",
		"overall":         overall,
		"by_rule":         byRule,
		"by_input":        byInput,
		"cases_with_gaps": failureNotes,
	}
	jb, _ := json.MarshalIndent(payload, "", "  ")
	_ = os.WriteFile(outPath, jb, 0o600)
	t.Logf("metrics written to %s overall=%+v", outPath, overall)
	t.Logf("by_rule keys=%v", sortedBucketKeys(byRule))
	for _, note := range failureNotes {
		t.Logf("GAP: %s", note)
	}

	// 严格验收门槛：无漏报、无误报、无截断、无重复膨胀、无输入失败与结果丢失
	if overall.FP != 0 || overall.FN != 0 || overall.Truncation != 0 || overall.DuplicateExtra != 0 ||
		overall.InputFailures != 0 || overall.LostResults != 0 || overall.TP != overall.ExpectedTotal {
		t.Errorf("黑盒准确性指标未达核心验收标准: %+v；差异用例: %v", overall, failureNotes)
	}
}

func sortedBucketKeys(m map[string]*metricBucket) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func mustHARString(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestAccept_CapabilityBoundaries 明确区分产品静态分析能力边界（不计入缺陷 FN）：
// 动态运行时才能确定的 URL、atob/eval 动态解码执行后的调用、加密内容。
func TestAccept_CapabilityBoundaries(t *testing.T) {
	rt := openRT(t, filepath.Join(t.TempDir(), "bnd.db"), nil)
	// 动态运行时才能确定的值：用服务器返回的配置变量拼 base
	js := "function load(u) { return fetch(u); }\n" +
		`const runtimeHost = getRemoteConfig().host;` + "\n" +
		`load(runtimeHost + "/path");` + "\n" +
		`eval(atob("ZmV0Y2goJy9hcGkvZGlzeS1vbmx5Jyk="));` + "\n"
	p := writeTextFile(t, filepath.Join(t.TempDir(), "bnd.js"), js)
	_, detail, fs, _, _ := runRuntimeScan(t, rt, app.ScanRequest{Name: "boundary", InputPaths: []string{p}})
	if detail.Status != domain.TaskStatusCompleted {
		t.Fatalf("能力边界样本任务应正常完成: status=%s", detail.Status)
	}
	// 边界断言：不能伪造运行时才能确定的 host，也不能执行 eval/atob 产出伪装的工具 Finding
	for _, f := range fs {
		if strings.Contains(f.Value, "dys-only") && f.RuleID == "js_api_endpoint" && f.Meta["source_kind"] == "api_endpoint" {
			t.Errorf("引擎不应通过执行 eval/atob 伪造 API 调用提取")
		}
	}
}
