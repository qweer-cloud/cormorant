package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/service"
)

func buildWorkflowHAR(t *testing.T, root string) string {
	t.Helper()
	dir := filepath.Join(root, "demo")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	har := map[string]any{
		"log": map[string]any{
			"version": "1.2",
			"creator": map[string]any{"name": "workflow-test", "version": "1"},
			"entries": []map[string]any{
				{
					"request": map[string]any{
						"method": "POST", "url": "https://api.example.com/v1/login",
						"headers":  []map[string]any{{"name": "Content-Type", "value": "application/json"}},
						"postData": map[string]any{"mimeType": "application/json", "text": `{"user":"alice","password":"S3cretPassword!2026"}`},
					},
					"response": map[string]any{
						"status": 200, "headers": []map[string]any{{"name": "Content-Type", "value": "application/json"}},
						"content": map[string]any{"mimeType": "application/json", "text": `{"password":"S3cretPassword!2026","phone":"13912345678","token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c"}`},
					},
				},
				{
					"request":  map[string]any{"method": "GET", "url": "https://api.example.com/profile", "headers": []any{}},
					"response": map[string]any{"status": 200, "headers": []any{}, "content": map[string]any{"mimeType": "application/json", "text": `{"password":"AnotherPassphrase!777","mobile":"13812349876"}`}},
				},
			},
		},
	}
	b, err := json.Marshal(har)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "capture.har")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMCPWorkflow8Steps(t *testing.T) {
	for _, tc := range []struct {
		name   string
		scopes ScopeConfig
		raw    bool
	}{
		{"L0_cautious_config", ScopeConfig{}, false},
		{"allow_raw_authorized_config", ScopeConfig{AllowRawValues: true, AllowRawEvidence: true}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			harPath := buildWorkflowHAR(t, root)
			e := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: tc.scopes, Roots: []string{root}})

			// 步骤 0：list_rules 返回真实规则（20 条），rule_id / name 可用于过滤
			lr := e.callOK("list_rules", map[string]any{})
			ruleItems := lr["rules"].([]any)
			if len(ruleItems) != 20 {
				t.Fatalf("list_rules 应为 20 条: %d", len(ruleItems))
			}
			hasJSEndpoint := false
			for _, r := range ruleItems {
				if toStr(r.(map[string]any)["rule_id"]) == "js_api_endpoint" {
					hasJSEndpoint = true
				}
			}
			if !hasJSEndpoint {
				t.Fatalf("list_rules 缺少 js_api_endpoint")
			}

			// 步骤 1：提交 HAR 分析（异步 wait=false + client_request_id）
			s1 := e.callOK("analyze", map[string]any{
				"paths":             []string{harPath},
				"name":              "demo-har-traffic",
				"client_request_id": "agent-run-001-har",
				"wait":              false,
			})
			tHAR := toStr(s1["task_id"])
			if tHAR == "" || s1["scope_level"] != "metadata" || s1["deduplicated"] != false || s1["wait_timed_out"] != false {
				t.Fatalf("步骤 1 analyze 返回不符: %+v", s1)
			}

			// 步骤 2：轮询 get_task_status 直至 results_final
			deadline := time.Now().Add(20 * time.Second)
			var gs map[string]any
			for {
				gs = e.callOK("get_task_status", map[string]any{"task_id": tHAR})
				if gs["is_terminal"] == true {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("轮询超时，任务未到终态: %+v", gs)
				}
				time.Sleep(40 * time.Millisecond)
			}
			if gs["status"] != "completed" || gs["results_final"] != true {
				t.Fatalf("步骤 2 任务应为 completed 且 results_final=true: status=%v warnings=%v", gs["status"], gs["warnings"])
			}
			if gs["fail_reason"] != nil || gs["fail_reason_included"] != false {
				t.Fatalf("步骤 2 默认 fail_reason 应为 null: %+v", gs)
			}
			if gs["fail_reason"] == nil {
				// 显式 true 但无权限 → PERMISSION_DENIED；有权限时非空 fail_reason 才进审计（本任务成功 FailReason 为空）
				if !tc.raw {
					e.mustErrCode("get_task_status", map[string]any{"task_id": tHAR, "include_fail_reason": true}, "PERMISSION_DENIED")
				}
			}

			// 步骤 3：分页获取 Findings（limit=2，翻页收集全部）
			seenF := map[string]bool{}
			allF := []map[string]any{}
			cur := ""
			for page := 0; page < 50; page++ {
				args := map[string]any{"task_id": tHAR, "limit": 2, "include_values": false}
				if cur != "" {
					args["cursor"] = cur
				}
				lf := e.callOK("list_findings", args)
				if lf["value_fields_included"] != false {
					t.Fatalf("value_fields_included 应为 false")
				}
				for _, it := range lf["items"].([]any) {
					fm := it.(map[string]any)
					id := toStr(fm["finding_id"])
					if seenF[id] {
						t.Fatalf("分页 finding_id 重复: %s", id)
					}
					seenF[id] = true
					// 非敏感规则（如 js_api_endpoint）默认可见；敏感规则仍须 null。
					nonSensitive := map[string]bool{"js_api_endpoint": true, "server_path": true,
						"internal_domain": true, "private_ip": true, "oss_url": true, "stack_trace": true}
					if !nonSensitive[toStr(fm["rule_id"])] && (fm["value"] != nil || fm["meta"] != nil) {
						t.Fatalf("步骤 3 include_values=false 时敏感规则 value/meta 必须为 null: %v", fm["rule_id"])
					}
					allF = append(allF, fm)
				}
				if lf["has_more"] != true {
					break
				}
				cur = toStr(lf["next_cursor"])
			}
			if len(allF) < 3 {
				t.Fatalf("预期 HAR 至少产生 3 条 Finding 以演示分页，实际 %d", len(allF))
			}

			// 步骤 4：选择 Finding 查看详情与 evidence_refs（元数据路径默认开启；原始值按权限区分）
			chosen := allF[0]
			fid := toStr(chosen["finding_id"])
			gfMeta := e.callOK("get_finding", map[string]any{"finding_id": fid, "task_id": tHAR, "include_values": false, "evidence_limit": 20})
			fObj := gfMeta["finding"].(map[string]any)
			if fObj["value"] != nil || fObj["meta"] != nil || gfMeta["value_fields_included"] != false {
				t.Fatalf("get_finding 元数据投影不符: %+v", fObj)
			}
			refs, ok := gfMeta["evidence_refs"].([]any)
			if !ok || len(refs) == 0 || toInt(gfMeta["evidence_returned"]) != len(refs) || gfMeta["evidence_truncated"] != false {
				t.Fatalf("evidence_refs 列表不符: %+v", gfMeta)
			}
			// 跨任务归属校验：task_id 与 Finding.TaskID 不同 → FINDING_NOT_FOUND
			e.mustErrCode("get_finding", map[string]any{"finding_id": fid, "task_id": "01JEXISTINGOTHER0000000000"}, "TASK_NOT_FOUND") // 不存在的 task 按存在性预检 TASK_NOT_FOUND
			if len(refs) == 0 {
				t.Fatal("evidence_refs 不应为空")
			}
			ev0 := toStr(refs[0].(map[string]any)["evidence_id"])

			// 步骤 5：读取 Evidence（按 L2 权限决定成功或 PERMISSION_DENIED）
			if !tc.raw {
				e.mustErrCode("get_evidence", map[string]any{
					"evidence_id": ev0, "task_id": tHAR, "expected_finding_id": fid, "offset": 0, "max_chars": 2000,
				}, "PERMISSION_DENIED")
				// include_values=true 未授权 → PERMISSION_DENIED
				e.mustErrCode("get_finding", map[string]any{"finding_id": fid, "include_values": true}, "PERMISSION_DENIED")
				e.mustErrCode("list_findings", map[string]any{"task_id": tHAR, "include_values": true}, "PERMISSION_DENIED")
			} else {
				gfVal := e.callOK("get_finding", map[string]any{"finding_id": fid, "task_id": tHAR, "include_values": true, "evidence_limit": 20})
				fv := gfVal["finding"].(map[string]any)
				if fv["value"] == nil || toStr(fv["value"]) == "" || fv["meta"] == nil {
					t.Fatalf("授权 get_finding include_values=true 应返回原始非空 value 与非 nil meta: %+v", fv)
				}
				if _, isMap := fv["meta"].(map[string]any); !isMap {
					t.Fatalf("授权 meta 必须为 JSON object: %T", fv["meta"])
				}
				// 单次大窗口读取（从 offset=0 起 has_more=false 时 context 单独完整）
				evBig := e.callOK("get_evidence", map[string]any{
					"evidence_id": ev0, "task_id": tHAR, "expected_finding_id": fid, "offset": 0, "max_chars": 16000,
				})
				if evBig["evidence_id"] != ev0 || evBig["finding_id"] != fid || evBig["task_id"] != tHAR {
					t.Fatalf("get_evidence ID 关联字段不符: %+v", evBig)
				}
				if evBig["has_more"] != false || evBig["context_truncated"] != false {
					t.Fatalf("max_chars=16000 单次读取应完整: has_more=%v truncated=%v", evBig["has_more"], evBig["context_truncated"])
				}
				fullContextFromBig := toStr(evBig["context"])
				fullURLFromBig := toStr(evBig["req_url"])

				// 用很小 max_chars=11 分别独立按 has_more 与 req_url_has_more 续读拼接（§5.7.1 各自续读规则）
				var ctxParts strings.Builder
				for cOff, i := 0, 0; i < 5000; i++ {
					m := e.callOK("get_evidence", map[string]any{
						"evidence_id": ev0, "max_chars": 11, "offset": cOff,
					})
					ctxParts.WriteString(toStr(m["context"]))
					if m["has_more"] != true {
						break
					}
					cOff = toInt(m["next_offset"])
				}
				var urlParts strings.Builder
				for uOff, i := 0, 0; i < 5000; i++ {
					m := e.callOK("get_evidence", map[string]any{
						"evidence_id": ev0, "max_chars": 11, "req_url_offset": uOff,
					})
					urlParts.WriteString(toStr(m["req_url"]))
					if m["req_url_has_more"] != true {
						break
					}
					uOff = toInt(m["req_url_next_offset"])
				}
				if ctxParts.String() != fullContextFromBig || urlParts.String() != fullURLFromBig {
					t.Fatalf("窗口分页拼接与完整窗口不一致: len=%d vs %d", ctxParts.Len(), len(fullContextFromBig))
				}
				// 与数据库 EvidenceDTO 原文逐字节相等
				dbEvs, err := e.svc.ListEvidence(context.Background(), domain.TaskID(tHAR))
				if err != nil {
					t.Fatal(err)
				}
				matchedDB := false
				for _, de := range dbEvs {
					if string(de.ID) == ev0 {
						matchedDB = true
						if string(de.Context) != fullContextFromBig || string(de.ReqURL) != fullURLFromBig {
							t.Fatalf("MCP 返回 context/req_url 与 DB 原文不逐字节相等")
						}
					}
				}
				if !matchedDB {
					t.Fatalf("未在 DB ListEvidence 中找到 evidence %s", ev0)
				}
			}

			// 步骤 6：同时提交磁盘 JS 目录 paths 与内联 fetch 响应 inputs（合并扫描验证）
			jsDir := filepath.Join(root, "demo", "js")
			if err := os.MkdirAll(jsDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(jsDir, "app.js"), []byte(`fetch("https://api.example.com/v1/users?token=FromDiskJsToken123");`), 0o600); err != nil {
				t.Fatal(err)
			}
			s6 := e.callOK("analyze", map[string]any{
				"paths":           []string{jsDir},
				"inputs":          []map[string]any{{"path": "inline-response.js", "text": `fetch("https://api.example.com/v2/orders?token=TokFromInline99");`}},
				"name":            "demo-js-and-inline",
				"wait":            true,
				"wait_timeout_ms": 15000,
			})
			tJS := toStr(s6["task_id"])
			if s6["status"] != "completed" || s6["results_final"] != true || s6["wait_timed_out"] != false {
				t.Fatalf("步骤 6 wait=true 小任务应同步 completed: %+v", s6)
			}
			if toInt(s6["inputs_registered"]) < 1 {
				t.Fatalf("步骤 6 内联输入应成功登记 inputs_registered >= 1: %+v", s6)
			}
			lfJS := e.callOK("list_findings", map[string]any{"task_id": tJS, "rule_ids": []string{"js_api_endpoint"}})
			jsFItems := lfJS["items"].([]any)
			// 验证磁盘 JS 与内联 JS 两个 URL 确实都被扫描（不同 URL → 不同 fingerprint_id）
			fpSet := map[string]bool{}
			for _, it := range jsFItems {
				fpSet[toStr(it.(map[string]any)["fingerprint_id"])] = true
			}
			if len(fpSet) < 2 {
				t.Fatalf("同时传 paths 与 inputs 时预期至少 2 个不同 js_api_endpoint fingerprint（磁盘+内联各一），实际 %d（items=%d）", len(fpSet), len(jsFItems))
			}
			// categories 中文类别名映射与 rule_ids 结果一致
			catName := ""
			for _, r := range ruleItems {
				if toStr(r.(map[string]any)["rule_id"]) == "js_api_endpoint" {
					catName = toStr(r.(map[string]any)["name"])
				}
			}
			lfByCat := e.callOK("list_findings", map[string]any{"task_id": tJS, "categories": []string{catName}})
			if toInt(lfByCat["total_matching"]) != toInt(lfJS["total_matching"]) {
				t.Fatalf("categories 映射过滤结果与 rule_ids 不一致")
			}

			// 补充任务 T_3（与 HAR 共享同一 password 值以产生相同 rule_id+fingerprint_id 供去重）
			s3 := e.callOK("analyze", map[string]any{
				"inputs": []map[string]any{{"path": "extra.js", "text": `{"password":"S3cretPassword!2026"}`}},
				"wait":   true,
			})
			t3 := toStr(s3["task_id"])

			// task_id 指向另一个真实存在的任务但非 Finding 所属任务 → FINDING_NOT_FOUND
			e.mustErrCode("get_finding", map[string]any{"finding_id": fid, "task_id": tJS}, "FINDING_NOT_FOUND")

			// 步骤 7：task_ids 多任务汇总（含不存在任务预检拒绝 + 正常汇总）
			missEnv := e.mustErrCode("list_findings", map[string]any{
				"task_ids": []string{tHAR, "MISSING-WORKFLOW-1", tJS, "MISSING-WORKFLOW-2"},
			}, "TASK_NOT_FOUND")
			if ml, ok := missEnv.Details["missing_task_ids"].([]any); !ok || len(ml) != 2 {
				t.Fatalf("步骤 7 缺失预检必须列出全部缺失 task_ids: %+v", missEnv.Details)
			}
			sumArgs := map[string]any{
				"task_ids":       []string{tHAR, tJS, t3},
				"severities":     []string{"high", "medium", "low", "critical"},
				"statuses":       []string{"open"},
				"limit":          50,
				"include_values": tc.raw,
			}
			lfSum := e.callOK("list_findings", sumArgs)
			sumItems := lfSum["items"].([]any)
			if lfSum["total_matching_exact"] != false || toInt(lfSum["returned"]) != len(sumItems) {
				t.Fatalf("步骤 7 汇总分页字段不符: %+v", lfSum)
			}
			type fpKey struct{ rule, fp string }
			groups := map[fpKey][]string{}
			prevFound := ""
			for _, it := range sumItems {
				m := it.(map[string]any)
				k := fpKey{toStr(m["rule_id"]), toStr(m["fingerprint_id"])}
				groups[k] = append(groups[k], toStr(m["finding_id"]))
				if prevFound != "" && toStr(m["found_at"]) < prevFound {
					t.Fatalf("list_findings 排序未按 found_at ASC")
				}
				prevFound = toStr(m["found_at"])
				if tc.raw && toStr(m["value"]) == "" {
					t.Fatalf("授权 include_values=true 汇总时 value 不应为空")
				}
			}
			foundCrossDup := false
			for _, ids := range groups {
				if len(ids) >= 2 {
					foundCrossDup = true
				}
			}
			if !foundCrossDup {
				t.Fatalf("相同秘密跨任务应按 (rule_id, fingerprint_id) 聚合到同组（去重契约）")
			}
			if tc.raw && len(e.audit.Lines()) == 0 {
				t.Fatal("开启 raw 权限完成多次 L1/L2 调用后审计记录为空")
			}
			for _, line := range e.audit.Lines() {
				// 审计零秘密红线
				if strings.Contains(string(line), "S3cretPassword!2026") || strings.Contains(string(line), "TokFromInline99") {
					t.Fatalf("审计文件泄露秘密值: %s", string(line))
				}
			}

			// 取消分支补充：取消一个仍在 pending 的任务
			pend, err := e.svc.CreateTask(context.Background(), service.CreateTaskRequest{Name: "workflow-cancel-me", InputType: domain.InputTypeText})
			if err != nil {
				t.Fatal(err)
			}
			cRes := e.callOK("cancel_task", map[string]any{"task_id": string(pend.ID), "reason": "user requested stop via agent", "wait_timeout_ms": 2000})
			if cRes["status"] != "cancelled" || cRes["cancel_accepted"] != true {
				t.Fatalf("补充取消分支返回不符: %+v", cRes)
			}

			// list_tasks 能查到本 mcp 库任务并按 CreatedAt DESC 排序
			lt := e.callOK("list_tasks", map[string]any{"limit": 200, "target": "*"})
			ltItems := lt["items"].([]any)
			if len(ltItems) < 4 {
				t.Fatalf("list_tasks 应能查到 MCP 库内任务: %d", len(ltItems))
			}
			idsInList := map[string]bool{}
			for _, it := range ltItems {
				idsInList[toStr(it.(map[string]any)["task_id"])] = true
			}
			for _, wantT := range []string{tHAR, tJS, t3} {
				if !idsInList[wantT] {
					t.Fatalf("list_tasks 缺少任务 %s", wantT)
				}
			}
		})
	}
}
