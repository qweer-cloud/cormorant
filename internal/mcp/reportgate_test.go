package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"cormorant/internal/domain"
	"cormorant/internal/service"
)

// 验收：双状态只读不含原始值、AI 标记不覆盖人的裁决、门禁检查只读、
// mark ready 走门禁全过才写、readonly profile 下写工具不可见且直调被拒。
func TestMCPReportGateTools(t *testing.T) {
	e := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: ScopeConfig{}})
	e.callOK(toolNameAnalyze, map[string]any{
		"inputs": []map[string]any{{"path": "a.txt", "text": "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"}},
		"wait":   true,
	})

	out := e.callOK(toolNameListFindingStatus, map[string]any{})
	items, _ := out["items"].([]any)
	if len(items) == 0 {
		t.Fatalf("list_finding_status 应有注册表行: %+v", out)
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("双状态只读不得含原始值: %s", raw)
	}
	first, _ := items[0].(map[string]any)
	key, _ := first["dedup_key"].(string)
	if key == "" || first["verdict"] != "pending" || first["evidence_present"] != true {
		t.Fatalf("注册表行异常: %+v", first)
	}

	// AI 标记 confirmed：记 ai_verdict，human_verdict 仍空。
	out = e.callOK(toolNameMarkFindingStatus, map[string]any{
		"dedup_keys": []string{key}, "verdict": "confirmed",
	})
	marked, _ := out["items"].([]any)
	row, _ := marked[0].(map[string]any)
	if row["ai_verdict"] != "confirmed" || row["human_verdict"] != nil && row["human_verdict"] != "" || row["verdict"] != "confirmed" {
		t.Fatalf("AI 标记应只写 ai 字段: %+v", row)
	}
	if out["gate"] != nil {
		t.Fatalf("非 ready 标记 gate 应为 null: %+v", out)
	}

	// 人裁决优先：人标误报后 AI 再标 confirmed，生效仍以人为准。
	if _, err := e.svc.MarkVerdict(context.Background(), []domain.DedupKey{domain.DedupKey(key)},
		domain.VerdictFalsePositive, service.MarkActorHuman, ""); err != nil {
		t.Fatal(err)
	}
	out = e.callOK(toolNameMarkFindingStatus, map[string]any{
		"dedup_keys": []string{key}, "verdict": "confirmed",
	})
	row, _ = out["items"].([]any)[0].(map[string]any)
	if row["verdict"] != "false_positive" || row["human_verdict"] != "false_positive" {
		t.Fatalf("人的裁决应优先于 AI 标记: %+v", row)
	}
	if _, err := e.svc.MarkVerdict(context.Background(), []domain.DedupKey{domain.DedupKey(key)},
		domain.VerdictConfirmed, service.MarkActorHuman, ""); err != nil {
		t.Fatal(err)
	}

	goodTitle := "生产环境云访问密钥泄露在配置文件中"
	goodSummary := "配置文件中明文保存云访问密钥，拿到文件的人可直接调用云 API 访问生产资源。"
	gateItems := []map[string]any{{"dedup_key": key, "title": "cloud_ak", "summary": goodSummary}}

	// 门禁检查只读：裸标题打回，applied=false，状态不变。
	out = e.callOK(toolNameCheckReportGate, map[string]any{"items": gateItems, "round": 1})
	if out["pass"] != false || out["applied"] != false || out["round"] != float64(1) {
		t.Fatalf("裸标题门禁应打回且不写入: %+v", out)
	}
	// mark ready 带坏标题：gate 打回不是工具错误，未写 ready。
	out = e.callOK(toolNameMarkFindingStatus, map[string]any{
		"dedup_keys": []string{key}, "report_status": "ready", "items": gateItems,
	})
	gate, _ := out["gate"].(map[string]any)
	if gate == nil || gate["pass"] != false || gate["applied"] != false {
		t.Fatalf("mark ready 打回应回 gate 结果: %+v", out)
	}
	out = e.callOK(toolNameListFindingStatus, map[string]any{"report_statuses": []string{"ready"}})
	if out["returned"] != float64(0) {
		t.Fatalf("打回后不应有 ready 行: %+v", out)
	}

	// 改好标题后 mark ready：门禁全过写 ready。
	gateItems[0]["title"] = goodTitle
	out = e.callOK(toolNameMarkFindingStatus, map[string]any{
		"dedup_keys": []string{key}, "report_status": "ready", "items": gateItems, "round": 2,
	})
	gate, _ = out["gate"].(map[string]any)
	if gate == nil || gate["pass"] != true || gate["applied"] != true {
		t.Fatalf("mark ready 全过应写入: %+v", out)
	}
	row, _ = out["items"].([]any)[0].(map[string]any)
	if row["report_status"] != "ready" {
		t.Fatalf("写入后应为 ready: %+v", row)
	}

	// ready 无 items 被拒（不能手工设）。
	e.mustErrCode(toolNameMarkFindingStatus, map[string]any{
		"dedup_keys": []string{key}, "report_status": "ready",
	}, "INVALID_ARGUMENT")
}

// readonly profile：read 工具可见，write 工具不可见且直调 Backend 被拒；
// --read-only 下 mark 同样不注册、直调按 task:ops 拒绝。
func TestMCPReportGateToolTiers(t *testing.T) {
	e := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: ScopeConfig{Profile: profileReadonly}})
	assertToolNames(t, e, readToolNames)
	if _, err := e.callRaw(toolNameMarkFindingStatus, map[string]any{}); err == nil {
		t.Fatal("readonly 下协议调用 mark_finding_status 应被拒")
	}
	verdict := "confirmed"
	if _, te := e.be.MarkFindingStatus(context.Background(), MarkFindingStatusInput{
		DedupKeys: []string{strings.Repeat("a", 32)}, Verdict: &verdict,
	}); te == nil || te.Code != "PERMISSION_DENIED" || te.Details["required_scope"] != "tool-tier:write" {
		t.Fatalf("readonly 直调 MarkFindingStatus 应 PERMISSION_DENIED(tool-tier:write): %+v", te)
	}
	e.callOK(toolNameListFindingStatus, map[string]any{})

	eRO := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: ScopeConfig{ReadOnly: true}})
	if eRO.be.toolVisible(toolNameMarkFindingStatus) && eRO.be.scopeAllowed(scopeTaskOps) {
		t.Fatal("--read-only 下 mark_finding_status 不应可分发")
	}
	if _, te := eRO.be.MarkFindingStatus(context.Background(), MarkFindingStatusInput{
		DedupKeys: []string{strings.Repeat("a", 32)}, Verdict: &verdict,
	}); te == nil || te.Code != "PERMISSION_DENIED" || te.Details["required_scope"] != scopeTaskOps {
		t.Fatalf("--read-only 直调 MarkFindingStatus 应 PERMISSION_DENIED(task:ops): %+v", te)
	}
}

// 回归（0.3.4）：同一端点 6 个 source，mark 一个键的返回须与
// list_finding_status 同视图——折叠为一条、source_count=6，
// 不能是 6 条各 source_count=1 让调用方误以为只改了一条。
func TestMCPMarkFindingStatusCollapsesEquivalentGroup(t *testing.T) {
	e := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: ScopeConfig{}})
	inputs := make([]map[string]any, 0, 6)
	for i := 0; i < 6; i++ {
		inputs = append(inputs, map[string]any{
			"path": fmt.Sprintf("%c.py", 'a'+i),
			"text": "import requests\nrequests.post(\"/jsxsd/Logon.do\", data={})\n",
		})
	}
	e.callOK(toolNameAnalyze, map[string]any{"inputs": inputs, "wait": true})

	rows, err := e.svc.ListRegistry(context.Background(),
		domain.RegistryFilter{RuleIDs: []string{"js_api_endpoint"}})
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	groupKey := ""
	for _, r := range rows {
		if r.Value == "/jsxsd/Logon.do" {
			keys = append(keys, string(r.Key))
			groupKey = string(r.GroupKey)
			if r.SourceCount != 6 {
				t.Fatalf("等价类 source_count 应为 6: %+v", r)
			}
		}
	}
	if len(keys) != 6 {
		t.Fatalf("同端点 6 来源应有 6 个键，got %d (%+v)", len(keys), rows)
	}
	// 故意传非代表键，返回 dedup_key 应保留传入键方便对号。
	chosen := keys[0]
	for _, k := range keys {
		if k != groupKey {
			chosen = k
			break
		}
	}
	out := e.callOK(toolNameMarkFindingStatus, map[string]any{
		"dedup_keys": []string{chosen}, "verdict": "confirmed",
	})
	items, _ := out["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("mark 返回应折叠为 1 条，got %d: %+v", len(items), out)
	}
	row, _ := items[0].(map[string]any)
	if row["source_count"] != float64(6) || row["verdict"] != "confirmed" ||
		row["ai_verdict"] != "confirmed" || row["dedup_key"] != chosen {
		t.Fatalf("mark 返回折叠视图异常: %+v", row)
	}
	// list 视图同样一条 source_count=6、状态整组一致。
	out = e.callOK(toolNameListFindingStatus, map[string]any{
		"rule_ids": []string{"js_api_endpoint"},
	})
	items, _ = out["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("list 应折叠为 1 条，got %d: %+v", len(items), out)
	}
	row, _ = items[0].(map[string]any)
	if row["source_count"] != float64(6) || row["verdict"] != "confirmed" {
		t.Fatalf("list 折叠视图异常: %+v", row)
	}
}
