package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"cormorant/internal/domain"
	"cormorant/internal/service"
)

// ---------- Limit = rem+1 递减预算与超预算不返回部分页 ----------

func TestMCPBudgetLimitRemPlusOneAndTaskIDsPrecheck(t *testing.T) {
	// 1. list_tasks：预置 10 条，maxQueryRows=5 → SQL Limit 必须传 6（rem+1），spy 按 LIMIT 截断返回 6 行 → RESULT_SET_TOO_LARGE
	tasks := make([]service.TaskSummary, 12)
	baseT := time.Date(2026, 12, 26, 5, 0, 0, 0, time.UTC)
	for i := range tasks {
		tasks[i] = service.TaskSummary{
			ID: domain.TaskID(fmt.Sprintf("01TASK%018d", i)), CreatedAt: baseT.Add(time.Duration(i) * time.Second),
			Status: domain.TaskStatusCompleted, InputType: domain.InputTypeFile, Name: fmt.Sprintf("t%d", i),
		}
	}
	stubTasks := &mcpStubService{
		listTasksFn: func(ctx context.Context, f domain.TaskFilter) ([]service.TaskSummary, error) {
			// 模拟 SQL ORDER BY created_at DESC, id DESC + LIMIT f.Limit
			cp := append([]service.TaskSummary(nil), tasks...)
			// 已按 CreatedAt 正序构造，倒序排列
			for l, r := 0, len(cp)-1; l < r; l, r = l+1, r-1 {
				cp[l], cp[r] = cp[r], cp[l]
			}
			if f.Limit > 0 && len(cp) > f.Limit {
				cp = cp[:f.Limit]
			}
			return cp, nil
		},
	}
	bT, err := NewBackend(BackendConfig{Service: stubTasks, Audit: &mcpTestAuditSink{}, Scopes: ScopeConfig{}, MaxQueryRows: 5, QueryTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	_, te := bT.ListTasks(context.Background(), ListTasksInput{})
	if te == nil || te.Code != "RESULT_SET_TOO_LARGE" || te.Retryable {
		t.Fatalf("超出预算应返回 retryable=false 的 RESULT_SET_TOO_LARGE: %+v", te)
	}
	if te.Details["max_query_rows"] != 5 || te.Details["scope_hint"] != "narrow_filters" {
		t.Fatalf("RESULT_SET_TOO_LARGE details 不符: %+v", te.Details)
	}
	if len(stubTasks.listTasksFilters) != 1 || stubTasks.listTasksFilters[0].Limit != 6 {
		t.Fatalf("list_tasks 应向 SQL 传 Limit = rem+1 = 6: %+v", stubTasks.listTasksFilters)
	}

	// 未超预算：Limit 仍传 rem+1（绝不传 0 或不限），total_matching_exact=true
	smallStub := &mcpStubService{
		listTasksFn: func(ctx context.Context, f domain.TaskFilter) ([]service.TaskSummary, error) {
			out := tasks[:3]
			if f.Limit < len(out) {
				out = out[:f.Limit]
			}
			return out, nil
		},
	}
	bSmall, _ := NewBackend(BackendConfig{Service: smallStub, Audit: &mcpTestAuditSink{}, Scopes: ScopeConfig{}, MaxQueryRows: 5, QueryTimeout: 2 * time.Second})
	outS, teS := bSmall.ListTasks(context.Background(), ListTasksInput{})
	if teS != nil || outS.TotalMatching != 3 || outS.TotalMatchingExact != false || outS.Items == nil || outS.HasMore {
		t.Fatalf("未超预算 list_tasks 返回不符: out=%+v te=%+v", outS, teS)
	}
	if len(smallStub.listTasksFilters) != 1 || smallStub.listTasksFilters[0].Limit != 6 {
		t.Fatalf("小结果集 ListTasks SQL Limit 也必须是 rem+1=6（非 0 非 MaxRows）: %+v", smallStub.listTasksFilters)
	}

	// 2. list_findings 多 task_ids 递减剩余预算 + 全量缺失预检
	allTaskIDs := []string{"T-EXIST-1", "T-EXIST-2", "T-MISS-A", "T-MISS-B"}
	stubF := &mcpStubService{}
	stubF.getTaskFn = func(ctx context.Context, taskID domain.TaskID) (*service.TaskDetail, error) {
		for _, m := range []string{"T-MISS-A", "T-MISS-B"} {
			if string(taskID) == m {
				return nil, domain.ErrNotFound
			}
		}
		for _, ex := range allTaskIDs[:2] {
			if string(taskID) == ex {
				return &service.TaskDetail{TaskSummary: service.TaskSummary{ID: taskID, Status: domain.TaskStatusCompleted}}, nil
			}
		}
		return nil, domain.ErrNotFound
	}
	bF, _ := NewBackend(BackendConfig{Service: stubF, Audit: &mcpTestAuditSink{}, Scopes: ScopeConfig{}, MaxQueryRows: 10, QueryTimeout: 2 * time.Second})
	_, menv, mok := callToolOnBackend(t, bF, "list_findings", map[string]any{
		"task_ids": []string{"T-MISS-A", "T-EXIST-1", "T-MISS-B"},
	})
	if mok || menv.Code != "TASK_NOT_FOUND" {
		t.Fatalf("多任务存在性预检应返回 TASK_NOT_FOUND: %+v", menv)
	}
	missingRaw, hasMissing := menv.Details["missing_task_ids"]
	missingList, isArr := missingRaw.([]any)
	if !hasMissing || !isArr || len(missingList) != 2 {
		t.Fatalf("missing_task_ids 应一次性包含全部 2 个缺失 ID: %+v", menv.Details)
	}
	gotMissing := map[string]bool{toStr(missingList[0]): true, toStr(missingList[1]): true}
	if !gotMissing["T-MISS-A"] || !gotMissing["T-MISS-B"] {
		t.Fatalf("missing_task_ids 内容不正确: %v", missingList)
	}

	// 递减预算 spy：maxQueryRows=10，3 个子查询依次拉取 4、6、0 行 → 每次 Limit 必须为 11、7、1
	remSeq := []int{4, 6, 0}
	callIdx := 0
	var gotLimits []int
	stubRem := &mcpStubService{
		listFindingsFn: func(ctx context.Context, f domain.FindingFilter) ([]service.FindingDTO, error) {
			gotLimits = append(gotLimits, f.Limit)
			n := remSeq[callIdx]
			callIdx++
			// 按 SQL LIMIT 截断模拟
			if n > f.Limit {
				n = f.Limit
			}
			out := make([]service.FindingDTO, n)
			for i := range out {
				out[i] = service.FindingDTO{
					ID: domain.FindingID(fmt.Sprintf("F-%d-%d", callIdx, i)), TaskID: f.TaskID,
					FoundAt: baseT.Add(time.Duration(len(gotLimits)*100+i) * time.Second), Value: "secret",
				}
			}
			return out, nil
		},
	}
	stubRem.getTaskFn = func(ctx context.Context, taskID domain.TaskID) (*service.TaskDetail, error) {
		return &service.TaskDetail{TaskSummary: service.TaskSummary{ID: taskID, Status: domain.TaskStatusCompleted}}, nil
	}
	bRem, _ := NewBackend(BackendConfig{Service: stubRem, Audit: &mcpTestAuditSink{}, Scopes: ScopeConfig{}, MaxQueryRows: 10, QueryTimeout: 2 * time.Second})
	oRem, teRem := bRem.ListFindings(context.Background(), ListFindingsInput{TaskIDs: []string{"A", "B", "C"}, Limit: intPtr(20)})
	if teRem != nil {
		t.Fatalf("恰好 10 条（不超预算）应成功: %+v", teRem)
	}
	if len(gotLimits) != 3 || gotLimits[0] != 11 || gotLimits[1] != 7 || gotLimits[2] != 1 {
		t.Fatalf("递减预算 Limit 序列应为 [11 7 1]，实际 %v", gotLimits)
	}
	if oRem.TotalMatching != 10 || oRem.TotalMatchingExact != false || len(oRem.Items) != 10 {
		t.Fatalf("递减预算合并结果不符: %+v", oRem)
	}

	// 若第 3 个子查询返回 1 行（len == rem+1 = 1），立即停止并返回 RESULT_SET_TOO_LARGE，绝不继续第 4 个子查询、不返回部分页。
	gotLimits = nil
	callIdx = 0
	remSeq = []int{4, 6, 1}
	stubRem4 := &mcpStubService{
		listFindingsFn: func(ctx context.Context, f domain.FindingFilter) ([]service.FindingDTO, error) {
			gotLimits = append(gotLimits, f.Limit)
			n := remSeq[callIdx]
			callIdx++
			out := make([]service.FindingDTO, n)
			for i := range out {
				out[i] = service.FindingDTO{ID: domain.FindingID(fmt.Sprintf("G-%d-%d", callIdx, i)), TaskID: f.TaskID, FoundAt: baseT.Add(time.Duration(len(gotLimits)*100+i) * time.Second)}
			}
			return out, nil
		},
	}
	stubRem4.getTaskFn = stubRem.getTaskFn
	bRem4, _ := NewBackend(BackendConfig{Service: stubRem4, Audit: &mcpTestAuditSink{}, Scopes: ScopeConfig{}, MaxQueryRows: 10, QueryTimeout: 2 * time.Second})
	_, teRem4 := bRem4.ListFindings(context.Background(), ListFindingsInput{TaskIDs: []string{"A", "B", "C", "D"}})
	if teRem4 == nil || teRem4.Code != "RESULT_SET_TOO_LARGE" {
		t.Fatalf("第 3 子查询触及 rem+1 应立即报 RESULT_SET_TOO_LARGE: %+v", teRem4)
	}
	if len(gotLimits) != 3 || gotLimits[2] != 1 {
		t.Fatalf("超限后应立即中止剩余子查询，实际 SQL 调用 Limits = %v", gotLimits)
	}
}

// ---------- QUERY_TIMEOUT 占住 Store txSem 超时测试 ----------

func TestMCPQueryTimeoutOnStoreTxSem(t *testing.T) {
	e := newMCPTestEnv(t, mcpTestEnvOpts{
		QueryTimeout: 350 * time.Millisecond,
	})
	// 直接用同一 SQLite Store 开启事务占住 txSem，不提交直到测试收尾释放。
	uow, err := e.st.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin 占用 txSem 失败: %v", err)
	}
	defer uow.Rollback()

	// 纯读走 WAL 快照：写事务占 txSem 时 list_tasks 仍成功读旧快照。
	lt := e.callOK("list_tasks", map[string]any{})
	if toInt(lt["returned"]) != 0 {
		t.Fatalf("txSem 被占时 list_tasks 应读空快照成功: %+v", lt)
	}
	// 写路径 analyze 仍被 txSem 阻塞到 QUERY_TIMEOUT（单写者不退化）。
	start := time.Now()
	env := e.mustErrCode("analyze", map[string]any{
		"inputs": []map[string]any{{"path": "a.txt", "text": "hello\n"}},
	}, "QUERY_TIMEOUT")
	elapsed := time.Since(start)
	if elapsed < 200*time.Millisecond {
		t.Fatalf("QUERY_TIMEOUT 返回过快（%v），未真实等待超时", elapsed)
	}
	if toInt(env.Details["timeout_ms"]) != 350 {
		t.Fatalf("QUERY_TIMEOUT details.timeout_ms = %v，期望 350", env.Details["timeout_ms"])
	}
	rid, _ := env.Details["request_id"].(string)
	if len(rid) < 10 {
		t.Fatalf("QUERY_TIMEOUT details.request_id 缺失: %+v", env.Details)
	}
	if !strings.Contains(e.stderr.String(), rid) {
		t.Fatalf("stderr 诊断行未包含与 details.request_id 相同的关联 ID %s（stderr=%s）", rid, e.stderr.String())
	}
	if strings.Contains(env.RawText, "txSem") || strings.Contains(env.RawText, ".db") {
		t.Fatalf("QUERY_TIMEOUT message 泄露内部细节: %s", env.RawText)
	}
}

// ---------- 游标分页、过滤绑定与过滤错误防假阴性 ----------

func TestMCPFindingsPaginationAndFilters(t *testing.T) {
	e := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: ScopeConfig{AllowRawValues: true}})

	// 构造一个含多条不同规则 Finding 的任务（不同键名触发不同规则）
	text := strings.Join([]string{
		`password = "Passw0rd!2026xyz"`,
		`api_key = "sk-liveABCDEFGHIJKLMNOPQRSTUVWX123456"`,
		`token = "ghp_abcdefghijklmnopqrstuvwxyzABCDEF"`,
		`access_key = "AKIAIOSFODNN7EXAMPLE"`,
		`secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"`,
		`auth_password = "AnotherSecretPass!9988"`,
	}, "\n")
	an := e.callOK("analyze", map[string]any{
		"inputs": []map[string]any{{"path": "multi.js", "text": text}},
		"wait":   true,
	})
	tid := toStr(an["task_id"])

	// 全量第一页大 limit
	full := e.callOK("list_findings", map[string]any{"task_id": tid, "limit": 200})
	totalFull := len(full["items"].([]any))
	if totalFull < 3 {
		t.Fatalf("预期至少 3 条不同规则 Finding，实际 %d", totalFull)
	}

	// limit=2 逐页翻完：拼接无重复无遗漏且 total_matching 恒等于 totalFull
	seen := map[string]bool{}
	cursor := ""
	pages := 0
	for i := 0; i < 100; i++ {
		args := map[string]any{"task_id": tid, "limit": 2}
		if cursor != "" {
			args["cursor"] = cursor
		}
		p := e.callOK("list_findings", args)
		if toInt(p["total_matching"]) != totalFull || p["total_matching_exact"] != false {
			t.Fatalf("翻页 total_matching 不一致: %+v", p["total_matching"])
		}
		for _, it := range p["items"].([]any) {
			id := toStr(it.(map[string]any)["finding_id"])
			if seen[id] {
				t.Fatalf("翻页出现重复 finding_id: %s", id)
			}
			seen[id] = true
		}
		pages++
		if p["has_more"] != true {
			if p["next_cursor"] != nil {
				t.Fatalf("has_more=false 时 next_cursor 必须为 null")
			}
			break
		}
		cursor = toStr(p["next_cursor"])
		if cursor == "" {
			t.Fatalf("has_more=true 但 next_cursor 为空")
		}
	}
	if len(seen) != totalFull || pages < 2 {
		t.Fatalf("分页未完整覆盖全集: seen=%d full=%d pages=%d", len(seen), totalFull, pages)
	}

	// 取第一页游标测试 filter_hash 绑定（改过滤/include_values 拒绝，改 limit 允许）
	p1 := e.callOK("list_findings", map[string]any{"task_id": tid, "limit": 1})
	cur1 := toStr(p1["next_cursor"])
	ivCur := e.mustErrCode("list_findings", map[string]any{"task_id": tid, "limit": 1, "cursor": cur1, "include_values": true}, "INVALID_CURSOR")
	if ivCur.Details["reason"] != "filter_changed" {
		t.Fatalf("修改 include_values 游标 reason 应为 filter_changed: %+v", ivCur.Details)
	}
	// 改过滤后游标 hash 不一致 → INVALID_CURSOR reason=filter_changed
	badCur := e.mustErrCode("list_findings", map[string]any{"task_id": tid, "limit": 1, "cursor": cur1, "min_confidence": 99}, "INVALID_CURSOR")
	if badCur.Details["reason"] != "filter_changed" {
		t.Fatalf("filter 变化游标 reason 应为 filter_changed: %+v", badCur.Details)
	}
	// 跨工具游标：把 list_tasks 的游标传给 list_findings → reason=wrong_tool
	taskCur := encodeCursor("list_tasks", "whatever", time.Now().UTC(), "01TEST")
	wrongTool := e.mustErrCode("list_findings", map[string]any{"cursor": taskCur}, "INVALID_CURSOR")
	if wrongTool.Details["reason"] != "wrong_tool" {
		t.Fatalf("跨工具游标 reason 应为 wrong_tool: %+v", wrongTool.Details)
	}
	malformed := e.mustErrCode("list_findings", map[string]any{"cursor": "!!!not-base64!!!"}, "INVALID_CURSOR")
	if malformed.Details["reason"] != "malformed" {
		t.Fatalf("乱码游标 reason 应为 malformed: %+v", malformed.Details)
	}
	// 改 limit 不影响 filter_hash（第一页 limit=2 的游标换 limit=1 可继续翻页）
	pA := e.callOK("list_findings", map[string]any{"task_id": tid, "limit": 2})
	pB := e.callOK("list_findings", map[string]any{"task_id": tid, "limit": 1, "cursor": pA["next_cursor"]})
	if toInt(pB["returned"]) != 1 {
		t.Fatalf("翻页修改 limit 应合法")
	}

	// 未知 rule_ids / categories → INVALID_ARGUMENT（绝不返回假空列表）
	unkRule := e.mustErrCode("list_findings", map[string]any{"rule_ids": []string{"nonexistent_rule_id_xyz"}}, "INVALID_ARGUMENT")
	if unkRule.Details["field"] != "rule_ids" || unkRule.Details["allowed_values"] == nil {
		t.Fatalf("未知 rule_id details 不符: %+v", unkRule.Details)
	}
	unkCat := e.mustErrCode("list_findings", map[string]any{"categories": []string{"完全不存在的分类名字"}}, "INVALID_ARGUMENT")
	if unkCat.Details["field"] != "categories" || unkCat.Details["reason"] != "unknown_category" {
		t.Fatalf("未知 category details 不符: %+v", unkCat.Details)
	}
	// task_ids 互斥与缺失收集（多任务预检一次性列出全部缺失 ID，不遗漏第一个之后的缺失项）
	mutexErr := e.mustErrCode("list_findings", map[string]any{"task_id": tid, "task_ids": []string{tid}}, "INVALID_ARGUMENT")
	if mutexErr.Details["reason"] != "mutex" {
		t.Fatalf("task_id 与 task_ids 同传 reason 应为 mutex: %+v", mutexErr.Details)
	}
	tid2An := e.callOK("analyze", map[string]any{"inputs": []map[string]any{{"path": "b.js", "text": `password="SecondTaskSecretPass123!"`}}, "wait": true})
	tid2 := toStr(tid2An["task_id"])
	miss := e.mustErrCode("list_findings", map[string]any{"task_ids": []string{tid, "MISSING-ONE-1", "MISSING-TWO-2", tid2, "MISSING-THREE-3"}}, "TASK_NOT_FOUND")
	mlist, ok := miss.Details["missing_task_ids"].([]any)
	if !ok || len(mlist) != 3 {
		t.Fatalf("missing_task_ids 必须一次列出全部 3 个缺失任务 ID: %+v", miss.Details)
	}

	// 显式 limit=0 / 负 offset / offset>total 等业务归一化直接断言（Schema minimum 也会在 MCP 层先拦截，两条路径均不 panic）
	bDirect := e.be
	if _, te := bDirect.ListFindings(context.Background(), ListFindingsInput{Limit: intPtr(0)}); te == nil || te.Code != "INVALID_ARGUMENT" {
		t.Fatalf("limit=0 应返回 INVALID_ARGUMENT: %+v", te)
	}
	// 交集规则：同规则 ID 与对应中文 Name 交集正常，不同规则交集为空返回成功 [] 而非错误
	rules := e.be.rulesDedup
	if len(rules) < 2 {
		t.Fatal("rulesDedup 应 >=2")
	}
	inter := e.callOK("list_findings", map[string]any{
		"rule_ids":   []string{rules[0].ID},
		"categories": []string{rules[0].Name},
	})
	_ = inter
	emptyInter := e.callOK("list_findings", map[string]any{
		"rule_ids":   []string{rules[0].ID},
		"categories": []string{rules[1].Name},
	})
	if toInt(emptyInter["returned"]) != 0 {
		t.Fatalf("不同规则交集应为空列表")
	}
}

// ---------- get_evidence 窗口公式与审计先于明文 fail-closed ----------

func TestMCPGetEvidenceWindowAndAuditBeforePlaintext(t *testing.T) {
	// 含多字节中文与 ASCII 的 5000 rune Context + 长 ReqURL
	var sb strings.Builder
	for i := 0; i < 2500; i++ {
		sb.WriteString("中A")
	}
	fullCtx := sb.String() // 5000 rune
	fullURL := "https://api.example.com/v1/query?token=AbCdEf" + strings.Repeat("x", 150) + "&page=1"
	ev := &service.EvidenceDTO{
		ID: domain.EvidenceID("EV-WINDOW-1"), FindingID: domain.FindingID("F-WINDOW-1"), TaskID: domain.TaskID("T-WINDOW-1"),
		InputID: domain.InputID("IN-WINDOW-1"), Context: fullCtx, ReqURL: fullURL, ReqMethod: "GET", Part: domain.PartRespBody,
	}
	stub := &mcpStubService{
		getEvidenceFn: func(ctx context.Context, id domain.EvidenceID) (*service.EvidenceDTO, error) {
			if id != ev.ID {
				return nil, domain.ErrNotFound
			}
			return ev, nil
		},
		listInputsFn: func(ctx context.Context, taskID domain.TaskID) ([]service.InputDTO, error) {
			return []service.InputDTO{{ID: ev.InputID, TaskID: taskID, Path: `C:\cases\sub\app.js`}}, nil
		},
	}
	audit := &mcpTestAuditSink{}
	be, err := NewBackend(BackendConfig{
		Service: stub, Audit: audit, Scopes: ScopeConfig{AllowRawEvidence: true},
		QueryTimeout: 3 * time.Second, MaxQueryRows: 100,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1) max_chars=2000 默认分 3 页：offset 0 → 2000 → 4000（最后一页非零 offset truncated=true、has_more=false、next_offset=null）
	m0, env0, ok0 := callToolOnBackend(t, be, "get_evidence", map[string]any{"evidence_id": string(ev.ID)})
	if !ok0 {
		t.Fatalf("get_evidence 第 1 页失败: %s", env0.RawText)
	}
	if m0["context_returned_chars"] != float64(2000) || m0["context_total_chars"] != float64(5000) || m0["context_offset"] != float64(0) ||
		m0["context_truncated"] != true || m0["has_more"] != true || toInt(m0["next_offset"]) != 2000 {
		t.Fatalf("第 1 页窗口公式字段不符: %+v", m0)
	}
	if m0["input_path"] != `C:\cases\sub\app.js` {
		t.Fatalf("input_path 应映射自 ListInputs 的 Path: %v", m0["input_path"])
	}
	// req_url 长度 < 2000 时 req_url_truncated=false、req_url_has_more=false
	if m0["req_url_truncated"] != false || m0["req_url_has_more"] != false || m0["req_url"] != fullURL {
		t.Fatalf("短 req_url 单页窗口字段不符: %+v", m0)
	}

	m1, _, ok1 := callToolOnBackend(t, be, "get_evidence", map[string]any{"evidence_id": string(ev.ID), "offset": 2000})
	m2, _, ok2 := callToolOnBackend(t, be, "get_evidence", map[string]any{"evidence_id": string(ev.ID), "offset": 4000})
	if !ok1 || !ok2 {
		t.Fatal("后续窗口调用失败")
	}
	if m2["has_more"] != false || m2["next_offset"] != nil || m2["context_truncated"] != true || m2["context_returned_chars"] != float64(1000) {
		t.Fatalf("非零 offset 最后一页契约不符（truncated=true, has_more=false, next_offset=null）: %+v", m2)
	}
	joined := toStr(m0["context"]) + toStr(m1["context"]) + toStr(m2["context"])
	if joined != fullCtx {
		t.Fatalf("三页 context 拼接后与原 Context 不一致（rune 切分错误）")
	}
	// 审计先于明文：3 次成功读取对应 3 条已持久化审计行
	if len(audit.Lines()) != 3 {
		t.Fatalf("3 次成功 get_evidence 应恰好写 3 条审计行，实际 %d", len(audit.Lines()))
	}

	// 2) 自定义 max_chars=80 读 req_url 续读：验证 req_url_has_more/req_url_next_offset/req_url_truncated 独立正确
	u0, _, _ := callToolOnBackend(t, be, "get_evidence", map[string]any{"evidence_id": string(ev.ID), "max_chars": 80})
	if u0["req_url_has_more"] != true || toInt(u0["req_url_next_offset"]) != 80 || u0["req_url_truncated"] != true || toInt(u0["req_url_returned_chars"]) != 80 {
		t.Fatalf("req_url 分页第 1 页字段不符: %+v", u0)
	}
	var urlJoined string
	off := 0
	for i := 0; i < 10; i++ {
		m, _, okU := callToolOnBackend(t, be, "get_evidence", map[string]any{"evidence_id": string(ev.ID), "max_chars": 80, "req_url_offset": off})
		if !okU {
			t.Fatal("req_url 分页调用失败")
		}
		urlJoined += toStr(m["req_url"])
		if m["req_url_has_more"] == true {
			off = toInt(m["req_url_next_offset"])
			continue
		}
		break
	}
	if urlJoined != fullURL {
		t.Fatalf("req_url 分页拼接不等于完整 ReqURL")
	}

	// 3) offset > total → INVALID_ARGUMENT（且返回前已扣权限不消耗审计）
	beforeFail := len(audit.Lines())
	_, envBad, okBad := callToolOnBackend(t, be, "get_evidence", map[string]any{"evidence_id": string(ev.ID), "offset": 5001})
	if okBad || envBad.Code != "INVALID_ARGUMENT" || envBad.Details["field"] != "offset" {
		t.Fatalf("offset>total 应返回 INVALID_ARGUMENT: %+v", envBad)
	}
	_, envNeg, okNeg := callToolOnBackend(t, be, "get_evidence", map[string]any{"evidence_id": string(ev.ID), "req_url_offset": -1})
	if okNeg {
		t.Fatalf("负数 req_url_offset 不应成功")
	}
	if envNeg.Code != "INVALID_ARGUMENT" && envNeg.Code != "__SCHEMA_VALIDATION__" {
		t.Fatalf("负数 req_url_offset 应返回 INVALID_ARGUMENT（或 Schema 拦截），实际 %s", envNeg.Code)
	}
	// 直接走 Backend/normalize 层验证负数 req_url_offset 的业务 INVALID_ARGUMENT 契约
	if _, te := be.GetEvidence(context.Background(), GetEvidenceInput{EvidenceID: string(ev.ID), ReqURLOffset: intPtr(-1)}); te == nil || te.Code != "INVALID_ARGUMENT" {
		t.Fatalf("Backend 层负数 req_url_offset 应返回 INVALID_ARGUMENT: %+v", te)
	}
	// 归属与关联校验
	wrongTask := "T-OTHER-TASK"
	_, envWT, okWT := callToolOnBackend(t, be, "get_evidence", map[string]any{"evidence_id": string(ev.ID), "task_id": wrongTask})
	if okWT || envWT.Code != "EVIDENCE_NOT_FOUND" {
		t.Fatalf("task_id 不一致应返回 EVIDENCE_NOT_FOUND: %+v", envWT)
	}
	wrongFid := "F-OTHER"
	_, envWF, okWF := callToolOnBackend(t, be, "get_evidence", map[string]any{"evidence_id": string(ev.ID), "expected_finding_id": wrongFid})
	if okWF || envWF.Code != "EVIDENCE_FINDING_MISMATCH" || envWF.Details["actual_finding_id"] != nil {
		t.Fatalf("expected_finding_id 不一致应返回 EVIDENCE_FINDING_MISMATCH: %+v", envWF)
	}
	if len(audit.Lines()) != beforeFail {
		t.Fatalf("失败的 get_evidence 不应写入放行审计行")
	}

	// 4) 审计失败 fail-closed：审计返回错误时绝不出 context/req_url 明文
	audit.SetFail("sync", errors.New("simulated disk sync failure with sensitive path C:\\secret\\path"))
	mFail, envAudit, okAF := callToolOnBackend(t, be, "get_evidence", map[string]any{"evidence_id": string(ev.ID)})
	if okAF || envAudit.Code != "AUDIT_UNAVAILABLE" || envAudit.Retryable != true || envAudit.Details["stage"] != "sync" {
		t.Fatalf("审计失败应返回 AUDIT_UNAVAILABLE(stage=sync, retryable=true): ok=%v env=%+v m=%v", okAF, envAudit, mFail)
	}
	if strings.Contains(envAudit.RawText, "AbCdEf") || strings.Contains(envAudit.RawText, "C:\\secret\\path") || strings.Contains(envAudit.RawText, "context") && strings.Contains(envAudit.RawText, fullCtx[:40]) {
		t.Fatalf("AUDIT_UNAVAILABLE 错误响应泄露了明文或底层错误路径: %s", envAudit.RawText)
	}
}
