package mcp

// 分工C 云端模拟探针：状态/数据/agent 坑。只用真实 SQLite+Service+SDK 内存传输，
// 测量值走 t.Logf（-v 可见），断言只钉已确认的契约。

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	_ "modernc.org/sqlite"

	"cormorant/internal/domain"
	"cormorant/internal/engine"
	"cormorant/internal/rule"
	"cormorant/internal/service"
	"cormorant/internal/store/sqlite"
)

func probeJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func probeAnalyzeWait(t *testing.T, e *mcpTestEnv, args map[string]any) map[string]any {
	t.Helper()
	args["wait"] = true
	if _, ok := args["wait_timeout_ms"]; !ok {
		args["wait_timeout_ms"] = 30000
	}
	return e.callOK("analyze", args)
}

func probeTaskCount(t *testing.T, e *mcpTestEnv) int {
	t.Helper()
	out := e.callOK("list_tasks", map[string]any{"limit": 200})
	return toInt(out["total_matching"])
}

// 任务创建/查询/取消：completed 取消、重复取消、不存在、pending 取消原因首写固定。
func TestProbeStateTaskLifecycleCancelMatrix(t *testing.T) {
	e := newMCPTestEnv(t, mcpTestEnvOpts{Scopes: ScopeConfig{AllowRawValues: true}})

	done := probeAnalyzeWait(t, e, map[string]any{
		"name":   "probe-done",
		"inputs": []map[string]any{{"path": "a.txt", "text": "hello world\n"}},
	})
	doneID := toStr(done["task_id"])
	if done["status"] != "completed" || done["is_terminal"] != true || done["results_final"] != true {
		t.Fatalf("wait=true 应到 completed 终态: %+v", done)
	}
	st := e.callOK("get_task_status", map[string]any{"task_id": doneID})
	if st["status"] != "completed" || st["name"] != "probe-done" {
		t.Fatalf("get_task_status 不符: %+v", st)
	}

	env := e.mustErrCode("cancel_task", map[string]any{"task_id": doneID}, "TASK_NOT_CANCELLABLE")
	if env.Details["current_status"] != "completed" || env.Retryable {
		t.Fatalf("completed 取消 details 应给 current_status=completed 且不可重试: %+v", env)
	}
	e.mustErrCode("cancel_task", map[string]any{"task_id": "01PROBENOSUCHTASK00000000"}, "TASK_NOT_FOUND")
	e.mustErrCode("get_task_status", map[string]any{"task_id": "01PROBENOSUCHTASK00000000"}, "TASK_NOT_FOUND")

	// pending 任务（svc 直建未启动）取消 + 重复取消幂等 + 首次原因不被覆盖。
	pend, err := e.svc.CreateTask(context.Background(), service.CreateTaskRequest{Name: "probe-pending"})
	if err != nil {
		t.Fatal(err)
	}
	pid := string(pend.ID)
	c1 := e.callOK("cancel_task", map[string]any{
		"task_id": pid, "reason": "first-reason", "include_fail_reason": true,
	})
	if c1["status"] != "cancelled" || c1["previous_status"] != "pending" ||
		c1["already_cancelled"] != false || c1["cancel_accepted"] != true {
		t.Fatalf("pending 取消结果不符: %+v", c1)
	}
	t.Logf("cancel pending: fail_reason=%v worker_finished=%v", c1["fail_reason"], c1["worker_finished"])
	c2 := e.callOK("cancel_task", map[string]any{
		"task_id": pid, "reason": "second-reason", "include_fail_reason": true, "wait_timeout_ms": 0,
	})
	if c2["already_cancelled"] != true || c2["previous_status"] != "cancelled" || c2["status"] != "cancelled" {
		t.Fatalf("重复取消应幂等成功: %+v", c2)
	}
	if c2["worker_finished"] != false {
		t.Fatalf("wait_timeout_ms=0 应 worker_finished=false: %+v", c2)
	}
	if fr := toStr(c2["fail_reason"]); strings.Contains(fr, "second-reason") {
		t.Fatalf("重复取消覆盖了首次原因: %q", fr)
	} else {
		t.Logf("repeat cancel fail_reason=%q (first kept if contains first-reason)", fr)
	}
	// 拒绝审计 tool 归属：L0 cancel/list 带 include_fail_reason 被拒，审计行 tool 须为真实工具名。
	eL0 := newMCPTestEnv(t, mcpTestEnvOpts{})
	eL0.mustErrCode("cancel_task", map[string]any{"task_id": pid, "include_fail_reason": true}, "PERMISSION_DENIED")
	eL0.mustErrCode("list_tasks", map[string]any{"include_fail_reason": true}, "PERMISSION_DENIED")
	denyTools := map[string]bool{}
	for _, line := range eL0.audit.Lines() {
		var rec map[string]any
		if err := json.Unmarshal(line, &rec); err == nil && rec["decision"] == "deny" {
			denyTools[toStr(rec["tool"])] = true
		}
	}
	t.Logf("deny audit tools=%v", denyTools)
	if !denyTools["cancel_task"] || !denyTools["list_tasks"] {
		t.Fatalf("拒绝审计 tool 归属错误: %v", denyTools)
	}
	// 取消后状态不翻转。
	st2 := e.callOK("get_task_status", map[string]any{"task_id": pid})
	if st2["status"] != "cancelled" || st2["results_final"] != true {
		t.Fatalf("取消后状态翻转: %+v", st2)
	}
}

// 重复提交：同名、同路径、无幂等键建两个任务；同 client_request_id 去重/冲突；
// 同一 analyze 内 paths 重复同一文件。
func TestProbeStateDuplicateSubmit(t *testing.T) {
	root := t.TempDir()
	secretFile := filepath.Join(root, "dup.txt")
	if err := os.WriteFile(secretFile, []byte("aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := newMCPTestEnv(t, mcpTestEnvOpts{Roots: []string{root}})

	a := probeAnalyzeWait(t, e, map[string]any{"name": "same-name", "paths": []string{secretFile}})
	b := probeAnalyzeWait(t, e, map[string]any{"name": "same-name", "paths": []string{secretFile}})
	if a["task_id"] == b["task_id"] {
		t.Fatalf("无幂等键同名同路径不应合并任务: %v", a["task_id"])
	}
	t.Logf("same name+path no key: taskA findings=%v taskB findings=%v total_tasks=%d",
		a["total_findings"], b["total_findings"], probeTaskCount(t, e))

	// 同一请求 paths 里重复同一文件两次。
	c := probeAnalyzeWait(t, e, map[string]any{"name": "dup-in-one", "paths": []string{secretFile, secretFile}})
	t.Logf("paths=[f,f]: total_files=%v scanned=%v findings=%v", c["total_files"], c["scanned_files"], c["total_findings"])
	if toInt(c["total_files"]) > 1 {
		t.Fatalf("同一 analyze 内重复路径应去重为 1 个输入, total_files=%v", c["total_files"])
	}

	// 幂等键：同键同参去重，同键异参冲突，冲突后原任务仍可查。
	d1 := probeAnalyzeWait(t, e, map[string]any{
		"name": "idem", "client_request_id": "probe-key-1",
		"inputs": []map[string]any{{"path": "x.txt", "text": "password = \"ProbeIdemPass!1\"\n"}},
	})
	d2 := e.callOK("analyze", map[string]any{
		"name": "idem", "client_request_id": "probe-key-1",
		"inputs": []map[string]any{{"path": "x.txt", "text": "password = \"ProbeIdemPass!1\"\n"}},
	})
	if d2["task_id"] != d1["task_id"] || d2["deduplicated"] != true {
		t.Fatalf("同键同参应去重返回原任务: d1=%v d2=%+v", d1["task_id"], d2)
	}
	env := e.mustErrCode("analyze", map[string]any{
		"name": "idem", "client_request_id": "probe-key-1",
		"inputs": []map[string]any{{"path": "x.txt", "text": "password = \"DifferentPass!2\"\n"}},
	}, "IDEMPOTENCY_CONFLICT")
	t.Logf("idem conflict details=%v retryable=%v", env.Details, env.Retryable)
	// 注册表 seen_count：同一秘密扫两次应累计（跨任务去重键稳定）。
	out := e.callOK("list_finding_status", map[string]any{"limit": 200})
	for _, it := range out["items"].([]any) {
		m := it.(map[string]any)
		t.Logf("registry rule=%v seen_count=%v verdict=%v", m["rule_id"], m["seen_count"], m["verdict"])
	}
}

// 并发扫描上限 max-running：pending 占满后并发提交全拒；释放一个后可提交。
func TestProbeStateMaxRunningConcurrent(t *testing.T) {
	e := newMCPTestEnv(t, mcpTestEnvOpts{MaxRunning: 2})
	var pendIDs []string
	for i := 0; i < 2; i++ {
		p, err := e.svc.CreateTask(context.Background(), service.CreateTaskRequest{Name: fmt.Sprintf("hold-%d", i)})
		if err != nil {
			t.Fatal(err)
		}
		pendIDs = append(pendIDs, string(p.ID))
	}
	// 8 个并发 analyze（直调 Backend，避开 t.Fatalf 跨 goroutine）。
	var wg sync.WaitGroup
	codes := make([]string, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, te := e.be.Analyze(context.Background(), AnalyzeInput{
				Inputs: []InlineInput{{Path: "a.txt", Text: "hello\n"}},
			})
			if te == nil {
				codes[i] = "OK"
			} else {
				codes[i] = te.Code
			}
		}(i)
	}
	wg.Wait()
	for i, c := range codes {
		if c != "TOO_MANY_RUNNING_TASKS" {
			t.Fatalf("占满后并发提交 #%d 应 TOO_MANY_RUNNING_TASKS, got %s (all=%v)", i, c, codes)
		}
	}
	if n := probeTaskCount(t, e); n != 2 {
		t.Fatalf("被拒提交不应产生孤儿任务, tasks=%d", n)
	}
	env := e.mustErrCode("analyze", map[string]any{
		"inputs": []map[string]any{{"path": "a.txt", "text": "hello\n"}},
	}, "TOO_MANY_RUNNING_TASKS")
	if !env.Retryable || toInt(env.Details["max_running"]) != 2 || toInt(env.Details["current_running"]) != 2 {
		t.Fatalf("TOO_MANY details/retryable 不符: %+v", env)
	}
	// 取消一个占位 pending 后可提交并完成。
	e.callOK("cancel_task", map[string]any{"task_id": pendIDs[0]})
	ok := probeAnalyzeWait(t, e, map[string]any{
		"inputs": []map[string]any{{"path": "a.txt", "text": "hello again\n"}},
	})
	if ok["status"] != "completed" {
		t.Fatalf("释放名额后提交应完成: %+v", ok)
	}
	t.Logf("max_running=2: 8 concurrent all rejected, no orphans, after cancel 1 submit OK")
}

// 双 Backend 同库：两个 Store/Service/Backend 打开同一 mcp.db 文件。
// 测租约归属、并发写、跨 Backend 可见性、写锁占用时的读/写行为。
func probeBackendOnDB(t *testing.T, dbPath string, maxRunning int, queryTimeout time.Duration) (*sqlite.Store, *service.Service, *Backend) {
	t.Helper()
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open %s: %v", dbPath, err)
	}
	svc, err := service.New(st, mcpTestFP(t), service.Config{
		Actor: domain.ActorMCP, Rules: rule.All(),
		EngineVersion: service.DefaultEngineVersion, RuleSetVersion: service.DefaultRuleSetVersion,
		EngineOptions: engine.Options{ContextWidth: 90},
	})
	if err != nil {
		t.Fatal(err)
	}
	pc, err := newPathChecker(nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	be, err := NewBackend(BackendConfig{
		Service: svc, Audit: &mcpTestAuditSink{}, Scopes: ScopeConfig{},
		PathChecker: pc, Rules: rule.All(), RuleSetVersion: service.DefaultRuleSetVersion,
		QueryTimeout: queryTimeout, MaxRunning: maxRunning, Stderr: &mcpTestSyncBuffer{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return st, svc, be
}

func TestProbeStateDualBackendSameDBAndLock(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "mcp.db")
	st1, _, be1 := probeBackendOnDB(t, dbPath, 2, 5*time.Second)
	defer st1.Close()
	st2, svc2, be2 := probeBackendOnDB(t, dbPath, 2, 5*time.Second)
	defer st2.Close()
	t.Logf("lease: store1 owns=%v store2 owns=%v", st1.OwnsWriterLease(), st2.OwnsWriterLease())
	if !st1.OwnsWriterLease() || st2.OwnsWriterLease() {
		t.Fatalf("同库双开应只有第一个持有写者租约: %v/%v", st1.OwnsWriterLease(), st2.OwnsWriterLease())
	}

	// 并发经两个 Backend 提交并等待完成：无锁错误、无损坏、跨 Backend 可见。
	wait := true
	var wg sync.WaitGroup
	outs := make([]*AnalyzeOutput, 2)
	tes := make([]*toolError, 2)
	for i, be := range []*Backend{be1, be2} {
		wg.Add(1)
		go func(i int, be *Backend) {
			defer wg.Done()
			outs[i], tes[i] = be.Analyze(context.Background(), AnalyzeInput{
				Wait:   &wait,
				Inputs: []InlineInput{{Path: "a.txt", Text: fmt.Sprintf("password = \"DualPass%d!xyz\"\n", i)}},
			})
		}(i, be)
	}
	wg.Wait()
	for i := range outs {
		if tes[i] != nil {
			t.Fatalf("dual backend analyze #%d 报错: %v", i, tes[i])
		}
		t.Logf("dual analyze #%d task=%s status=%s findings=%d", i, outs[i].TaskID, outs[i].Status, outs[i].TotalFindings)
	}
	// 跨 Backend 查对方任务与 findings。
	other, te := be2.GetTaskStatus(context.Background(), GetTaskStatusInput{TaskID: outs[0].TaskID})
	if te != nil || other.Status != "completed" {
		t.Fatalf("be2 应能查 be1 任务: %+v te=%v", other, te)
	}
	lf, te := be1.ListFindings(context.Background(), ListFindingsInput{TaskID: &outs[1].TaskID})
	if te != nil || lf.Returned == 0 {
		t.Fatalf("be1 应能查 be2 任务 findings: %+v te=%v", lf, te)
	}

	// max_running=2 跨 Backend：两个 pending 占位后两边都应拒绝（DB 计数，非本进程 reserved）。
	var pend *service.TaskDTO
	for i := 0; i < 2; i++ {
		var err error
		pend, err = svc2.CreateTask(context.Background(), service.CreateTaskRequest{Name: "dual-hold"})
		if err != nil {
			t.Fatal(err)
		}
	}
	for i, be := range []*Backend{be1, be2} {
		_, te := be.Analyze(context.Background(), AnalyzeInput{
			Inputs: []InlineInput{{Path: "a.txt", Text: "hello\n"}},
		})
		if te == nil || te.Code != "TOO_MANY_RUNNING_TASKS" {
			t.Fatalf("be%d 在 pending 占满(max=2)时应拒绝: %v", i+1, te)
		}
	}
	if _, te := be1.CancelTask(context.Background(), CancelTaskInput{TaskID: string(pend.ID)}); te != nil {
		t.Fatalf("be1 取消 be2 的 pending 应成功: %v", te)
	}

	// 外部写锁占用（BEGIN IMMEDIATE）：纯读走 deferred/read-only WAL 快照，
	// list/get/list_findings/list_finding_status/list_rules 读旧快照成功；
	// 写路径 analyze 仍受控超时/拒绝，不挂死。
	_, _, beShort := probeBackendOnDB(t, dbPath, 4, 800*time.Millisecond)
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetMaxOpenConns(1)
	if _, err := raw.Exec(`PRAGMA busy_timeout=5000`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	lt, te := beShort.ListTasks(context.Background(), ListTasksInput{})
	t.Logf("under write lock: list_tasks returned=%v te=%v elapsed=%s", func() any {
		if lt == nil {
			return nil
		}
		return lt.Returned
	}(), te, time.Since(start))
	if te != nil {
		t.Fatalf("写锁下 list_tasks 应读旧快照成功: %v", te)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("写锁下 list_tasks 挂死: %s", time.Since(start))
	}
	if _, te := beShort.GetTaskStatus(context.Background(), GetTaskStatusInput{TaskID: outs[0].TaskID}); te != nil {
		t.Fatalf("写锁下 get_task_status 应读旧快照成功: %v", te)
	}
	if _, te := beShort.ListFindings(context.Background(), ListFindingsInput{TaskID: &outs[0].TaskID}); te != nil {
		t.Fatalf("写锁下 list_findings 应读旧快照成功: %v", te)
	}
	if _, te := beShort.ListFindingStatus(context.Background(), ListFindingStatusInput{}); te != nil {
		t.Fatalf("写锁下 list_finding_status 应读旧快照成功: %v", te)
	}
	if lr, te := beShort.ListRules(context.Background(), ListRulesInput{}); te != nil || lr.Count == 0 {
		t.Fatalf("写锁下 list_rules 应成功: %+v te=%v", lr, te)
	}
	start = time.Now()
	_, te = beShort.Analyze(context.Background(), AnalyzeInput{
		Inputs: []InlineInput{{Path: "a.txt", Text: "hello lock\n"}},
	})
	elapsed := time.Since(start)
	t.Logf("under write lock: analyze(queryTimeout=800ms) te=%v elapsed=%s", te, elapsed)
	if te == nil {
		t.Logf("NOTE: analyze succeeded under external write lock (busy_timeout absorbed it)")
	} else if elapsed > 10*time.Second {
		t.Fatalf("写锁下 analyze 挂死过久: %s te=%v", elapsed, te)
	}
	if _, err := raw.Exec(`ROLLBACK`); err != nil {
		t.Fatal(err)
	}
	// 锁释放后恢复可写。
	out, te := beShort.Analyze(context.Background(), AnalyzeInput{
		Wait:   &wait,
		Inputs: []InlineInput{{Path: "a.txt", Text: "hello after lock\n"}},
	})
	if te != nil || out.Status != "completed" {
		t.Fatalf("锁释放后 analyze 应恢复: %+v te=%v", out, te)
	}
}

// 任务中断恢复：pending/running 残留在租约持有者重开时 -> failed/interrupted
// 并释放 max_running 名额；非租约持有者打开不误标。
func TestProbeStateInterruptRecovery(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "mcp.db")
	st1, svc1, be1 := probeBackendOnDB(t, dbPath, 4, 5*time.Second)

	mk := func(name string) string {
		dto, err := svc1.CreateTask(context.Background(), service.CreateTaskRequest{Name: name})
		if err != nil {
			t.Fatal(err)
		}
		return string(dto.ID)
	}
	runningID, pendingID := mk("was-running"), mk("was-pending")

	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	raw.SetMaxOpenConns(1)
	if _, err := raw.Exec(`UPDATE scan_tasks SET status='running', started_at=created_at WHERE id=?`, runningID); err != nil {
		t.Fatal(err)
	}
	raw.Close()

	// 第二个 Store 打开（非租约）：不得把 pending/running 误标 failed。
	st2, _, be2 := probeBackendOnDB(t, dbPath, 4, 5*time.Second)
	gs, te := be2.GetTaskStatus(context.Background(), GetTaskStatusInput{TaskID: runningID})
	if te != nil {
		t.Fatal(te)
	}
	t.Logf("non-lease open: running row status=%s (must stay running)", gs.Status)
	if gs.Status != "running" {
		t.Fatalf("非租约持有者打开误标了 running 任务: %s", gs.Status)
	}
	gsP2, te := be2.GetTaskStatus(context.Background(), GetTaskStatusInput{TaskID: pendingID})
	if te != nil {
		t.Fatal(te)
	}
	if gsP2.Status != "pending" {
		t.Fatalf("非租约持有者打开误标了 pending 任务: %s", gsP2.Status)
	}
	st2.Close()
	_ = be1
	st1.Close()

	// 全部关闭后重开（拿到租约）：pending/running 残留均 -> failed/interrupted。
	st3, _, be3 := probeBackendOnDB(t, dbPath, 4, 5*time.Second)
	defer st3.Close()
	if !st3.OwnsWriterLease() {
		t.Fatal("重开应持有租约")
	}
	gs, te = be3.GetTaskStatus(context.Background(), GetTaskStatusInput{TaskID: runningID})
	if te != nil {
		t.Fatal(te)
	}
	t.Logf("after reopen: status=%s terminal=%v fail_reason=%v warnings=%v finished=%v",
		gs.Status, gs.IsTerminal, gs.FailReason, gs.Warnings, gs.FinishedAt)
	if gs.Status != "failed" || !gs.IsTerminal || !gs.ResultsFinal {
		t.Fatalf("running 残留应恢复为 failed 终态: %+v", gs)
	}
	if gs.FailReason != nil {
		t.Fatalf("L0 下 fail_reason 应为 null: %v", *gs.FailReason)
	}
	gsP, te := be3.GetTaskStatus(context.Background(), GetTaskStatusInput{TaskID: pendingID})
	if te != nil {
		t.Fatal(te)
	}
	t.Logf("after reopen: pending row status=%s category=%v (auto-recovered, slot released)", gsP.Status, gsP.FailReasonCategory)
	if gsP.Status != "failed" || !gsP.IsTerminal || gsP.StartedAt != nil {
		t.Fatalf("pending 残留应恢复为 failed 终态且无 started_at: %+v", gsP)
	}
	if gsP.FailReasonCategory == nil || *gsP.FailReasonCategory != "interrupted" {
		t.Fatalf("pending 残留 L0 分类应为 interrupted: %+v", gsP.FailReasonCategory)
	}
	// 恢复后的 failed 任务不可取消（名额已由恢复释放，无需靠 cancel 清）。
	for _, id := range []string{runningID, pendingID} {
		if _, te := be3.CancelTask(context.Background(), CancelTaskInput{TaskID: id}); te == nil || te.Code != "TASK_NOT_CANCELLABLE" {
			t.Fatalf("恢复为 failed 后取消应 TASK_NOT_CANCELLABLE: %v", te)
		}
	}
}

// config_snapshot 一致性：rule_count=20、rule_ids 无重复且与 list_rules 一致、hash 可复算、多任务同快照。
func TestProbeStateConfigSnapshot(t *testing.T) {
	e := newMCPTestEnv(t, mcpTestEnvOpts{})
	var snaps []string
	for i := 0; i < 2; i++ {
		out := probeAnalyzeWait(t, e, map[string]any{
			"inputs": []map[string]any{{"path": "a.txt", "text": "hello\n"}},
		})
		gs := e.callOK("get_task_status", map[string]any{"task_id": out["task_id"]})
		snap := toStr(gs["config_snapshot"])
		if snap == "" {
			t.Fatal("config_snapshot 为空")
		}
		snaps = append(snaps, snap)
		var m map[string]any
		if err := json.Unmarshal([]byte(snap), &m); err != nil {
			t.Fatalf("config_snapshot 非 JSON: %v %s", err, snap)
		}
		if toInt(m["rule_count"]) != 20 {
			t.Fatalf("rule_count 应为 20: %v snap=%s", m["rule_count"], snap)
		}
		idsRaw, _ := m["rule_ids"].([]any)
		ids := make([]string, 0, len(idsRaw))
		seen := map[string]bool{}
		for _, v := range idsRaw {
			id := toStr(v)
			if seen[id] {
				t.Fatalf("rule_ids 重复: %s", id)
			}
			seen[id] = true
			ids = append(ids, id)
		}
		if len(ids) != 20 {
			t.Fatalf("rule_ids 应 20 条: %d", len(ids))
		}
		if !slices.IsSorted(ids) {
			t.Fatalf("rule_ids 应排序: %v", ids)
		}
		h := sha256.Sum256([]byte(strings.Join(ids, "\x00")))
		if toStr(m["rule_set_hash"]) != hex.EncodeToString(h[:]) {
			t.Fatalf("rule_set_hash 不可复算: %v", m["rule_set_hash"])
		}
		lr := e.callOK("list_rules", map[string]any{})
		if toInt(lr["count"]) != 20 {
			t.Fatalf("list_rules count 应 20: %v", lr["count"])
		}
		for _, r := range lr["rules"].([]any) {
			if !seen[toStr(r.(map[string]any)["rule_id"])] {
				t.Fatalf("list_rules 规则不在 snapshot rule_ids: %v", r)
			}
		}
		t.Logf("snapshot keys=%v rule_count=20 hash_ok=true", mapKeys(m))
	}
	if snaps[0] != snaps[1] {
		t.Fatalf("同配置两任务 snapshot 应一致:\n%s\n%s", snaps[0], snaps[1])
	}
}

// 空文件/坏 HAR/超大：状态、错误码、无孤儿、耗时。
func TestProbeStateEmptyBadOversized(t *testing.T) {
	root := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(root, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	emptyFile := write("empty.txt", nil)
	spaceFile := write("space.txt", []byte("  \n\t\n"))
	badHARFile := write("bad.har", []byte("{not json, token=ProbeBadHARCanary123"))
	emptyHARFile := write("empty.har", []byte(`{"log":{"version":"1.2","entries":[]}}`))
	emptyDir := filepath.Join(root, "emptydir")
	if err := os.MkdirAll(emptyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	e := newMCPTestEnv(t, mcpTestEnvOpts{Roots: []string{root}})

	for _, tc := range []struct{ name, path, wantStatus, wantCat string }{
		{"empty-file", emptyFile, "completed", ""}, {"whitespace-file", spaceFile, "completed", ""},
		{"bad-har-file", badHARFile, "failed", "parse_error"}, {"empty-entries-har", emptyHARFile, "failed", "parse_error"},
		{"empty-dir", emptyDir, "failed", "no_scannable_input"},
	} {
		start := time.Now()
		out := probeAnalyzeWait(t, e, map[string]any{"name": tc.name, "paths": []string{tc.path}})
		gs := e.callOK("get_task_status", map[string]any{"task_id": out["task_id"]})
		raw := probeJSON(t, gs)
		if strings.Contains(raw, "ProbeBadHARCanary123") {
			t.Fatalf("%s L0 状态泄漏坏 HAR 原文", tc.name)
		}
		t.Logf("%s: status=%v findings=%v total_files=%v scanned=%v warnings=%v elapsed=%s",
			tc.name, out["status"], out["total_findings"], out["total_files"], out["scanned_files"], gs["warnings"], time.Since(start))
		if out["is_terminal"] != true {
			t.Fatalf("%s wait 后应终态: %+v", tc.name, out)
		}
		if out["status"] != tc.wantStatus {
			t.Fatalf("%s status=%v 期望 %s: %+v", tc.name, out["status"], tc.wantStatus, out)
		}
		cat, _ := gs["fail_reason_category"].(string)
		if cat != tc.wantCat {
			t.Fatalf("%s fail_reason_category=%q 期望 %q (gs=%+v)", tc.name, cat, tc.wantCat, gs)
		}
		if tc.wantStatus == "completed" {
			if toInt(out["total_findings"]) != 0 {
				t.Fatalf("%s 应 0 findings: %+v", tc.name, out)
			}
			warns, _ := gs["warnings"].([]any)
			found := false
			for _, w := range warns {
				if strings.Contains(toStr(w), "EMPTY_INPUT") {
					found = true
				}
			}
			if !found {
				t.Fatalf("%s 应带 EMPTY_INPUT warning: %v", tc.name, warns)
			}
		}
	}

	// 内联空文本 / 空白文本 completed；坏 HAR 内联创建任务前拒绝，无孤儿。
	before := probeTaskCount(t, e)
	for _, tc := range []struct{ name, path, text string }{
		{"inline-empty", "a.txt", ""},
		{"inline-whitespace", "a.txt", "   \n"},
		{"inline-bad-har", "x.har", "{oops ProbeBadHARCanary123"},
	} {
		res, err := e.callRaw("analyze", map[string]any{
			"inputs": []map[string]any{{"path": tc.path, "text": tc.text}}, "wait": true,
		})
		if err != nil {
			t.Fatalf("%s 协议层报错: %v", tc.name, err)
		}
		t.Logf("%s: isError=%v text=%s", tc.name, res.IsError, contentText(res))
		if strings.Contains(contentText(res), "ProbeBadHARCanary123") {
			t.Fatalf("%s 错误响应泄漏原文", tc.name)
		}
	}
	// 空/纯空白内联与显式空文件统一 completed 0 findings + warning（各建 1 个任务）；
	// 坏 HAR 业务拒不建任务。
	if after := probeTaskCount(t, e); after != before+2 {
		t.Fatalf("空/空白内联应各建 1 个 completed 任务、坏 HAR 不建: before=%d after=%d", before, after)
	}
	before = probeTaskCount(t, e)

	// 超大内联：单条 >4MiB、两条合计 >4MiB。
	big := strings.Repeat("a", (4<<20)+1)
	env := e.mustErrCode("analyze", map[string]any{
		"inputs": []map[string]any{{"path": "big.txt", "text": big}},
	}, "INPUT_TOO_LARGE")
	t.Logf("inline 4MiB+1: details=%v", env.Details)
	half := strings.Repeat("b", (2<<20)+1)
	env = e.mustErrCode("analyze", map[string]any{
		"inputs": []map[string]any{{"path": "1.txt", "text": half}, {"path": "2.txt", "text": half}},
	}, "INPUT_TOO_LARGE")
	t.Logf("inline 2x(2MiB+1): details=%v", env.Details)
	if after := probeTaskCount(t, e); after != before {
		t.Fatalf("超大内联不应产生孤儿任务: before=%d after=%d", before, after)
	}

	// 超大文件路径：65MiB 稀疏文件（单文件上限 64MiB）与 256KiB 实文件尾部秘密（同构造 1MiB 实测 1.2s、3MiB 3.8s、12MiB 约 14s，见报告）。
	sparse := filepath.Join(root, "sparse.bin")
	f, err := os.Create(sparse)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(65 << 20); err != nil {
		t.Fatal(err)
	}
	f.Close()
	start := time.Now()
	out := probeAnalyzeWait(t, e, map[string]any{"name": "sparse-65m", "paths": []string{sparse}})
	gs := e.callOK("get_task_status", map[string]any{"task_id": out["task_id"]})
	t.Logf("sparse 65MiB: status=%v findings=%v warnings=%v elapsed=%s",
		out["status"], out["total_findings"], gs["warnings"], time.Since(start))

	var sb strings.Builder
	line := strings.Repeat("x", 100) + "\n"
	for sb.Len() < 256<<10 {
		sb.WriteString(line)
	}
	sb.WriteString("aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n")
	bigFile := write("big256k.txt", []byte(sb.String()))
	start = time.Now()
	out = probeAnalyzeWait(t, e, map[string]any{"name": "big-256k", "paths": []string{bigFile}})
	t.Logf("real 256KiB file secret-at-end: status=%v findings=%v elapsed=%s",
		out["status"], out["total_findings"], time.Since(start))
	if out["status"] != "completed" || toInt(out["total_findings"]) == 0 {
		t.Fatalf("256KiB 文件尾部秘密应被扫到: %+v", out)
	}
}

// L0 最小披露 + get_evidence 无权限拒绝 + 报告门禁拦截。
func TestProbeStateL0DisclosureEvidenceAndGate(t *testing.T) {
	root := t.TempDir()
	canary := "ProbeCanaryPassw0rd!98765"
	secretFile := filepath.Join(root, "sub", "creds.txt")
	if err := os.MkdirAll(filepath.Dir(secretFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretFile, []byte("password = \""+canary+"\"\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := newMCPTestEnv(t, mcpTestEnvOpts{Roots: []string{root}}) // L0：无 raw scope

	out := probeAnalyzeWait(t, e, map[string]any{"name": "l0", "paths": []string{secretFile}})
	tid := toStr(out["task_id"])
	if toInt(out["total_findings"]) == 0 {
		t.Fatalf("秘密文件应有 findings: %+v", out)
	}
	assertNoCanary := func(label string, v any) {
		raw := probeJSON(t, v)
		if strings.Contains(raw, canary) || strings.Contains(raw, "AKIAIOSFODNN7EXAMPLE") {
			t.Fatalf("%s L0 泄漏秘密原文: %s", label, raw)
		}
		if strings.Contains(raw, root) {
			t.Fatalf("%s L0 泄漏完整路径 %s: %s", label, root, raw)
		}
	}
	assertNoCanary("analyze", out)
	gs := e.callOK("get_task_status", map[string]any{"task_id": tid})
	assertNoCanary("get_task_status", gs)
	t.Logf("L0 input_path=%v (basename only expected)", gs["input_path"])
	lt := e.callOK("list_tasks", map[string]any{})
	assertNoCanary("list_tasks", lt)
	lf := e.callOK("list_findings", map[string]any{"task_id": tid, "limit": 200})
	assertNoCanary("list_findings", lf)
	items := lf["items"].([]any)
	if len(items) == 0 {
		t.Fatal("list_findings 应有条目")
	}
	for _, it := range items {
		m := it.(map[string]any)
		if m["value"] != nil || m["meta"] != nil {
			t.Fatalf("L0 value/meta 必须 null: %+v", m)
		}
	}
	fid := toStr(items[0].(map[string]any)["finding_id"])
	gf := e.callOK("get_finding", map[string]any{"finding_id": fid, "task_id": tid})
	assertNoCanary("get_finding", gf)
	refs := gf["evidence_refs"].([]any)
	if len(refs) == 0 {
		t.Fatal("evidence_refs 不应为空")
	}
	evID := toStr(refs[0].(map[string]any)["evidence_id"])

	// 无权限三连：get_evidence / include_values / include_fail_reason。
	env := e.mustErrCode("get_evidence", map[string]any{"evidence_id": evID}, "PERMISSION_DENIED")
	if env.Details["required_scope"] != "raw:evidence" || env.Details["how_to_enable"] != "--allow-raw-evidence" {
		t.Fatalf("get_evidence 拒绝 details 不可行动: %+v", env.Details)
	}
	if strings.Contains(env.RawText, canary) {
		t.Fatal("get_evidence 拒绝响应泄漏原文")
	}
	e.mustErrCode("list_findings", map[string]any{"task_id": tid, "include_values": true}, "PERMISSION_DENIED")
	e.mustErrCode("get_finding", map[string]any{"finding_id": fid, "include_values": true}, "PERMISSION_DENIED")
	e.mustErrCode("get_task_status", map[string]any{"task_id": tid, "include_fail_reason": true}, "PERMISSION_DENIED")

	// 报告门禁：未确认真实性 + 裸标题 + TODO 摘要应拦截，checks 带 owner/fix，不写状态。
	ls := e.callOK("list_finding_status", map[string]any{"limit": 200})
	assertNoCanary("list_finding_status", ls)
	var key string
	for _, it := range ls["items"].([]any) {
		m := it.(map[string]any)
		t.Logf("registry rule=%v severity=%v verdict=%v evidence=%v", m["rule_id"], m["severity"], m["verdict"], m["evidence_present"])
		if key == "" {
			key = toStr(m["dedup_key"])
		}
	}
	gate := e.callOK("check_report_gate", map[string]any{
		"items": []map[string]any{{"dedup_key": key, "title": "cred", "summary": "TODO fill later"}},
		"round": 1,
	})
	t.Logf("gate bad: pass=%v failed=%v stop=%v stop_reason=%v checks=%s",
		gate["pass"], gate["failed"], gate["stop"], gate["stop_reason"], probeJSON(t, gate["checks"]))
	if gate["pass"] != false || gate["applied"] != false || toInt(gate["failed"]) == 0 {
		t.Fatalf("坏报告应被门禁拦截: %+v", gate)
	}
	for _, c := range gate["checks"].([]any) {
		cm := c.(map[string]any)
		if cm["pass"] == false && (toStr(cm["owner"]) == "" || toStr(cm["fix"]) == "") {
			t.Fatalf("失败 check 必须带 owner/fix: %+v", cm)
		}
	}
	// mark ready 同坏集合：不写 ready。
	mk := e.callOK("mark_finding_status", map[string]any{
		"dedup_keys": []string{key}, "report_status": "ready",
		"items": []map[string]any{{"dedup_key": key, "title": "cred", "summary": "TODO"}},
	})
	if g, _ := mk["gate"].(map[string]any); g == nil || g["pass"] != false || g["applied"] != false {
		t.Fatalf("mark ready 坏集合应打回不写: %+v", mk)
	}
	ready := e.callOK("list_finding_status", map[string]any{"report_statuses": []string{"ready"}})
	if toInt(ready["returned"]) != 0 {
		t.Fatalf("门禁打回后不应有 ready 行: %+v", ready)
	}
	// 不存在的 dedup_key / 空 items / 重复 key。
	res, err := e.callRaw("check_report_gate", map[string]any{
		"items": []map[string]any{{"dedup_key": strings.Repeat("0", 32), "title": "某系统密钥泄露影响生产", "summary": "配置文件明文密钥可被利用访问生产资源造成数据泄露"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("gate unknown key: isError=%v text=%s structured=%s", res.IsError, contentText(res), probeJSON(t, res.StructuredContent))
	res, err = e.callRaw("check_report_gate", map[string]any{"items": []map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("gate empty items: isError=%v text=%s", res.IsError, contentText(res))
	dup := e.callOK("check_report_gate", map[string]any{
		"items": []map[string]any{
			{"dedup_key": key, "title": "生产配置文件明文密码泄露", "summary": "配置文件中明文密码可被拿到文件的人直接登录生产系统"},
			{"dedup_key": key, "title": "生产配置文件明文密码泄露", "summary": "配置文件中明文密码可被拿到文件的人直接登录生产系统"},
		},
	})
	t.Logf("gate duplicate key: pass=%v failed=%v failed_ids=%v", dup["pass"], dup["failed"], dup["failed_ids"])
	if dup["pass"] != false {
		t.Fatalf("同 dedup_key 重复进报告集合应被门禁拦截: %+v", dup)
	}
	failedIDs, _ := dup["failed_ids"].([]any)
	if toInt(dup["failed"]) != len(failedIDs) {
		t.Fatalf("failed 应等于去重后 failed_ids 长度: %+v", dup)
	}
	seenFailed := map[string]bool{}
	for _, v := range failedIDs {
		id := toStr(v)
		if seenFailed[id] {
			t.Fatalf("failed_ids 不得重复: %v", failedIDs)
		}
		seenFailed[id] = true
	}
}

// agent 坑：11 工具描述长度/参数说明/示例、错误可行动性、返回体积/分页、limit 超限、超时。
func TestProbeStateAgentPitfalls(t *testing.T) {
	e := newMCPTestEnv(t, mcpTestEnvOpts{})
	res, err := e.cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Tools) != 11 {
		t.Fatalf("应 11 工具: %d", len(res.Tools))
	}
	totalDesc, totalSchema := 0, 0
	for _, tool := range res.Tools {
		descRunes := utf8.RuneCountInString(tool.Description)
		totalDesc += len(tool.Description)
		inB, _ := json.Marshal(tool.InputSchema)
		outB, _ := json.Marshal(tool.OutputSchema)
		totalSchema += len(inB) + len(outB)
		var schema map[string]any
		_ = json.Unmarshal(inB, &schema)
		props, _ := schema["properties"].(map[string]any)
		withDesc, withExample := 0, 0
		var noDesc []string
		for pname, pv := range props {
			pm, _ := pv.(map[string]any)
			if toStr(pm["description"]) != "" {
				withDesc++
			} else {
				noDesc = append(noDesc, pname)
			}
			if _, ok := pm["examples"]; ok {
				withExample++
			}
			if _, ok := pm["default"]; ok {
				// default 注解计入可行动性日志即可
			}
		}
		hasExample := strings.Contains(tool.Description, "示例") || strings.Contains(tool.Description, "example") || strings.Contains(tool.Description, "{\"")
		mentionsErr := strings.Contains(tool.Description, "isError")
		t.Logf("tool=%-20s desc_runes=%4d desc_bytes=%5d params=%d params_with_desc=%d params_with_examples=%d desc_has_example=%v desc_mentions_isError=%v in_schema=%dB out_schema=%dB",
			tool.Name, descRunes, len(tool.Description), len(props), withDesc, withExample, hasExample, mentionsErr, len(inB), len(outB))
		if len(noDesc) > 0 {
			slices.Sort(noDesc)
			t.Logf("  params_without_description=%v", noDesc)
		}
		if descRunes < 50 {
			t.Fatalf("工具 %s 描述过短 agent 无法正确调用: %d runes", tool.Name, descRunes)
		}
		if len(noDesc) > 0 {
			t.Fatalf("工具 %s 参数缺 description: %v", tool.Name, noDesc)
		}
	}
	t.Logf("TOTAL desc_bytes=%d schema_bytes=%d tools_list_approx_bytes=%d", totalDesc, totalSchema, totalDesc+totalSchema)

	// 错误可行动性抽查：每条须有 code+固定 message+retryable 与至少一个可行动 detail。
	type errCase struct {
		name, tool string
		args       map[string]any
		wantCode   string
	}
	cases := []errCase{
		{"unknown-rule", "list_findings", map[string]any{"rule_ids": []string{"no_such_rule"}}, "INVALID_ARGUMENT"},
		{"task-not-found", "get_task_status", map[string]any{"task_id": "01PROBENOSUCHTASK00000000"}, "TASK_NOT_FOUND"},
		{"finding-not-found", "get_finding", map[string]any{"finding_id": "01PROBENOSUCHFINDING0000"}, "FINDING_NOT_FOUND"},
		{"evidence-no-perm", "get_evidence", map[string]any{"evidence_id": "01PROBENOSUCHEVIDENCE000"}, "PERMISSION_DENIED"},
		{"bad-cursor", "list_tasks", map[string]any{"cursor": "not-a-cursor"}, "INVALID_CURSOR"},
	}
	for _, c := range cases {
		env := e.mustErrCode(c.tool, c.args, c.wantCode)
		t.Logf("err %-18s code=%s retryable=%v details=%v msg=%q", c.name, env.Code, env.Retryable, env.Details, env.Message)
		if env.Message == "" || len(env.Details) == 0 {
			t.Fatalf("错误 %s 不可行动（无 message/details）: %+v", c.name, env)
		}
	}

	// limit 超限行为：schema 层 vs 业务层（记录是否仍是 JSON 错误信封）。
	for _, lim := range []int{0, 201, 10000, -1} {
		r, err := e.callRaw("list_findings", map[string]any{"limit": lim})
		if err != nil {
			t.Logf("limit=%d protocol error: %v", lim, err)
			continue
		}
		t.Logf("limit=%d isError=%v text=%.220s", lim, r.IsError, contentText(r))
		if !r.IsError {
			t.Fatalf("limit=%d 超限不应成功", lim)
		}
	}
	// schema 层拦截（枚举/范围）不走 JSON 信封，只回 SDK validating 文本——agent 须按描述区分。
	for _, sc := range []struct {
		tool string
		args map[string]any
	}{
		{"list_tasks", map[string]any{"statuses": []string{"bogus"}}},
		{"analyze", map[string]any{"inputs": []map[string]any{{"path": "a.txt", "text": "hi\n"}}, "wait": true, "wait_timeout_ms": 50}},
		{"get_evidence", map[string]any{"evidence_id": "01PROBENOSUCHEVIDENCE000", "max_chars": 16001}},
		{"analyze", map[string]any{}},
	} {
		r, err := e.callRaw(sc.tool, sc.args)
		if err != nil {
			t.Logf("schema-blocked %s protocol error: %v", sc.tool, err)
			continue
		}
		t.Logf("schema-blocked %s isError=%v text=%.200s", sc.tool, r.IsError, contentText(r))
		if !r.IsError {
			t.Fatalf("schema-blocked %s 不应成功", sc.tool)
		}
	}
	for _, args := range []map[string]any{
		{"limit": "20"}, {"unknown_field": 1}, {},
	} {
		r, err := e.callRaw("get_task_status", args)
		if err != nil {
			t.Logf("get_task_status args=%v protocol error: %v", args, err)
			continue
		}
		t.Logf("get_task_status args=%v isError=%v text=%.220s", args, r.IsError, contentText(r))
	}

	// 返回体积：260 条不同密码 -> findings 分页/截断/预算。
	var sb strings.Builder
	for i := 0; i < 260; i++ {
		fmt.Fprintf(&sb, "password = \"ProbeBulkPass%04d!xYz\"\n", i)
	}
	bulk := probeAnalyzeWait(t, e, map[string]any{
		"name":   "bulk",
		"inputs": []map[string]any{{"path": "bulk.txt", "text": sb.String()}},
	})
	tid := toStr(bulk["task_id"])
	t.Logf("bulk: findings=%v raw_hits=%v", bulk["total_findings"], bulk["total_raw_hits"])
	page1 := e.callOK("list_findings", map[string]any{"task_id": tid, "limit": 200})
	t.Logf("list_findings limit=200: returned=%v total=%v has_more=%v json_bytes=%d",
		page1["returned"], page1["total_matching"], page1["has_more"], len(probeJSON(t, page1)))
	if toInt(page1["returned"]) > 200 {
		t.Fatalf("limit=200 返回超限: %v", page1["returned"])
	}
	// 游标全量枚举恰好一次。
	seen := map[string]bool{}
	cursor := ""
	pages := 0
	for {
		args := map[string]any{"task_id": tid, "limit": 50}
		if cursor != "" {
			args["cursor"] = cursor
		}
		pg := e.callOK("list_findings", args)
		pages++
		for _, it := range pg["items"].([]any) {
			id := toStr(it.(map[string]any)["finding_id"])
			if seen[id] {
				t.Fatalf("分页重复 finding %s", id)
			}
			seen[id] = true
		}
		if pg["has_more"] != true {
			break
		}
		cursor = toStr(pg["next_cursor"])
		if pages > 50 {
			t.Fatal("分页不收敛")
		}
	}
	t.Logf("cursor walk: pages=%d unique_findings=%d total_matching=%v", pages, len(seen), page1["total_matching"])
	if len(seen) != toInt(page1["total_matching"]) {
		t.Fatalf("游标枚举数 %d != total_matching %v", len(seen), page1["total_matching"])
	}
	// 小预算 Backend：超 max_query_rows 应 RESULT_SET_TOO_LARGE 而非截断部分页。
	eSmall := newMCPTestEnv(t, mcpTestEnvOpts{MaxQueryRows: 50})
	// 复用同一批数据不可行（独立库），在小预算库重扫 bulk。
	b2 := probeAnalyzeWait(t, eSmall, map[string]any{
		"inputs": []map[string]any{{"path": "bulk.txt", "text": sb.String()}},
	})
	env := eSmall.mustErrCode("list_findings", map[string]any{"task_id": b2["task_id"], "limit": 200}, "RESULT_SET_TOO_LARGE")
	t.Logf("max_query_rows=50 bulk findings=%v -> %s details=%v retryable=%v", b2["total_findings"], env.Code, env.Details, env.Retryable)

	// 超时：wait_timeout_ms=100 对大目录扫描（记录是否 wait_timed_out 且任务后台继续）。
	root := t.TempDir()
	for i := 0; i < 120; i++ {
		content := strings.Repeat(" filler text line\n", 1000)
		if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("f%03d.txt", i)), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	eDir := newMCPTestEnv(t, mcpTestEnvOpts{Roots: []string{root}})
	start := time.Now()
	out := eDir.callOK("analyze", map[string]any{
		"paths": []string{root}, "wait": true, "wait_timeout_ms": 100,
	})
	t.Logf("wait 100ms on 120-file dir: status=%v wait_timed_out=%v elapsed=%s", out["status"], out["wait_timed_out"], time.Since(start))
	if out["wait_timed_out"] == true {
		if out["is_terminal"] == true {
			t.Fatalf("wait_timed_out=true 不应同时终态: %+v", out)
		}
		// 后台继续：轮询到终态。
		deadline := time.Now().Add(30 * time.Second)
		for {
			gs := eDir.callOK("get_task_status", map[string]any{"task_id": out["task_id"]})
			if gs["is_terminal"] == true {
				t.Logf("background task finished after wait timeout: status=%v", gs["status"])
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("wait 超时后后台任务 30s 未终态")
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	// QueryTimeout 极小：list 应受控 QUERY_TIMEOUT/SERVICE_UNAVAILABLE 或成功，不挂死。
	_, _, beTiny := probeBackendOnDB(t, filepath.Join(t.TempDir(), "tiny.db"), 4, time.Millisecond)
	start = time.Now()
	_, te := beTiny.ListTasks(context.Background(), ListTasksInput{})
	t.Logf("queryTimeout=1ms list_tasks te=%v elapsed=%s", te, time.Since(start))
	if time.Since(start) > 5*time.Second {
		t.Fatal("极小 query timeout 下 list_tasks 挂死")
	}
	// ctx 已取消调用。
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, te = e.be.ListTasks(ctx, ListTasksInput{})
	t.Logf("cancelled ctx list_tasks te=%v", te)
}
